import base64
import json
import os
import stat
import threading

import pytest

from secaudit import vault as v
from secaudit.vault import Vault, VaultError

SECRET = "pa$$w0rd-that-must-never-hit-the-disk"


@pytest.fixture
def ws(tmp_path):
    return tmp_path / "ws"


@pytest.fixture
def vault(ws):
    return Vault(ws)          # key file: the isolated one from tests/conftest.py


def mode(path):
    return stat.S_IMODE(path.stat().st_mode)


# -- storage -------------------------------------------------------------------------------------------------
def test_roundtrip_and_listing(vault):
    vault.set("SHOP_USER", "admin")
    vault.set("SHOP_PASS", SECRET)
    assert vault.get("SHOP_PASS") == SECRET and vault.get("NOPE") is None
    assert [e.name for e in vault.entries()] == ["SHOP_PASS", "SHOP_USER"]
    assert vault.delete("SHOP_USER") is True and vault.delete("SHOP_USER") is False
    assert [e.name for e in vault.entries()] == ["SHOP_PASS"]


def test_nothing_readable_on_disk_and_modes_are_private(vault):
    vault.set("SHOP_PASS", SECRET)
    for f in (vault.path, vault.key_file):
        assert SECRET.encode() not in f.read_bytes()
        assert mode(f) == 0o600
    assert "SHOP_PASS" not in vault.path.read_text()       # names are inside the ciphertext as well
    assert json.loads(vault.path.read_text())["alg"] == "AES-256-GCM"
    assert not list(vault.workspace.glob(".secrets-*"))     # no temp file left behind


def test_every_write_uses_a_fresh_nonce(vault):
    vault.set("A_B", "x")
    first = json.loads(vault.path.read_text())["nonce"]
    vault.set("A_B", "x")
    assert json.loads(vault.path.read_text())["nonce"] != first


def test_reading_never_creates_a_key(vault):
    assert vault.get("SHOP_PASS") is None and vault.entries() == []
    assert not vault.key_file.exists() and not vault.path.exists()


def test_a_second_instance_sees_writes_of_the_first(ws):
    a, b = Vault(ws), Vault(ws)
    a.set("SHOP_PASS", "one")
    assert b.get("SHOP_PASS") == "one"
    a.set("SHOP_PASS", "two")
    assert b.get("SHOP_PASS") == "two"                      # the cache follows the file, not the instance


def test_concurrent_writers_lose_nothing(ws):
    vault = Vault(ws)
    vault.set("SEED", "x")
    errors: list[BaseException] = []

    def work(i: int) -> None:
        try:
            Vault(ws).set(f"VAR_{i}", f"value-{i}")
        except BaseException as e:                          # noqa: BLE001
            errors.append(e)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(12)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors
    assert {e.name for e in vault.entries()} == {"SEED", *(f"VAR_{i}" for i in range(12))}


# -- the key -------------------------------------------------------------------------------------------------
def test_missing_key_next_to_a_vault_is_an_error_and_no_new_key_appears(vault):
    vault.set("SHOP_PASS", SECRET)
    vault.key_file.unlink()
    fresh = Vault(vault.workspace, vault.key_file)
    v._cache.clear()
    with pytest.raises(VaultError, match="master key .* is missing"):
        fresh.get("SHOP_PASS")
    with pytest.raises(VaultError, match="is missing"):
        fresh.set("OTHER_ONE", "x")                         # writing must not orphan the old data with a new key
    assert not vault.key_file.exists()


def test_a_cached_vault_does_not_license_a_new_key(vault):
    vault.set("SHOP_PASS", SECRET)
    assert vault.get("SHOP_PASS") == SECRET    # the entries are now cached in this process …
    vault.key_file.unlink()                    # … and the key disappears
    with pytest.raises(VaultError, match="is missing"):
        vault.set("OTHER_ONE", "x")            # must not quietly mint a replacement key and re-encrypt under it
    assert not vault.key_file.exists()


def test_wrong_key_or_tampered_file_is_refused(vault, tmp_path):
    vault.set("SHOP_PASS", SECRET)
    v._cache.clear()

    other = tmp_path / "other.key"
    other.write_text(base64.urlsafe_b64encode(os.urandom(32)).decode() + "\n")
    other.chmod(0o600)
    with pytest.raises(VaultError, match="cannot be decrypted"):
        Vault(vault.workspace, other).get("SHOP_PASS")

    doc = json.loads(vault.path.read_text())
    ct = bytearray(base64.b64decode(doc["ct"]))
    ct[0] ^= 1
    doc["ct"] = base64.b64encode(bytes(ct)).decode()
    vault.path.write_text(json.dumps(doc))
    v._cache.clear()
    with pytest.raises(VaultError, match="cannot be decrypted"):
        vault.get("SHOP_PASS")


def test_foreign_file_is_not_mistaken_for_a_vault(vault):
    vault.workspace.mkdir(parents=True)
    vault.path.write_text("just some text")
    with pytest.raises(VaultError, match="not a secaudit vault file"):
        vault.get("SHOP_PASS")


@pytest.mark.parametrize("bits", [0o640, 0o604, 0o660])
def test_key_file_open_to_others_is_refused(vault, bits):
    vault.set("SHOP_PASS", SECRET)
    v._cache.clear()
    vault.key_file.chmod(bits)
    with pytest.raises(VaultError, match="chmod 600"):
        vault.get("SHOP_PASS")


@pytest.mark.parametrize("content", ["not base64 !!", base64.urlsafe_b64encode(b"short").decode()])
def test_malformed_key_file_is_refused(vault, content):
    vault.key_file.parent.mkdir(parents=True, exist_ok=True)
    vault.key_file.write_text(content)
    vault.key_file.chmod(0o600)
    with pytest.raises(VaultError, match="master key file"):
        vault.set("SHOP_PASS", "x")


def test_key_file_location(monkeypatch, tmp_path):
    monkeypatch.delenv("SECAUDIT_MASTER_KEY_FILE")
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "xdg"))
    assert v.default_key_file() == tmp_path / "xdg" / "secaudit" / "master.key"
    monkeypatch.setenv("SECAUDIT_MASTER_KEY_FILE", str(tmp_path / "elsewhere.key"))
    assert v.default_key_file() == tmp_path / "elsewhere.key"


def test_key_inside_the_workspace_is_flagged(ws):
    assert Vault(ws, ws / "master.key").key_inside_workspace() is True
    assert Vault(ws).key_inside_workspace() is False


# -- input -----------------------------------------------------------------------------------------------------
@pytest.mark.parametrize("name", ["lower", "1ABC", "A-B", "A B", "", "A" * 65, "ÄB"])
def test_invalid_names(vault, name):
    with pytest.raises(VaultError, match="invalid name"):
        vault.set(name, "x")


@pytest.mark.parametrize("value", ["", "line\nbreak", "tab\there", "nul\x00", "x" * (v.MAX_VALUE_BYTES + 1)])
def test_invalid_values(vault, value):
    with pytest.raises(VaultError):
        vault.set("SHOP_PASS", value)
    assert not vault.path.exists()


def test_unicode_and_spaces_survive(vault):
    vault.set("SHOP_PASS", "pässwörd mit Leerzeichen ✓")
    assert vault.get("SHOP_PASS") == "pässwörd mit Leerzeichen ✓"


# -- resolution -------------------------------------------------------------------------------------------------
def test_environment_wins_over_the_vault(vault, monkeypatch):
    vault.set("SHOP_PASS", "from-vault")
    lookup = v.env_lookup(vault.workspace)
    assert lookup("SHOP_PASS") == "from-vault"
    monkeypatch.setenv("SHOP_PASS", "from-env")
    assert lookup("SHOP_PASS") == "from-env"
    monkeypatch.setenv("SHOP_PASS", "")
    assert lookup("SHOP_PASS") == ""                        # set-but-empty is still "set", as before the vault existed
    assert lookup("UNKNOWN_ONE") is None


def test_infrastructure_names_are_never_served_from_the_vault(vault):
    vault.set("AWS_SECRET_ACCESS_KEY", "x")                 # the vault itself does not judge names; the lookup does
    vault.set(v.ANTHROPIC_KEY, "sk-ant-api03-abcdefgh")
    lookup = v.env_lookup(vault.workspace)
    assert lookup("AWS_SECRET_ACCESS_KEY") is None
    assert lookup("ANTHROPIC_API_KEY") is None              # a target can't read it through ${ANTHROPIC_API_KEY}
    assert v.anthropic_api_key(vault.workspace) == "sk-ant-api03-abcdefgh"


def test_anthropic_key_prefers_the_environment(vault, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    assert v.anthropic_api_key(vault.workspace) is None
    vault.set(v.ANTHROPIC_KEY, "sk-ant-from-vault")
    assert v.anthropic_api_key(vault.workspace) == "sk-ant-from-vault"
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-from-env")
    assert v.anthropic_api_key(vault.workspace) == "sk-ant-from-env"


def test_infra_list_is_the_one_the_config_policy_uses():
    from secaudit.services import config_files
    assert config_files.ENV_DENY is v.INFRA_ENV
