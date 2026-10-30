"""Encrypted store for the credentials that targets reference as ${VAR}.

The web UI has no login and used to only *show* whether a ${VAR} was set in the server's environment. This
module lets the UI hold the values as well, without turning the UI into a place that can read them back:

  <workspace>/secrets.enc            AES-256-GCM, one authenticated blob, mode 0600
  ~/.config/secaudit/master.key      the 32-byte key, mode 0600, created on the first write
                                     (SECAUDIT_MASTER_KEY_FILE overrides the path, e.g. for systemd)

What this protects: a copy of the workspace (backup, support bundle, an accidental `git add`) holds no usable
secret, and other OS users cannot read either file. What it does not protect: code running as the same user,
which can read the key file and this process's memory — exactly as it could read the environment before.

Rules the rest of the code relies on:
  * values are write-only: nothing here, and nothing built on it, returns one to a client;
  * the process environment always wins over the vault (an explicit override must stay possible);
  * names matching INFRA_ENV are never served to a ${VAR} expansion, only ANTHROPIC_API_KEY has a dedicated reader;
  * a missing key next to an existing vault is an error, never a reason to create a new key and orphan the data.
"""

from __future__ import annotations

import base64
import contextlib
import fcntl
import json
import os
import re
import secrets
import stat
import tempfile
import threading
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from secaudit.masking import register_secrets

NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
MAX_VALUE_BYTES = 8192
ANTHROPIC_KEY = "ANTHROPIC_API_KEY"

# Names that belong to the host or to cloud/CI tooling. A target must never be fed from these: with a UI that can
# write targets, `password: ${AWS_SECRET_ACCESS_KEY}` would be a way to read them (config_files enforces the same list).
INFRA_ENV = re.compile(
    r"^(ANTHROPIC_|SECAUDIT_|AWS_|AZURE_|GOOGLE_|GCP_|GH_|GITHUB_|SSH_|DOCKER_)|^(PATH|HOME|USER|SHELL|LD_PRELOAD)$")

FORMAT = "secaudit-vault"
VERSION = 1
_AAD = b"secaudit-vault/v1"
_NONCE_BYTES = 12
_KEY_BYTES = 32

EnvLookup = Callable[[str], str | None]


class VaultError(Exception):
    """The vault or its key cannot be used. The message says what to do about it."""


def default_key_file() -> Path:
    override = os.environ.get("SECAUDIT_MASTER_KEY_FILE")
    if override:
        return Path(override).expanduser()
    base = os.environ.get("XDG_CONFIG_HOME")
    return (Path(base) if base else Path.home() / ".config") / "secaudit" / "master.key"


def check_name(name: str) -> str:
    if not NAME_RE.fullmatch(name):
        raise VaultError(f"invalid name {name!r}: use upper-case letters, digits and '_', starting with a letter (max 64)")
    return name


def check_value(value: str) -> str:
    if not value:
        raise VaultError("the value must not be empty")
    if len(value.encode()) > MAX_VALUE_BYTES:
        raise VaultError(f"the value is longer than {MAX_VALUE_BYTES} bytes")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise VaultError("the value must not contain control characters (line breaks, NUL, …)")
    return value


def _require_private(path: Path, what: str) -> None:
    st = path.stat()
    if not stat.S_ISREG(st.st_mode):
        raise VaultError(f"{what} {path} is not a regular file")
    if st.st_uid != os.geteuid():
        raise VaultError(f"{what} {path} belongs to another user")
    if st.st_mode & 0o077:
        raise VaultError(f"{what} {path} is accessible to group/others (mode {oct(st.st_mode & 0o777)}) — "
                         f"run: chmod 600 {path}")


def _read_key(path: Path) -> bytes:
    _require_private(path, "master key file")
    try:
        key = base64.urlsafe_b64decode(path.read_text(encoding="ascii").strip())
    except (ValueError, UnicodeDecodeError) as e:
        raise VaultError(f"master key file {path} is not valid (expected one line of urlsafe base64)") from e
    if len(key) != _KEY_BYTES:
        raise VaultError(f"master key file {path} must hold {_KEY_BYTES} bytes, found {len(key)}")
    return key


def _create_key(path: Path) -> bytes:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = secrets.token_bytes(_KEY_BYTES)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:                         # lost a race against another writer: use its key
        return _read_key(path)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(base64.urlsafe_b64encode(key).decode("ascii") + "\n")
    return key


@dataclass(frozen=True)
class Entry:
    name: str
    updated: str


_Records = dict[str, tuple[str, str]]               # name -> (value, updated ISO timestamp)
_cache: dict[Path, tuple[tuple[int, int, int], _Records]] = {}
_cache_lock = threading.Lock()


class Vault:
    def __init__(self, workspace: Path, key_file: Path | None = None) -> None:
        self.workspace = workspace
        self.path = workspace / "secrets.enc"
        self.key_file = key_file if key_file is not None else default_key_file()

    # -- reading ---------------------------------------------------------------------------------------------
    def exists(self) -> bool:
        return self.path.is_file()

    def key_inside_workspace(self) -> bool:
        try:
            self.key_file.resolve().relative_to(self.workspace.resolve())
        except ValueError:
            return False
        return True

    def _key(self, create: bool) -> bytes:
        if self.key_file.exists():
            return _read_key(self.key_file)
        if not create or self.exists():
            raise VaultError(
                f"the master key {self.key_file} is missing, so {self.path.name} cannot be decrypted. Restore the "
                f"key file (SECAUDIT_MASTER_KEY_FILE points elsewhere?) or, to start over, delete {self.path}.")
        return _create_key(self.key_file)

    def _decrypt(self, blob: bytes) -> _Records:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        try:
            doc = json.loads(blob)
            if doc["format"] != FORMAT or doc["v"] != VERSION:
                raise ValueError("unknown format")
            nonce, ct = base64.b64decode(doc["nonce"], validate=True), base64.b64decode(doc["ct"], validate=True)
        except (ValueError, KeyError, TypeError) as e:
            raise VaultError(f"{self.path} is not a secaudit vault file") from e
        try:
            plain = AESGCM(self._key(create=False)).decrypt(nonce, ct, _AAD)
        except InvalidTag as e:
            raise VaultError(f"{self.path.name} cannot be decrypted with the master key {self.key_file}: wrong key, or "
                             "the file was modified. Restore the matching key or delete the vault and enter the "
                             "values again.") from e
        try:
            entries = json.loads(plain)["entries"]
            return {n: (str(r["value"]), str(r["updated"])) for n, r in entries.items()}
        except (ValueError, KeyError, TypeError, AttributeError) as e:
            raise VaultError(f"{self.path.name} decrypted, but its content is malformed") from e

    def _records(self) -> _Records:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            return {}
        sig = (st.st_ino, st.st_mtime_ns, st.st_size)
        with _cache_lock:
            hit = _cache.get(self.path)
            if hit and hit[0] == sig:
                return hit[1]
        records = self._decrypt(self.path.read_bytes())
        with _cache_lock:
            _cache[self.path] = (sig, records)
        return records

    def entries(self) -> list[Entry]:
        return sorted((Entry(n, u) for n, (_, u) in self._records().items()), key=lambda e: e.name)

    def get(self, name: str) -> str | None:
        rec = self._records().get(name)
        return rec[0] if rec else None

    # -- writing ---------------------------------------------------------------------------------------------
    @contextlib.contextmanager
    def _locked(self) -> Iterator[None]:
        self.workspace.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(self.path.with_name(self.path.name + ".lock"), os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            os.close(fd)                            # closing releases the lock

    def _store(self, records: _Records) -> None:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        key = self._key(create=True)
        plain = json.dumps({"entries": {n: {"value": v, "updated": u} for n, (v, u) in sorted(records.items())}})
        nonce = os.urandom(_NONCE_BYTES)                # a fresh nonce for every write: the key is long-lived
        blob = json.dumps({"format": FORMAT, "v": VERSION, "alg": "AES-256-GCM",
                           "nonce": base64.b64encode(nonce).decode(),
                           "ct": base64.b64encode(AESGCM(key).encrypt(nonce, plain.encode(), _AAD)).decode()},
                          indent=2) + "\n"
        fd, tmp = tempfile.mkstemp(dir=self.workspace, prefix=".secrets-", suffix=".tmp")     # created 0600
        try:
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                fh.write(blob)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)
        except BaseException:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(tmp)
            raise

    def set(self, name: str, value: str) -> None:
        check_name(name)
        check_value(value)
        with self._locked():
            records = dict(self._records())
            records[name] = (value, datetime.now(UTC).isoformat(timespec="seconds"))
            self._store(records)
        register_secrets(value)

    def delete(self, name: str) -> bool:
        with self._locked():
            records = dict(self._records())
            if name not in records:
                return False
            del records[name]
            self._store(records)
        return True


# -- resolution used by the rest of the code ----------------------------------------------------------------------
def env_lookup(workspace: Path) -> EnvLookup:
    """Where ${VAR} in a target comes from: the process environment, else the vault (never for INFRA_ENV names).
    A broken vault raises VaultError, so the caller can say so instead of reporting the variable as merely unset."""
    vault = Vault(workspace)

    def lookup(name: str) -> str | None:
        value = os.environ.get(name)
        if value is not None:
            return value
        if INFRA_ENV.search(name):
            return None
        return vault.get(name)

    return lookup


def anthropic_api_key(workspace: Path) -> str | None:
    """ANTHROPIC_API_KEY from the environment, else the vault. None leaves the choice to the SDK (profiles, tokens)."""
    key = os.environ.get(ANTHROPIC_KEY) or Vault(workspace).get(ANTHROPIC_KEY)
    if key:
        register_secrets(key)
    return key or None
