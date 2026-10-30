import pytest


@pytest.fixture(autouse=True)
def _isolated_master_key(tmp_path_factory, monkeypatch):
    """No test may read or create the developer's real ~/.config/secaudit/master.key."""
    monkeypatch.setenv("SECAUDIT_MASTER_KEY_FILE", str(tmp_path_factory.mktemp("keys") / "master.key"))
