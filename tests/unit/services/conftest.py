from datetime import date, timedelta

import pytest

from secaudit.services.context import Ctx

GLOBAL = """# global config
version: 1  # keep me
workspace: ./.secaudit
targets_dir: ./targets
fail_on: high
scope:
  allow:
    - host: localhost
"""

TARGET = """# shop target
id: shop
name: Shop
environment: local
authorization:
  statement: mine
  valid_until: {until}
repo:
  path: {repo}
web:
  base_url: http://localhost:8088
  auth:
    type: form_login
    login_url: /login
    username: ${{SHOP_USER}}   # from env
    password: ${{SHOP_PASS}}
"""


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.delenv("SHOP_USER", raising=False)
    monkeypatch.delenv("SHOP_PASS", raising=False)
    (tmp_path / "targets").mkdir()
    (tmp_path / "secaudit.yaml").write_text(GLOBAL)
    until = (date.today() + timedelta(days=30)).isoformat()
    (tmp_path / "targets" / "shop.yaml").write_text(TARGET.format(until=until, repo=tmp_path))
    return Ctx.load(tmp_path / "secaudit.yaml")


@pytest.fixture
def target_text(ws):
    return (ws.config_dir / "targets" / "shop.yaml").read_text()
