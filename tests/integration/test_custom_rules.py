import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration


@pytest.mark.skipif(not shutil.which("semgrep"), reason="semgrep missing")
def test_custom_semgrep_rules_pass_their_own_tests():
    rules = Path(__file__).parent.parent.parent / "rules" / "semgrep"
    r = subprocess.run(["semgrep", "--test", "--metrics=off", str(rules)], capture_output=True, text=True,
                       timeout=300, check=False)
    assert r.returncode == 0, r.stdout + r.stderr
