import json
from pathlib import Path

import jsonschema

from secaudit.cli.commands.schema import finding_schema

ROOT = Path(__file__).parent.parent.parent


def test_exported_schema_is_current_and_validates_real_findings():
    on_disk = json.loads((ROOT / "schemas" / "finding.v1.json").read_text())
    assert on_disk == json.loads(json.dumps(finding_schema(), sort_keys=True)), \
        "schemas/finding.v1.json is stale: run `secaudit schema > schemas/finding.v1.json`"
    from tests.unit.test_report import real_findings
    for f in real_findings()[:30]:
        jsonschema.validate(json.loads(f.model_dump_json()), on_disk)
