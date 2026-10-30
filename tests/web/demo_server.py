"""A secaudit web server with realistic demo data and fake scanners (no real tools, no network).

Used for the Playwright end-to-end tests and for looking at the UI:
    python -m tests.web.demo_server /tmp/demo 8799
"""

from __future__ import annotations

import asyncio
import os
import sys
import tempfile
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import uvicorn

from secaudit.config.loader import load_global, load_target
from secaudit.findings import fingerprint as fp
from secaudit.findings.models import (
    CodeLocation,
    DependencyLocation,
    Finding,
    HttpLocation,
    Source,
    TlsLocation,
)
from secaudit.logging import Output
from secaudit.pipeline.orchestrator import run_target
from secaudit.scanners.base import ScanContext, Scanner, ScannerResult
from secaudit.triage.schemas import TriageRecord, TriageResult
from secaudit.web.app import create_app

PAUSE = float(os.environ.get("DEMO_PAUSE", "0.2"))      # seconds each fake scanner takes (raise it to watch a live job)

GLOBAL = """# secaudit demo configuration
version: 1
workspace: ./.secaudit
targets_dir: ./targets
fail_on: high
scope:
  allow:
    - host: localhost
    - host: "*.staging.example.com"
      ports: [443]
triage:
  max_cost_usd: 5.0
"""

TARGET = """# {name} (demo)
id: {tid}
name: {name}
environment: {env}
exposure: internal
data_classes: [personal_data]
authorization:
  statement: Eigene Anwendung (Demo)
  valid_until: {until}
repo:
  path: {repo}
{web}"""

WEB = """web:
  base_url: http://localhost:8088
  spa: true
  auth:
    type: none
tls:
  endpoints: []
"""


def triage(fingerprint: str, verdict: str, sev: str, summary: str, patch: str | None = None) -> TriageRecord:
    return TriageRecord(model="claude-opus-5-5", result=TriageResult.model_validate({
        "fingerprint": fingerprint, "verdict": verdict, "confidence": "high", "adjusted_severity": sev,
        "severity_rationale": "Erreichbar ohne Login; Eingabe gelangt ungefiltert in die Abfrage.",
        "risk": {"preconditions": "Keine", "attack_surface": "internet", "auth_required": False,
                 "impact": "Auslesen und Verändern von Kundendaten."},
        "reachability": "reachable", "root_cause": "Parameter wird per String-Konkatenation in SQL eingebaut.",
        "fix": {"summary": summary, "steps": ["Prepared Statement verwenden", "Eingabe validieren", "Test ergänzen"],
                "patch_suggestion": patch, "effort": "S"},
        "duplicates_of": [], "injection_suspected": False, "reviewer_notes": ""}))


def code(rule: str, path: str, line: int, title: str, sev: str, snippet: str, **kw: Any) -> Finding:
    return Finding(fingerprint=fp.sast(rule, path, snippet), category="sast", title=title, severity=sev,  # type: ignore[arg-type]
                   description=kw.pop("description", f"{title}. Die Regel {rule} hat dieses Muster erkannt."),
                   sources=[Source(tool="semgrep", tool_version="1.179", rule_id=rule)], cwe=kw.pop("cwe", []),
                   location=CodeLocation(path=path, start_line=line, snippet=snippet), evidence=snippet,
                   remediation="Siehe Regel-Dokumentation.", **kw)


class FakeSemgrep(Scanner):
    name, tool = "semgrep", "semgrep"
    wave = 1

    def skip_reason(self, ctx: ScanContext) -> str | None: return None
    def not_applicable(self, ctx: ScanContext) -> str | None: return None

    async def run(self, ctx: ScanContext) -> ScannerResult:
        await asyncio.sleep(PAUSE)
        sql = code("php.doctrine.sql-concat", "src/Repository/OrderRepository.php", 42,
                   "SQL-Injection: Konkatenation in Doctrine-Abfrage", "high",
                   '$qb->where("o.customer = " . $request->get("id"));', cwe=["CWE-89"], owasp=["A03:2021"])
        sql.triage = triage(sql.fingerprint, "true_positive", "critical", "Parameter binden statt konkatenieren",
                            "-$qb->where(\"o.customer = \" . $id);\n+$qb->where('o.customer = :id')->setParameter('id', $id);")
        fs = [
            sql,
            code("vue.v-html", "assets/components/Comment.vue", 17, "Vue: v-html mit Benutzereingabe", "medium", '<div v-html="comment.body"></div>', cwe=["CWE-79"]),
            code("twig.raw-filter", "templates/profile.html.twig", 8, "Twig |raw auf Request-Daten", "medium", "{{ app.request.get('bio')|raw }}", cwe=["CWE-79"]),
            code("symfony.csrf-disabled", "config/packages/framework.yaml", 12, "CSRF-Schutz deaktiviert", "low", "csrf_protection: false"),
            code("generic.todo-secret", "src/Legacy/Mailer.php", 5, "Hartkodierter Zugangsdaten-Platzhalter", "info", "$pass = 'changeme';"),
        ]
        if self.wave >= 2:
            fs.append(code("php.unserialize", "src/Cache/Loader.php", 30, "unserialize() auf Eingabedaten", "high", "unserialize($_COOKIE['state']);", cwe=["CWE-502"]))
        else:
            fs.append(code("php.weak-hash", "src/Security/Hasher.php", 9, "Schwacher Hash (md5)", "medium", "md5($password)", cwe=["CWE-327"]))
        return ScannerResult(self.name, "ok", fs, f"{len(fs)} Treffer", 0.2)


class FakeTrivy(Scanner):
    name, tool = "trivy", "trivy"

    def skip_reason(self, ctx: ScanContext) -> str | None: return None
    def not_applicable(self, ctx: ScanContext) -> str | None: return None

    async def run(self, ctx: ScanContext) -> ScannerResult:
        await asyncio.sleep(PAUSE)
        f = Finding(fingerprint=fp.dependency("composer", "symfony/http-kernel", "6.3.1", "CVE-2024-1234", "composer.lock"), category="dependency",
                    title="symfony/http-kernel: Offenlegung von Informationen (CVE-2024-1234)", severity="high",
                    description="Eine Schwachstelle erlaubt das Auslesen interner Header.", sources=[Source(tool="trivy", tool_version="0.75", rule_id="CVE-2024-1234")],
                    vuln_ids=["CVE-2024-1234"], cvss={"version": "3.1", "score": 7.5, "vector": "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"},  # type: ignore[arg-type]
                    location=DependencyLocation(ecosystem="composer", package="symfony/http-kernel", installed_version="6.3.1",
                                                fixed_versions=["6.3.9", "6.4.1"], manifest_path="composer.lock"),
                    references=["https://nvd.nist.gov/vuln/detail/CVE-2024-1234"], remediation="Auf 6.3.9 aktualisieren.")
        return ScannerResult(self.name, "ok", [f], "1 Treffer", 0.2)


class FakeTestssl(Scanner):
    name, tool, stage = "testssl", "testssl", "dast"

    def skip_reason(self, ctx: ScanContext) -> str | None: return None
    def not_applicable(self, ctx: ScanContext) -> str | None: return None

    async def run(self, ctx: ScanContext) -> ScannerResult:
        await asyncio.sleep(PAUSE)
        f = Finding(fingerprint=fp.tls("localhost", 8443, "TLS1_0"), category="tls", title="TLS 1.0 ist aktiviert", severity="medium",
                    sources=[Source(tool="testssl", rule_id="TLS1")], location=TlsLocation(host="localhost", port=8443),
                    description="Veraltetes Protokoll.", remediation="TLS 1.0/1.1 abschalten.")
        return ScannerResult(self.name, "ok", [f], "1 Treffer", 0.2)


class FakeNuclei(Scanner):
    name, tool, stage = "nuclei", "nuclei", "dast"

    def skip_reason(self, ctx: ScanContext) -> str | None: return None
    def not_applicable(self, ctx: ScanContext) -> str | None: return None

    async def run(self, ctx: ScanContext) -> ScannerResult:
        await asyncio.sleep(PAUSE)
        f = Finding(fingerprint=fp.dast("exposed-env", "GET", "localhost", "/.env", None), category="dast", title="Öffentlich erreichbare .env-Datei", severity="high",
                    sources=[Source(tool="nuclei", rule_id="exposed-env")], cwe=["CWE-200"],
                    location=HttpLocation(url="http://localhost:8088/.env", method="GET", normalized_path="/.env"),
                    evidence="HTTP/1.1 200 OK\nDATABASE_URL=***", description="Konfigurationsdatei ist abrufbar.", remediation="Zugriff im Webserver sperren.")
        return ScannerResult(self.name, "ok", [f], "1 Treffer", 0.2)


def hooks() -> dict[str, Any]:
    return {"scanners": [FakeSemgrep(), FakeTrivy()], "dast": [FakeTestssl(), FakeNuclei()]}


def build(root: Path, seed: bool = True) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "targets").mkdir(exist_ok=True)
    (root / "secaudit.yaml").write_text(GLOBAL)
    soon = (date.today() + timedelta(days=6)).isoformat()
    later = (date.today() + timedelta(days=200)).isoformat()
    for tid, name, env, until, web in (("shop", "Shop (Symfony + Vue)", "staging", soon, WEB), ("blog", "Blog", "local", later, ""),):
        (root / "targets" / f"{tid}.yaml").write_text(TARGET.format(tid=tid, name=name, env=env, until=until, repo=root, web=web))
    (root / "targets" / "shop.ignore.yaml").write_text("# bewusst akzeptiert\nsuppressions:\n  - fingerprint: 'v1:demo'\n    reason: Legacy-Code, wird 2027 ersetzt\n"
                                                      f"    expires: {(date.today() + timedelta(days=9)).isoformat()}\n")
    if seed and not (root / ".secaudit" / "secaudit.db").exists():
        cfg, _ = load_global(root / "secaudit.yaml")
        t, _ = load_target(root / "targets" / "shop.yaml")
        h = hooks()
        for wave in (1, 2):
            h["scanners"][0].wave = wave
            asyncio.run(run_target(cfg, t, "passive", {"sast", "dast"}, Output(silent=True), {}, root,
                                   h["scanners"], h["dast"]))
    return root


def main() -> None:
    root = build(Path(sys.argv[1] if len(sys.argv) > 1 else str(Path(tempfile.gettempdir()) / "secaudit-demo")))
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8799
    over: dict[str, Any] = {"port": port}
    if os.environ.get("DEMO_READONLY"):
        over["read_only"] = True
    if os.environ.get("DEMO_MAX_JOBS"):
        over["max_jobs"] = int(os.environ["DEMO_MAX_JOBS"])
    app = create_app(root / "secaudit.yaml", over, hooks=hooks())
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
