"""Every CLI command and option must have a counterpart in the web API (or an explicit reason why not).

The CLI tree is read live from Typer, so adding an option without mapping it here fails this test."""

from __future__ import annotations

import typer.main

from secaudit.cli.app import app as cli_app
from secaudit.web.app import create_app
from tests.web.conftest import NO_STATIC

A = "/api/v1"
Z = "client"        # handled in the browser / at server start, no endpoint needed

# (command path, parameter name) -> (HTTP method, route, "body:<field>" | "query:<name>" | "path" | "client: reason")
PARITY: dict[tuple[str, str], tuple[str, str, str]] = {
    # global options
    ("", "quiet"): ("-", "-", f"{Z}: log level filter in the live console (Ruhig/Normal/Ausführlich/Debug)"),
    ("", "verbose"): ("-", "-", f"{Z}: log level filter in the live console"),
    ("", "no_color"): ("-", "-", f"{Z}: not applicable in a browser (theme switch)"),
    ("", "config"): ("-", "-", f"{Z}: `secaudit web --config`; shown at GET /system/info"),
    ("", "version"): ("GET", f"{A}/system/info", "path"),
    # init / doctor / update / schema
    ("init", ""): ("POST", f"{A}/system/init", "path"),
    ("init", "force"): ("POST", f"{A}/system/init", "body:force"),
    ("doctor", ""): ("GET", f"{A}/system/doctor", "path"),
    ("update", ""): ("POST", f"{A}/system/update/check", "path"),
    ("update", "apply"): ("POST", f"{A}/system/update/apply", "path"),
    ("schema", ""): ("GET", f"{A}/schema/finding", "path"),
    # scan
    ("scan", ""): ("POST", f"{A}/scans", "path"),
    ("scan", "app"): ("POST", f"{A}/scans", "body:app"),
    ("scan", "all_targets"): ("POST", f"{A}/scans", "body:all_targets"),
    ("scan", "profile"): ("POST", f"{A}/scans", "body:profile"),
    ("scan", "stages"): ("POST", f"{A}/scans", "body:stages"),
    ("scan", "triage"): ("POST", f"{A}/scans", "body:triage"),
    ("scan", "triage_dry_run"): ("POST", f"{A}/scans", "body:triage_dry_run"),
    ("scan", "triage_mode"): ("POST", f"{A}/scans", "body:triage_mode"),
    ("scan", "baseline"): ("POST", f"{A}/scans", "body:baseline"),
    ("scan", "sarif_out"): ("POST", f"{A}/scans", "body:sarif_export"),
    ("scan", "dry_run"): ("POST", f"{A}/scans/plan", "path"),
    ("scan", "require_auth"): ("POST", f"{A}/scans", "body:require_auth"),
    ("scan", "yes"): ("POST", f"{A}/scans", "body:confirm_target_id"),   # --yes is replaced by UI confirmations
    # targets
    ("targets list", ""): ("GET", f"{A}/targets", "path"),
    ("targets validate", ""): ("GET", f"{A}/targets/{{tid}}", "path"),
    ("targets validate", "app"): ("GET", f"{A}/targets/{{tid}}", "path"),
    ("targets show", ""): ("GET", f"{A}/targets/{{tid}}", "path"),
    ("targets show", "app"): ("GET", f"{A}/targets/{{tid}}", "path"),
    # triage
    ("triage run", ""): ("POST", f"{A}/runs/{{ref}}/triage", "path"),
    ("triage run", "run"): ("POST", f"{A}/runs/{{ref}}/triage", "path"),
    ("triage run", "app"): ("POST", f"{A}/runs/{{ref}}/triage", "body:app"),
    ("triage run", "dry_run"): ("POST", f"{A}/runs/{{ref}}/triage", "body:dry_run"),
    ("triage run", "mode"): ("POST", f"{A}/runs/{{ref}}/triage", "body:mode"),
    ("triage run", "yes"): ("POST", f"{A}/jobs/{{job_id}}/confirm", "body:accept"),
    ("triage collect", ""): ("POST", f"{A}/runs/{{ref}}/triage/collect", "path"),
    ("triage collect", "run"): ("POST", f"{A}/runs/{{ref}}/triage/collect", "path"),
    ("triage collect", "app"): ("POST", f"{A}/runs/{{ref}}/triage/collect", "query:app"),
    ("triage accept", ""): ("POST", f"{A}/findings/{{fingerprint}}/accept", "path"),
    ("triage accept", "fingerprint"): ("POST", f"{A}/findings/{{fingerprint}}/accept", "path"),
    ("triage accept", "reason"): ("POST", f"{A}/findings/{{fingerprint}}/accept", "body:reason"),
    ("triage accept", "days"): ("POST", f"{A}/findings/{{fingerprint}}/accept", "body:days"),
    ("triage accept", "app"): ("POST", f"{A}/findings/{{fingerprint}}/accept", "body:app"),
    ("triage override", ""): ("PUT", f"{A}/findings/{{fingerprint}}/override", "path"),
    ("triage override", "fingerprint"): ("PUT", f"{A}/findings/{{fingerprint}}/override", "path"),
    ("triage override", "reason"): ("PUT", f"{A}/findings/{{fingerprint}}/override", "body:reason"),
    ("triage override", "severity"): ("PUT", f"{A}/findings/{{fingerprint}}/override", "body:severity"),
    ("triage override", "verdict"): ("PUT", f"{A}/findings/{{fingerprint}}/override", "body:verdict"),
    ("triage override", "app"): ("PUT", f"{A}/findings/{{fingerprint}}/override", "body:app"),
    # report / runs
    ("report generate", ""): ("POST", f"{A}/runs/{{ref}}/reports", "path"),
    ("report generate", "run"): ("POST", f"{A}/runs/{{ref}}/reports", "path"),
    ("report generate", "app"): ("POST", f"{A}/runs/{{ref}}/reports", "body:app"),
    ("report generate", "formats"): ("POST", f"{A}/runs/{{ref}}/reports", "body:formats"),
    ("report index", ""): ("POST", f"{A}/portfolio/index", "path"),
    ("runs list", ""): ("GET", f"{A}/runs", "path"),
    ("runs list", "app"): ("GET", f"{A}/runs", "query:app"),
    ("runs diff", ""): ("GET", f"{A}/runs/diff", "path"),
    ("runs diff", "old"): ("GET", f"{A}/runs/diff", "query:a"),
    ("runs diff", "new"): ("GET", f"{A}/runs/diff", "query:b"),
    ("runs diff", "app"): ("GET", f"{A}/runs/diff", "query:app"),
    ("runs prune", ""): ("POST", f"{A}/maintenance/prune", "path"),
    ("runs prune", "raw_older_than"): ("POST", f"{A}/maintenance/prune", "body:raw_older_than"),
    ("runs prune", "keep"): ("POST", f"{A}/maintenance/prune", "body:keep"),
    ("runs prune", "dry_run"): ("POST", f"{A}/maintenance/prune", "body:dry_run"),
    # the web server itself
    ("web", ""): ("-", "-", f"{Z}: this is the server"),
}
WEB_ONLY = {"host", "port", "allow_cidr", "allowed_host", "max_jobs", "read_only"}     # options of `secaudit web`


def walk(cmd, path: str = ""):          # duck-typed: Typer may ship its own click classes
    if hasattr(cmd, "commands"):
        for name, sub in cmd.commands.items():
            yield from walk(sub, f"{path} {name}".strip())
    else:
        yield path, cmd


def cli_surface() -> set[tuple[str, str]]:
    root = typer.main.get_command(cli_app)
    surface = {("", p.name) for p in root.params if p.name and p.name != "help"}
    for path, cmd in walk(root):
        surface.add((path, ""))
        surface |= {(path, p.name) for p in cmd.params if p.name and p.name != "help"}
    return surface


def openapi():
    return create_app(None, static_dir=NO_STATIC).openapi()


def resolve(schema: dict, ref: dict) -> dict:
    node = ref
    while "$ref" in node:
        node = schema["components"]["schemas"][node["$ref"].split("/")[-1]]
    return node


def body_fields(schema: dict, op: dict) -> set[str]:
    body = op.get("requestBody", {}).get("content", {}).get("application/json", {}).get("schema", {})
    return set(resolve(schema, body).get("properties", {})) if body else set()


def test_every_cli_command_and_option_is_mapped():
    surface = {s for s in cli_surface() if not (s[0] == "web" and s[1] in WEB_ONLY)}
    missing = sorted(surface - set(PARITY))
    assert not missing, f"CLI parameters without a web counterpart (add them to PARITY): {missing}"


def test_no_stale_entries():
    stale = sorted(set(PARITY) - cli_surface())
    assert not stale, f"PARITY entries for CLI parameters that no longer exist: {stale}"


def test_every_mapped_endpoint_and_field_exists():
    schema = openapi()
    problems: list[str] = []
    for (cmd, param), (method, route, how) in sorted(PARITY.items()):
        if how.startswith(Z):
            continue
        path = route.replace("{tid}", "{tid}").replace("{ref}", "{ref}")
        op = schema["paths"].get(path, {}).get(method.lower())
        if op is None:
            problems.append(f"{cmd} {param}: {method} {route} does not exist")
            continue
        if how.startswith("body:") and how[5:] not in body_fields(schema, op):
            problems.append(f"{cmd} {param}: {method} {route} has no body field {how[5:]!r}")
        if how.startswith("query:") and how[6:] not in {p["name"] for p in op.get("parameters", [])}:
            problems.append(f"{cmd} {param}: {method} {route} has no query parameter {how[6:]!r}")
    assert not problems, "\n".join(problems)


def test_scan_option_values_match_the_cli():
    """Enumerated values must be the same ones the CLI accepts."""
    schema = openapi()
    props = resolve(schema, {"$ref": "#/components/schemas/ScanBody"})["properties"]
    assert set(props["profile"]["enum"]) == {"passive", "active"}
    assert set(props["triage_mode"]["enum"]) == {"sync", "batch"}
    assert set(props["stages"]["items"]["enum"]) == {"sast", "dast"}
    rep = resolve(schema, {"$ref": "#/components/schemas/ReportBody"})["properties"]["formats"]
    fmts = {i for branch in rep["anyOf"] if "items" in branch for i in branch["items"]["enum"]}
    assert fmts == {"md", "html", "pdf", "json", "sarif"}
