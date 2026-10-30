"""Read, validate, diff and write the YAML config files (secaudit.yaml, targets, ignore files).

Files are edited as *raw* YAML with ruamel (round-trip: comments and ordering survive). A loaded
GlobalConfig/TargetConfig must never be written back: it holds expanded ${ENV} values and absolute paths."""

from __future__ import annotations

import difflib
import hashlib
import io
import ipaddress
import os
import re
import tempfile
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from pydantic import ValidationError
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from secaudit.config.loader import _expand, plaintext_credential_warnings
from secaudit.config.models import GlobalConfig, TargetConfig
from secaudit.scope.gates import evaluate_gates
from secaudit.scope.guard import ScopeGuard
from secaudit.services.audit import web_audit
from secaudit.services.context import Ctx
from secaudit.services.errors import BadRequest, Conflict, NotFound, ValidationFailed
from secaudit.vault import INFRA_ENV, Vault, VaultError

ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]*$")
_ENV_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
_SENSITIVE = {"password", "token", "cookie", "secret"}
REDACTED = "<plaintext-redacted>"
Kind = str   # global | target | ignore-global | ignore-target


def _yaml() -> YAML:
    y = YAML()
    y.preserve_quotes = True
    y.indent(mapping=2, sequence=4, offset=2)
    y.width = 120
    return y


def parse_text(text: str) -> Any:
    try:
        doc = _yaml().load(text)
    except YAMLError as e:
        raise ValidationFailed([{"loc": "<yaml>", "msg": str(e).replace("\n", " ")[:300]}], "invalid YAML") from e
    return doc if doc is not None else _yaml().load("{}")


def dump_text(doc: Any) -> str:
    buf = io.StringIO()
    _yaml().dump(doc, buf)
    return buf.getvalue()


def to_plain(o: Any) -> Any:
    if isinstance(o, dict):
        return {str(k): to_plain(v) for k, v in o.items()}
    if isinstance(o, list):
        return [to_plain(v) for v in o]
    return o


def etag(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:16]


@dataclass
class Validation:
    ok: bool
    errors: list[dict[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)


def _pyd_errors(e: ValidationError) -> list[dict[str, str]]:
    return [{"loc": ".".join(str(x) for x in err["loc"]) or "<root>", "msg": str(err["msg"])} for err in e.errors()]


def env_status(text: str, ctx: Ctx | None = None) -> list[dict[str, Any]]:
    """Every ${VAR} the text references: is it set, and where from ("env" | "vault" | None). Never a value.
    Without ctx only the process environment is consulted."""
    vault_names: set[str] = set()
    if ctx is not None:
        try:
            vault_names = {e.name for e in Vault(ctx.workspace).entries()}
        except VaultError:
            pass            # a broken vault is reported by GET /secrets; here its names simply count as unset
    out: list[dict[str, Any]] = []
    for n in sorted(set(_ENV_REF.findall(text))):
        source = "env" if n in os.environ else ("vault" if n in vault_names and not INFRA_ENV.search(n) else None)
        out.append({"name": n, "set": source is not None, "source": source})
    return out


# -- paths ---------------------------------------------------------------------------------------------------------
def check_id(name: str) -> str:
    if not ID_RE.fullmatch(name):
        raise BadRequest(f"invalid id {name!r}: use lowercase letters, digits and '-'")
    return name


def path_for(ctx: Ctx, kind: Kind, name: str = "") -> Path:
    if kind == "global":
        return ctx.cfg_path
    if kind == "ignore-global":
        return ctx.config_dir / "secaudit.ignore.yaml"
    check_id(name)
    if kind == "ignore-target":
        return Path(ctx.cfg.targets_dir) / f"{name}.ignore.yaml"
    if kind == "target":
        for ext in ("yaml", "yml"):
            p = Path(ctx.cfg.targets_dir) / f"{name}.{ext}"
            if p.is_file():
                return p
        return Path(ctx.cfg.targets_dir) / f"{name}.yaml"
    raise BadRequest(f"unknown file kind {kind!r}")


def read_text(ctx: Ctx, kind: Kind, name: str = "") -> str:
    p = path_for(ctx, kind, name)
    if not p.is_file():
        if kind.startswith("ignore"):
            return "suppressions: []\n"
        raise NotFound(f"{kind} {name or p.name} not found")
    return p.read_text(encoding="utf-8")


# -- history / atomic write ---------------------------------------------------------------------------------------
def _hist_dir(ctx: Ctx, kind: Kind, name: str) -> Path:
    return ctx.workspace / "config-history" / (kind if not name else f"{kind}-{name}")


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y%m%dT%H%M%S%fZ")


def _backup(ctx: Ctx, kind: Kind, name: str, old_text: str, suffix: str = "yaml") -> None:
    d = _hist_dir(ctx, kind, name)
    d.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(d, 0o700)
    f = d / f"{_stamp()}.{suffix}"
    fd = os.open(f, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(old_text)


def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    mode = (path.stat().st_mode & 0o777) if path.exists() else 0o644
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def unified_diff(old: str, new: str, name: str = "config") -> str:
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), f"{name} (current)", f"{name} (new)"))


def _write(ctx: Ctx, kind: Kind, name: str, new_text: str, base_etag: str | None, actor: dict[str, Any] | None,
           must_exist: bool | None = None, extra_audit: dict[str, Any] | None = None) -> dict[str, Any]:
    p = path_for(ctx, kind, name)
    exists = p.is_file()
    if must_exist is True and not exists:
        raise NotFound(f"{kind} {name or p.name} not found")
    if must_exist is False and exists:
        raise Conflict(f"{kind} {name} already exists")
    old = p.read_text(encoding="utf-8") if exists else ""
    if base_etag is not None and exists and etag(old) != base_etag:
        raise Conflict("the file was changed by someone else; reload and merge")
    diff = unified_diff(old, new_text, p.name)
    if exists and old != new_text:
        _backup(ctx, kind, name, old)
    atomic_write(p, new_text)
    web_audit(ctx.workspace, f"write:{kind}", actor, file=str(p), diff=diff, **(extra_audit or {}))
    return {"path": str(p), "etag": etag(new_text), "diff": diff, "changed": old != new_text}


# -- global config -----------------------------------------------------------------------------------------------
def _scope_entries(plain: dict[str, Any]) -> dict[str, list[str]]:
    scope = plain.get("scope") or {}
    out: dict[str, list[str]] = {}
    for key in ("allow", "deny"):
        out[key] = sorted(repr(sorted((k, str(v)) for k, v in e.items())) if isinstance(e, dict) else repr(e)
                          for e in (scope.get(key) or []))
    return out


def scope_changes(old_text: str, new_text: str) -> dict[str, dict[str, list[str]]]:
    try:
        old = _scope_entries(to_plain(parse_text(old_text)))
        new = _scope_entries(to_plain(parse_text(new_text)))
    except ValidationFailed:
        return {}
    ch: dict[str, dict[str, list[str]]] = {}
    for key in ("allow", "deny"):
        added = [e for e in new[key] if e not in old[key]]
        removed = [e for e in old[key] if e not in new[key]]
        if added or removed:
            ch[key] = {"added": added, "removed": removed}
    return ch


# Settings that decide what the *server* may touch or who may reach it. Editing the scan scope is the point of the UI;
# these would turn an HTTP request into container execution, arbitrary file reads or a persistent access change.
IMAGE_PINNED = re.compile(r"^[a-z0-9][a-z0-9._/-]*(:[\w.-]+)?@sha256:[0-9a-f]{64}$")
WEBUI_LOCKED = ("host", "port", "allow_cidrs", "allowed_hosts", "read_only", "expose_raw", "env_allowlist",
                "secrets_remote_write")


def host_level_errors(old_text: str, new_text: str, config_dir: Path) -> list[dict[str, str]]:
    try:
        new = GlobalConfig.model_validate(to_plain(parse_text(new_text)))
    except (ValidationError, ValidationFailed):
        return []                                           # reported by the normal validation
    try:
        old = GlobalConfig.model_validate(to_plain(parse_text(old_text)))
    except (ValidationError, ValidationFailed):
        old = None
    errs: list[dict[str, str]] = []
    base = config_dir.resolve()
    for key in ("workspace", "targets_dir"):
        nv, ov = getattr(new, key), getattr(old, key) if old else None
        if nv != ov and not (base / Path(nv).expanduser()).resolve().is_relative_to(base):
            errs.append({"loc": key, "msg": "must stay inside the directory of secaudit.yaml (change it on the server)"})
    old_images = old.tools.images if old else {}
    for name, img in new.tools.images.items():
        if img != old_images.get(name) and not IMAGE_PINNED.fullmatch(img):
            errs.append({"loc": f"tools.images.{name}", "msg": "images changed through the UI must be pinned by digest "
                                                                "(repo[:tag]@sha256:<64 hex>)"})
    for key in WEBUI_LOCKED:
        if old is not None and getattr(new.webui, key) != getattr(old.webui, key):
            errs.append({"loc": f"webui.{key}", "msg": "access settings of the web UI can only be changed on the server"})
    return errs


def validate_global(text: str, current_text: str | None = None, config_dir: Path | None = None) -> Validation:
    try:
        plain = to_plain(parse_text(text))
    except ValidationFailed as e:
        return Validation(False, e.errors)
    if not isinstance(plain, dict):
        return Validation(False, [{"loc": "<root>", "msg": "top level must be a mapping"}])
    warnings = plaintext_credential_warnings(plain)
    try:
        cfg = GlobalConfig.model_validate(plain)
    except ValidationError as e:
        return Validation(False, _pyd_errors(e), warnings)
    errors: list[dict[str, str]] = []
    if current_text is not None and config_dir is not None:
        errors += host_level_errors(current_text, text, config_dir)
    for sect in ("allow", "deny"):
        for i, ent in enumerate(getattr(cfg.scope, sect)):
            if ent.cidr:
                try:
                    net = ipaddress.ip_network(ent.cidr, strict=False)
                except ValueError as ex:
                    errors.append({"loc": f"scope.{sect}.{i}.cidr", "msg": str(ex)})
                    continue
                if sect == "allow" and net.prefixlen < 16 and net.version == 4:
                    warnings.append(f"scope.allow.{i}.cidr: very broad network {net} ({net.num_addresses} addresses)")
            if ent.host in ("*", "*.*") and sect == "allow":
                warnings.append(f"scope.allow.{i}.host: wildcard allows (almost) everything")
            for port in ent.ports or []:
                if not 1 <= port <= 65535:
                    errors.append({"loc": f"scope.{sect}.{i}.ports", "msg": f"invalid port {port}"})
    return Validation(not errors, errors, warnings)


def read_global(ctx: Ctx) -> dict[str, Any]:
    text = ctx.cfg_path.read_text(encoding="utf-8")
    return {"path": str(ctx.cfg_path), "text": text, "etag": etag(text), "warnings": ctx.warnings}


def write_global(ctx: Ctx, text: str, base_etag: str | None, actor: dict[str, Any] | None) -> dict[str, Any]:
    old = ctx.cfg_path.read_text(encoding="utf-8")
    v = validate_global(text, old, ctx.config_dir)
    if not v.ok:
        raise ValidationFailed(v.errors)
    res = _write(ctx, "global", "", text, base_etag, actor, must_exist=True,
                 extra_audit={"scope_changes": scope_changes(old, text)})
    res["warnings"] = v.warnings
    res["scope_changes"] = scope_changes(old, text)
    return res


# -- targets -----------------------------------------------------------------------------------------------------
def redact_plaintext(text: str) -> tuple[str, bool]:
    """Replace literal credentials by a marker (comments stay). The marker is rejected on save."""
    doc = parse_text(text)
    found = False

    def walk(o: Any) -> None:
        nonlocal found
        if isinstance(o, dict):
            for k, v in o.items():
                if k in _SENSITIVE and isinstance(v, str) and v and not _ENV_REF.fullmatch(v):
                    o[k] = REDACTED
                    found = True
                else:
                    walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(doc)
    return (dump_text(doc) if found else text), found


# ${VAR} is expanded with the server's environment. Files written through the web UI may therefore only use it where
# credentials belong; otherwise `name: ${ANTHROPIC_API_KEY}` would show the secret in every target listing.
ENV_ALLOWED_PATHS = {("web", "auth", k) for k in ("username", "password", "token", "cookie")}
ENV_DENY = INFRA_ENV      # one list: the vault never serves these names to a ${VAR} either


def env_policy_errors(o: Any, path: tuple[str, ...] = (), allow: list[str] | None = None) -> list[dict[str, str]]:
    errs: list[dict[str, str]] = []
    if isinstance(o, dict):
        for k, v in o.items():
            errs += env_policy_errors(v, (*path, str(k)), allow)
    elif isinstance(o, list):
        for i, v in enumerate(o):
            errs += env_policy_errors(v, (*path, str(i)), allow)
    elif isinstance(o, str):
        names = _ENV_REF.findall(o)
        loc = ".".join(path)
        if names and path not in ENV_ALLOWED_PATHS:
            errs.append({"loc": loc, "msg": "${ENV} references are only allowed in the web.auth credential fields "
                                            "(username, password, token, cookie)"})
        for n in names:
            if ENV_DENY.search(n) or (allow and n not in allow):
                errs.append({"loc": loc, "msg": f"the environment variable {n} may not be referenced from a target"
                                                + (" (webui.env_allowlist)" if allow else "")})
    return errs


def validate_target(ctx: Ctx, text: str, expect_id: str | None = None) -> Validation:
    try:
        doc = parse_text(text)
    except ValidationFailed as e:
        return Validation(False, e.errors)
    plain = to_plain(doc)
    if not isinstance(plain, dict):
        return Validation(False, [{"loc": "<root>", "msg": "top level must be a mapping"}])
    errors: list[dict[str, str]] = []
    warnings = plaintext_credential_warnings(plain)
    errors += [{"loc": w.split(":")[0], "msg": "plaintext credential — use ${ENV_VAR}"} for w in warnings]
    errors += env_policy_errors(plain, allow=list(ctx.cfg.webui.env_allowlist))
    if REDACTED in text:
        errors.append({"loc": "<credentials>", "msg": "replace the redacted marker by a ${ENV_VAR} reference"})
    missing: list[str] = []
    expanded = _expand(plain, "", missing, "<unset>", ctx.env_lookup())
    try:
        t = TargetConfig.model_validate(expanded)
    except ValidationError as e:
        return Validation(False, errors + _pyd_errors(e), [], {"env": env_status(text, ctx)})
    if expect_id and t.id != expect_id:
        errors.append({"loc": "id", "msg": f"id {t.id!r} must equal the file name {expect_id!r}"})
    gate = evaluate_gates(t, ScopeGuard(ctx.cfg.scope), "passive")
    env = env_status(text, ctx)
    unset = [f"not set in the server's environment or the vault: ${{{e['name']}}}" for e in env if not e["set"]]
    return Validation(not errors, errors, unset,
                      {"gate": {"ok": gate.ok, "reasons": gate.reasons, "notes": gate.notes}, "env": env,
                       "id": t.id})


def read_target(ctx: Ctx, tid: str) -> dict[str, Any]:
    text = read_text(ctx, "target", tid)
    shown, has_plain = redact_plaintext(text)
    return {"id": tid, "path": str(path_for(ctx, "target", tid)), "text": shown, "etag": etag(text),
            "has_plaintext_credentials": has_plain, "env": env_status(text, ctx)}


def write_target(ctx: Ctx, tid: str, text: str, base_etag: str | None, actor: dict[str, Any] | None,
                 create: bool = False) -> dict[str, Any]:
    check_id(tid)
    v = validate_target(ctx, text, expect_id=tid)
    if not v.ok:
        raise ValidationFailed(v.errors)
    res = _write(ctx, "target", tid, text, base_etag, actor, must_exist=None if not create else False)
    res.update({"warnings": v.warnings, **v.extra})
    return res


def delete_target(ctx: Ctx, tid: str, actor: dict[str, Any] | None) -> dict[str, Any]:
    p = path_for(ctx, "target", tid)
    if not p.is_file():
        raise NotFound(f"target {tid} not found")
    _backup(ctx, "target", tid, p.read_text(encoding="utf-8"), suffix="deleted.yaml")
    p.unlink()
    web_audit(ctx.workspace, "delete:target", actor, file=str(p))
    return {"deleted": tid}


def duplicate_target(ctx: Ctx, src: str, new_id: str, actor: dict[str, Any] | None) -> dict[str, Any]:
    check_id(new_id)
    doc = parse_text(read_text(ctx, "target", src))
    doc["id"] = new_id
    if "name" in doc:
        doc["name"] = f"{doc['name']} (copy)"
    return write_target(ctx, new_id, dump_text(doc), None, actor, create=True)


# -- patching (form-based edits keep comments) --------------------------------------------------------------------
def merge_patch(doc: Any, patch: dict[str, Any]) -> None:
    """JSON-merge-patch on a ruamel document: dicts merge, lists/scalars replace, None deletes."""
    for k, v in patch.items():
        if v is None:
            doc.pop(k, None)
        elif isinstance(v, dict) and isinstance(doc.get(k), dict):
            merge_patch(doc[k], v)
        else:
            doc[k] = v


def patch_text(text: str, patch: dict[str, Any]) -> str:
    doc = parse_text(text)
    merge_patch(doc, patch)
    return dump_text(doc)


# -- history -----------------------------------------------------------------------------------------------------
def list_history(ctx: Ctx, kind: Kind, name: str = "") -> list[dict[str, str]]:
    d = _hist_dir(ctx, kind, name)
    if not d.is_dir():
        return []
    return [{"version": f.name, "size": str(f.stat().st_size), "deleted": str(f.name.endswith(".deleted.yaml"))}
            for f in sorted(d.iterdir(), reverse=True)]


def read_history(ctx: Ctx, kind: Kind, name: str, version: str) -> str:
    d = _hist_dir(ctx, kind, name)
    f = d / version
    if f.parent != d or not f.is_file():
        raise NotFound("history entry not found")
    return f.read_text(encoding="utf-8")


def restore(ctx: Ctx, kind: Kind, name: str, version: str, actor: dict[str, Any] | None) -> dict[str, Any]:
    text = read_history(ctx, kind, name, version)
    p = path_for(ctx, kind, name)
    if kind == "global":
        return write_global(ctx, text, None, actor)
    if kind == "target":
        return write_target(ctx, name, text, None, actor, create=not p.is_file())
    return _write(ctx, kind, name, text, None, actor)
