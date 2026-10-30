"""Strict pydantic models for the global config and per-app target files."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

Severity = Literal["info", "low", "medium", "high", "critical"]
Environment = Literal["local", "staging", "production"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


# ---------------------------------------------------------------- global config
class ScopeEntry(_Strict):
    host: str | None = None
    cidr: str | None = None
    ports: list[int] | None = None

    @model_validator(mode="after")
    def _one_of(self) -> ScopeEntry:
        if bool(self.host) == bool(self.cidr):
            raise ValueError("exactly one of 'host' or 'cidr' is required")
        return self


class ScopeConfig(_Strict):
    allow: list[ScopeEntry]
    deny: list[ScopeEntry] = Field(default_factory=list)
    dns_check_resolved_ips: bool = True
    egress_proxy: bool = True

    @field_validator("allow")
    @classmethod
    def _not_empty(cls, v: list[ScopeEntry]) -> list[ScopeEntry]:
        if not v:
            raise ValueError("scope.allow must not be empty (refusing to run without an allowlist)")
        return v


class ReportConfig(_Strict):
    language: Literal["de", "en"] = "de"
    formats: list[Literal["md", "html", "pdf", "json", "sarif"]] = ["md", "html", "json", "sarif"]


class SemgrepConfig(_Strict):
    configs: list[str] = ["p/default", "p/php", "p/javascript", "p/typescript", "p/owasp-top-ten"]


class NucleiConfig(_Strict):
    severity: list[Severity] = ["low", "medium", "high", "critical"]
    include_tags: list[str] = ["exposure", "misconfig", "tech", "cors", "php", "symfony", "vuejs"]
    exclude_tags_passive: list[str] = ["dos", "fuzz", "intrusive", "bruteforce", "default-login"]


class ZapConfig(_Strict):
    spider_minutes: int = Field(2, ge=1, le=60)
    ajax_minutes: int = Field(2, ge=1, le=60)
    passive_wait_minutes: int = Field(2, ge=1, le=30)
    active_minutes: int = Field(10, ge=1, le=240)


class ToolsConfig(_Strict):
    prefer: Literal["native", "docker"] = "native"
    images: dict[str, str] = Field(default_factory=lambda: {
        "zap": "ghcr.io/zaproxy/zaproxy:stable@sha256:781a2bdaea47324e7bab583e2263f21d257b0aee61ed51521a5be45f5f5081ef",
        "testssl": "drwetter/testssl.sh:3.2@sha256:e5827c54b65fb4effd06878b4ff1577ef27385252cfa033d311281be23925587",
    })
    semgrep: SemgrepConfig = SemgrepConfig()
    nuclei: NucleiConfig = NucleiConfig()
    zap: ZapConfig = ZapConfig()

    @field_validator("images")
    @classmethod
    def _image_names(cls, v: dict[str, str]) -> dict[str, str]:
        for k, img in v.items():
            if not img or img.startswith("-") or any(c.isspace() for c in img):
                raise ValueError(f"{k}: not a valid image reference (no leading '-', no whitespace)")
        return v

    timeouts_s: dict[str, int] = Field(default_factory=lambda: {
        "semgrep": 1200, "gitleaks": 600, "trivy": 900, "grype": 900,
        "testssl": 600, "nuclei": 1800, "zap_passive": 1800, "zap_active": 7200,
    })


class TriageConfig(_Strict):
    model: str = "claude-opus-5-5"
    effort: Literal["low", "medium", "high", "xhigh", "max"] = "medium"
    min_severity: Severity = "low"
    max_findings: int = Field(200, ge=1)
    max_cost_usd: float = Field(5.0, gt=0)
    group_size: int = Field(8, ge=1, le=10)   # keeps one response within the 16k non-streaming output ceiling
    concurrency: int = Field(4, ge=1, le=16)
    send_code_snippets: bool = True
    send_http_evidence: bool = True
    fallbacks: bool = True                  # server-side refusal fallbacks (beta server-side-fallback-2026-07-01)
    # USD per million tokens (Claude Opus 5.5 list prices; adjust when you change the model)
    price_input: float = 4.0
    price_output: float = 20.0
    price_cache_write: float = 5.0
    price_cache_read: float = 0.2
    batch_discount: float = 0.5


class WebUiConfig(_Strict):
    """Settings of `secaudit web`. CLI flags override these. There is no user authentication: access is
    restricted by bind address, client CIDRs and Host/Origin checks (see PLAN-WEBUI.md §4)."""
    host: str = "127.0.0.1"
    port: int = Field(8765, ge=1, le=65535)
    allow_cidrs: list[str] = ["127.0.0.0/8", "::1/128"]    # clients outside these networks get 403
    allowed_hosts: list[str] = []                           # extra Host header values (DNS-rebinding protection)
    max_jobs: int = Field(1, ge=1, le=8)                    # scans/jobs running at the same time
    read_only: bool = False                                 # block config/target/suppression/override edits
    expose_raw: bool = False                                # allow downloading raw scanner output (unredacted!) via the UI
    env_allowlist: list[str] = []                           # if set: targets written via the UI may only reference these ${VARS}
    confirm_timeout_minutes: int = Field(15, ge=1, le=240)  # unanswered triage-cost question counts as "no"
    secrets_remote_write: bool = False                      # let clients other than loopback set/delete vault entries


class GlobalConfig(_Strict):
    version: Literal[1] = 1
    workspace: Path = Path("./.secaudit")
    targets_dir: Path = Path("./targets")
    report: ReportConfig = ReportConfig()
    fail_on: Literal["none", "info", "low", "medium", "high", "critical"] = "high"
    gate_uses: Literal["raw", "triaged"] = "raw"
    max_run_minutes: int = Field(120, ge=1, le=1440)   # total wall-clock budget of one scan
    scope: ScopeConfig
    tools: ToolsConfig = ToolsConfig()
    triage: TriageConfig = TriageConfig()
    webui: WebUiConfig = WebUiConfig()


# ---------------------------------------------------------------- target config
class AuthConfig(_Strict):
    type: Literal["none", "bearer_static", "cookie_static", "json_login", "form_login"] = "none"
    login_url: str | None = None
    username: str | None = None
    password: str | None = None
    token: str | None = None
    cookie: str | None = None
    username_field: str = "_username"       # Symfony form_login default (json_login: set "username")
    password_field: str = "_password"  # noqa: S105 - field *name*, not a secret
    csrf_field: str | None = None
    token_json_path: str | None = None      # json_login: dotted path of the token in the response
    verify_path: str | None = None          # page that is only reachable when logged in
    logged_in_indicator: str | None = None  # text expected on verify_path

    @model_validator(mode="after")
    def _required_fields(self) -> AuthConfig:
        need = {
            "bearer_static": ["token"],
            "cookie_static": ["cookie"],
            "json_login": ["login_url", "username", "password"],
            "form_login": ["login_url", "username", "password"],
        }.get(self.type, [])
        missing = [f for f in need if not getattr(self, f)]
        if missing:
            raise ValueError(f"auth.type={self.type} requires: {', '.join(missing)}")
        return self


class AuthorizationConfig(_Strict):
    statement: str = Field(min_length=3)
    valid_until: date


class RepoConfig(_Strict):
    path: Path
    exclude: list[str] = Field(default_factory=lambda: [
        "vendor/", "node_modules/", "var/", ".git/", ".venv/", "__pycache__/", ".pytest_cache/", ".mypy_cache/",
        ".ruff_cache/", ".idea/"])
    history: bool = True


class WebConfig(_Strict):
    base_url: str
    openapi: str | None = None
    spa: bool = False
    exclude_paths: list[str] = Field(default_factory=list)
    rate_limit_rps: Annotated[int, Field(ge=1, le=100)] = 10
    auth: AuthConfig = AuthConfig()


class TlsConfig(_Strict):
    endpoints: list[str] = Field(default_factory=list)


class TargetConfig(_Strict):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]*$")
    name: str
    environment: Environment
    exposure: Literal["internet", "internal", "local"] = "internal"
    data_classes: list[str] = Field(default_factory=list)
    authorization: AuthorizationConfig
    allow_active: bool = False
    allow_production_passive: bool = False
    repo: RepoConfig | None = None
    images: list[str] = Field(default_factory=list)
    web: WebConfig | None = None
    tls: TlsConfig = TlsConfig()
    context_notes: str = ""

    @model_validator(mode="after")
    def _rules(self) -> TargetConfig:
        if self.allow_active and self.environment == "production":
            raise ValueError("allow_active is forbidden for environment=production")
        if not (self.repo or self.images or self.web or self.tls.endpoints):
            raise ValueError("target defines nothing to scan (repo/images/web/tls)")
        return self
