import { http, HttpResponse } from "msw";
import { setupServer } from "msw/node";
import type { FindingList, PortfolioRow, SystemInfo, TargetRow } from "@/lib/types";

export const info: SystemInfo = {
  version: "0.1.0", configured: true, config_path: "/x/secaudit.yaml", config_error: null, workspace: "/x/.secaudit", init_dir: "/x", python: "3.14",
  platform: "linux", running_jobs: 0,
  settings: { read_only: false, expose_raw: false, max_jobs: 1, host: "127.0.0.1", port: 8765, allow_cidrs: ["127.0.0.0/8"], allowed_hosts: ["localhost"], confirm_timeout_minutes: 15, secrets_remote_write: false },
};

export const targets: TargetRow[] = [
  { key: "shop", id: "shop", name: "Shop", environment: "staging", exposure: "internal", valid_until: "2099-01-01", status: "ok", reasons: [], notes: [], error: null, allow_active: true, stages: ["repo", "web"] },
  { key: "old", id: "old", name: "Old", environment: "local", exposure: "local", valid_until: "2099-01-01", status: "BLOCKED", reasons: ["web.base_url: x is not in scope.allow"], notes: [], error: null, allow_active: false, stages: ["repo"] },
];

export const portfolio: PortfolioRow[] = [
  { app: "shop", run_id: "R2", started: new Date().toISOString(), profile: "passive", critical: 1, high: 2, medium: 0, low: 0, info: 0, total: 3, new: 1, fixed: 0, gaps: ["zap"], trend: [2, 3], report: "" },
];

export const findings: FindingList = {
  run_id: "R2", app_id: "shop", total: 2,
  facets: { effective_severity: { high: 1, low: 1 }, category: { sast: 2 }, tool: { semgrep: 2 }, status: { open: 2 }, verdict: { none: 2 } },
  items: [
    { fingerprint: "v1:a", title: "SQL injection", category: "sast", severity: "high", effective_severity: "high", status: "open", tool: "semgrep", rule_id: "r1", location: "a.php:3", location_kind: "code", cwe: [], vuln_ids: [], occurrences: 1, first_seen: null, last_seen: null, is_new: true, verdict: null, triaged: false, overridden: false, confidence: null },
    { fingerprint: "v1:b", title: "Weak hash", category: "sast", severity: "low", effective_severity: "low", status: "open", tool: "semgrep", rule_id: "r2", location: "b.php:9", location_kind: "code", cwe: [], vuln_ids: [], occurrences: 1, first_seen: null, last_seen: null, is_new: false, verdict: null, triaged: false, overridden: false, confidence: null },
  ],
};

export const handlers = [
  http.get("*/api/v1/system/info", () => HttpResponse.json(info)),
  http.get("*/api/v1/targets", () => HttpResponse.json(targets)),
  http.get("*/api/v1/portfolio", () => HttpResponse.json(portfolio)),
  http.get("*/api/v1/jobs", () => HttpResponse.json([])),
  http.get("*/api/v1/suppressions-overview", () => HttpResponse.json([])),
  http.get("*/api/v1/system/doctor", () => HttpResponse.json({ anthropic_credentials: false, docker: true, tools: [], warnings: [], notes: [], problems: 0, pdf_engine: null, config_path: "", config_error: null, scope_entries: 1 })),
  http.get("*/api/v1/runs", () => HttpResponse.json({ total: 0, items: [] })),
];

export const server = setupServer(...handlers);
