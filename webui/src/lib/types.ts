import type { Severity } from "./utils";

export interface SystemInfo {
  version: string;
  configured: boolean;
  config_path: string | null;
  config_error: string | null;
  workspace: string | null;
  init_dir: string;
  python: string;
  platform: string;
  running_jobs: number;
  settings: {
    read_only: boolean; expose_raw: boolean; max_jobs: number; host: string; port: number;
    allow_cidrs: string[]; allowed_hosts: string[]; confirm_timeout_minutes: number; secrets_remote_write: boolean;
  };
}

export interface RunRow { run_id: string; app_id: string; started: string; status: string; findings: number }
export interface RunList { total: number; items: RunRow[] }

export interface ScannerInfo { name: string; status: string; detail: string; version?: string | null; duration_s: number }
export interface RunDetail {
  run_id: string; app_id: string; profile: string; started: string; finished: string | null; status: string;
  covered: string[];
  manifest: {
    scanners?: ScannerInfo[]; stages?: string[]; counts?: { findings: number };
    proxy?: { allowed: number; blocked: number; errors: number; blocked_hosts: Record<string, number>; circuit_breaker_tripped: boolean };
    auth?: { method: string; ok: boolean; detail: string };
    triage?: { triaged: number; cached: number; fallback: number; cost_usd: number; skipped: string | null; tokens: Record<string, number> } | null;
    warnings?: string[];
  };
  counts: Record<Severity | "total_open" | "suppressed", number>;
  diff: { previous_run: string | null; new: string[]; unchanged: number; fixed: { fingerprint: string; title: string; severity: Severity; category: string }[] };
  gaps: string[];
  artifacts: { name: string; size: number }[];
  batch_pending: boolean;
}

export interface FindingSummary {
  fingerprint: string; title: string; category: string; severity: Severity; effective_severity: Severity;
  status: "open" | "suppressed" | "fixed"; tool: string; rule_id: string; location: string; location_kind: string;
  cwe: string[]; vuln_ids: string[]; occurrences: number; first_seen: string | null; last_seen: string | null;
  is_new: boolean; verdict: string | null; triaged: boolean; overridden: boolean; confidence: string | null;
}
export interface FindingList {
  run_id: string; app_id: string; total: number; items: FindingSummary[];
  facets: Record<string, Record<string, number>>;
}

export interface TriageResult {
  verdict: string; confidence: string; adjusted_severity: Severity; severity_rationale: string;
  risk: { preconditions: string; attack_surface: string; auth_required: boolean; impact: string };
  reachability: string; root_cause: string;
  fix: { summary: string; steps: string[]; patch_suggestion: string | null; effort: string };
  duplicates_of: string[]; injection_suspected: boolean; reviewer_notes: string;
}
export interface FindingFull {
  fingerprint: string; title: string; description: string; category: string; severity: Severity;
  severity_original: string; confidence: string | null; status: string;
  sources: { tool: string; tool_version?: string; rule_id: string; rule_name?: string }[];
  cwe: string[]; owasp: string[]; vuln_ids: string[]; cvss: { version: string; score: number; vector?: string } | null;
  location: Record<string, any>; additional_locations: Record<string, any>[]; occurrences: number;
  evidence: string | null; remediation: string | null; references: string[]; tags: string[];
  suppression: { reason: string; expires: string; source: string } | null;
  first_seen: string | null; last_seen: string | null;
  triage: { result: TriageResult; source: string; model?: string } | null;
  override: { verdict?: string; severity?: Severity; reason: string } | null;
}
export interface FindingDetail {
  run_id: string; app_id: string; is_new: boolean; finding: FindingFull;
  history: { first_seen: string | null; last_seen: string | null; first_run: string | null;
    runs: { run_id: string; started: string; run_status: string; severity: string; status: string }[] };
}

export interface PortfolioRow {
  app: string; run_id: string; started: string; profile: string; critical: number; high: number; medium: number;
  low: number; info: number; total: number; new: number; fixed: number; gaps: string[]; trend: number[]; report: string;
}

export interface TargetRow {
  key: string; id: string; name: string; environment: string; exposure: string; valid_until: string;
  status: "ok" | "BLOCKED" | "INVALID"; reasons: string[]; notes: string[]; error: string | null;
  allow_active: boolean; stages: string[];
}
export interface Validation {
  ok: boolean; errors: { loc: string; msg: string }[]; warnings: string[];
  gate?: { ok: boolean; reasons: string[]; notes: string[] }; env?: EnvStatus[]; id?: string;
  scope_changes?: Record<string, { added: string[]; removed: string[] }>; diff?: string;
}
export interface TargetDetail {
  id: string; path: string; text: string; etag: string; has_plaintext_credentials: boolean;
  env: EnvStatus[]; status: TargetRow | null; validation: Validation;
  parsed: Record<string, any>; history: number;
}

export type JobStatus = "queued" | "running" | "waiting_confirmation" | "succeeded" | "failed" | "cancelled" | "aborted";
export interface Job {
  job_id: string; kind: string; status: JobStatus; created: string; started: string | null; finished: string | null;
  exit_code: number | null; params: Record<string, any>; result: Record<string, any> | null; error: string | null;
  pending_confirmation: { kind: string; estimated_cost_usd: number; max_cost_usd: number } | null; targets: string[];
}
export interface JobEvent {
  id: number; ts: string; type: "log" | "audit" | "state" | "confirm" | "confirm_result" | "proxy";
  level?: string; text?: string; event?: string; status?: JobStatus; exit_code?: number | null;
  [k: string]: any;
}

export interface PlanStep { stage: string; tool: string; what: string; cmd: string; ready: boolean; note: string }
export interface Plan {
  target: string; environment?: string; exposure?: string; error?: string;
  gate: { ok: boolean; reasons: string[]; notes: string[]; needs_confirmation?: boolean };
  steps: PlanStep[]; missing_tools: string[]; warnings: string[];
}
export interface PlanResponse { plans: Plan[]; triage: string | null; model: string; budget_usd: number }

export interface ScanBody {
  app?: string | null; all_targets?: boolean; profile: "passive" | "active"; stages: ("sast" | "dast")[];
  triage: boolean; triage_dry_run: boolean; triage_mode: "sync" | "batch"; baseline?: string | null;
  require_auth: boolean; confirm_target_id?: string | null; sarif_export?: string | null;
}

export interface Doctor {
  config_path: string | null; config_error: string | null; scope_entries: number; warnings: string[]; docker: boolean;
  anthropic_credentials: boolean; pdf_engine: string | null; problems: number; notes: string[];
  tools: { name: string; mode: string; version: string | null; image: string | null; note: string; required: boolean }[];
}

export interface SuppressionItem {
  index: number; fingerprint?: string; rule_id?: string; path_glob?: string; vuln_id?: string; package?: string;
  reason: string; expires: string; state: "active" | "expiring" | "expired" | "invalid";
}
export interface SuppressionList { scope: string; path: string; etag: string; items: SuppressionItem[]; error?: string }
export interface OverrideRow { app_id: string; fingerprint: string; reason: string; severity?: Severity; verdict?: string; created: string }

/** Where a ${VAR} resolves from right now. Never carries a value. */
export type SecretSource = "env" | "vault" | null;
export interface EnvStatus { name: string; set: boolean; source?: SecretSource }
export interface SecretRow {
  name: string; source: SecretSource; in_vault: boolean; shadowed: boolean; updated: string | null;
  settable: boolean; referenced_by: string[];
}
export interface VaultStatus {
  exists: boolean; count: number; error: string | null; path: string; key_file: string; key_exists: boolean; key_inside_workspace: boolean;
}
export interface SecretsOverview {
  vault: VaultStatus; items: SecretRow[]; can_write: boolean; write_blocked: "read_only" | "local_only" | null;
}
