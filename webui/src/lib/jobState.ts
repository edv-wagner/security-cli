import type { JobEvent } from "./types";

export type StepState = "pending" | "active" | "done" | "skipped";
export interface ScannerState { name: string; stage: string; status: "pending" | "running" | "ok" | "skipped" | "failed" | "timeout"; detail: string; duration_s?: number }

export const STEPS = ["preflight", "sast", "dast", "postprocess", "triage", "report", "gate"] as const;
export type StepId = (typeof STEPS)[number];

export interface Derived {
  steps: Record<StepId, StepState>;
  scanners: ScannerState[];
  proxy: { allowed: number; blocked: number };
  blockedHosts: Record<string, number>;
  runIds: string[];
  currentTarget: string | null;
  auth: { method: string; ok: boolean; detail: string } | null;
}

/** Folds the event stream into what the live view shows. Pure, so it is easy to test. */
export function deriveProgress(events: JobEvent[]): Derived {
  const steps = Object.fromEntries(STEPS.map((s) => [s, "pending"])) as Record<StepId, StepState>;
  const scanners = new Map<string, ScannerState>();
  const d: Derived = { steps, scanners: [], proxy: { allowed: 0, blocked: 0 }, blockedHosts: {}, runIds: [], currentTarget: null, auth: null };
  let activeStep: StepId | null = null;
  const activate = (s: StepId) => {
    if (activeStep && activeStep !== s && steps[activeStep] === "active") steps[activeStep] = "done";
    steps[s] = "active";
    activeStep = s;
  };
  for (const e of events) {
    if (e.type === "proxy") { d.proxy = { allowed: e.allowed ?? 0, blocked: e.blocked ?? 0 }; continue; }
    if (e.type === "log" && typeof e.text === "string") {
      const m = /^target: (\S+)/.exec(e.text) ?? /^=== (\S+) ===/.exec(e.text);
      if (m) {
        d.currentTarget = m[1];
        // a new target restarts the pipeline view
        for (const s of STEPS) steps[s] = "pending";
        scanners.clear();
        activeStep = null;
        activate("preflight");
      }
      const login = /login \((\S+)\): (ok|FAILED) — (.*)/.exec(e.text);
      if (login) d.auth = { method: login[1], ok: login[2] === "ok", detail: login[3] };
      continue;
    }
    if (e.type === "state" && ["succeeded", "failed", "cancelled", "aborted"].includes(e.status ?? "")) {
      for (const s of STEPS) if (steps[s] === "active") steps[s] = e.status === "succeeded" ? "done" : "skipped";
      if (e.status === "succeeded") { for (const s of STEPS) if (steps[s] === "pending") steps[s] = "skipped"; }
      activeStep = null;
      continue;
    }
    if (e.type !== "audit") continue;
    switch (e.event) {
      case "run_start": activate("preflight"); if (e.run_id) d.runIds.push(e.run_id); break;
      case "stage_start": {
        const st = (e.stage as StepId) ?? "sast";
        activate(st);
        for (const n of (e.scanners as string[]) ?? []) scanners.set(n, { name: n, stage: e.stage, status: "pending", detail: "" });
        break;
      }
      case "scanner_start": scanners.set(e.scanner, { ...(scanners.get(e.scanner) ?? { name: e.scanner, stage: e.stage, detail: "" }), status: "running" } as ScannerState); break;
      case "scanner_done":
        scanners.set(e.scanner, { name: e.scanner, stage: scanners.get(e.scanner)?.stage ?? "", status: e.status as ScannerState["status"], detail: e.detail ?? "", duration_s: e.duration_s });
        break;
      case "phase": {
        const p = e.phase as string;
        if (p === "postprocess") { activate("postprocess"); }
        else if (p === "triage") activate("triage");
        else if (p === "gate") activate("gate");
        else if (p === "report") activate("report");
        else if (p === "auth") activate("dast");
        break;
      }
      case "run_done": steps.gate = "done"; if (activeStep === "gate") activeStep = null; break;
      case "proxy_block": if (e.host) d.blockedHosts[e.host] = (d.blockedHosts[e.host] ?? 0) + 1; break;
      case "proxy_stop": if (e.blocked_hosts) d.blockedHosts = e.blocked_hosts; break;
    }
  }
  // stages that never ran are skipped once the pipeline moved past them
  const order = STEPS.indexOf(activeStep ?? "preflight");
  STEPS.forEach((s, i) => { if (steps[s] === "pending" && i < order) steps[s] = "skipped"; });
  d.scanners = [...scanners.values()];
  return d;
}
