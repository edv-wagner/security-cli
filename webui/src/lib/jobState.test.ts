import { isPipelineEvent } from "./jobStream";
import { deriveProgress } from "./jobState";
import type { JobEvent } from "./types";

let n = 0;
const ev = (e: Partial<JobEvent>): JobEvent => ({ id: ++n, ts: "2026-01-01T00:00:00Z", type: "audit", ...e }) as JobEvent;
const audit = (event: string, extra: object = {}) => ev({ type: "audit", event, ...extra });
const log = (text: string) => ev({ type: "log", level: "info", text });

describe("deriveProgress", () => {
  it("starts with everything pending", () => {
    const d = deriveProgress([]);
    expect(Object.values(d.steps).every((s) => s === "pending")).toBe(true);
    expect(d.scanners).toEqual([]);
  });

  it("follows a full scan: sast → dast → post → triage → report → gate", () => {
    const d = deriveProgress([
      log("target: shop"), audit("run_start", { run_id: "R1" }),
      audit("stage_start", { stage: "sast", scanners: ["semgrep", "trivy"] }),
      audit("scanner_start", { scanner: "semgrep", stage: "sast" }),
      audit("scanner_done", { scanner: "semgrep", status: "ok", detail: "6 hits", duration_s: 1.2 }),
    ]);
    expect(d.steps.sast).toBe("active");
    expect(d.steps.preflight).toBe("done");
    expect(d.currentTarget).toBe("shop");
    expect(d.runIds).toEqual(["R1"]);
    expect(d.scanners.map((s) => [s.name, s.status])).toEqual([["semgrep", "ok"], ["trivy", "pending"]]);

    const d2 = deriveProgress([
      audit("run_start", { run_id: "R1" }), audit("stage_start", { stage: "sast", scanners: ["semgrep"] }),
      audit("phase", { phase: "auth" }), audit("stage_start", { stage: "dast", scanners: ["zap"] }),
      audit("phase", { phase: "postprocess" }), audit("phase", { phase: "triage" }),
      audit("phase", { phase: "gate" }), audit("run_done"), audit("phase", { phase: "report" }),
    ]);
    expect(d2.steps).toMatchObject({ preflight: "done", sast: "done", dast: "done", postprocess: "done", triage: "done", gate: "done", report: "active" });
    const fin = deriveProgress([...[audit("run_start"), audit("phase", { phase: "report" })], ev({ type: "state", status: "succeeded" })]);
    expect(fin.steps.report).toBe("done");
  });

  it("marks stages that never ran as skipped once the pipeline moved on", () => {
    const d = deriveProgress([audit("run_start"), audit("stage_start", { stage: "sast", scanners: [] }), audit("phase", { phase: "postprocess" })]);
    expect(d.steps.dast).toBe("skipped");
  });

  it("shows a cancelled run as stopped, not done", () => {
    const d = deriveProgress([audit("run_start"), audit("stage_start", { stage: "sast", scanners: ["semgrep"] }), ev({ type: "state", status: "cancelled" })]);
    expect(d.steps.sast).toBe("skipped");
  });

  it("restarts the view for the next target of a multi-target scan", () => {
    const d = deriveProgress([log("=== a ==="), audit("run_start", { run_id: "A" }), audit("stage_start", { stage: "sast", scanners: ["semgrep"] }),
      audit("scanner_done", { scanner: "semgrep", status: "ok", detail: "", duration_s: 1 }), log("=== b ==="), audit("run_start", { run_id: "B" })]);
    expect(d.currentTarget).toBe("b");
    expect(d.scanners).toEqual([]);
    expect(d.runIds).toEqual(["A", "B"]);
  });

  it("collects proxy stats, blocked hosts and the login result", () => {
    const d = deriveProgress([ev({ type: "proxy", allowed: 40, blocked: 3 }), audit("proxy_block", { host: "evil.com" }), audit("proxy_block", { host: "evil.com" }),
      log("  login (form_login): FAILED — bad password")]);
    expect(d.proxy).toEqual({ allowed: 40, blocked: 3 });
    expect(d.blockedHosts).toEqual({ "evil.com": 2 });
    expect(d.auth).toEqual({ method: "form_login", ok: false, detail: "bad password" });
  });
});

describe("long jobs", () => {
  it("pipeline view survives when the console buffer is flooded (only pipeline events feed it)", () => {
    const early = [
      ev({ type: "log", text: "target: shop" }),
      audit("run_start", { run_id: "r1" }),
      audit("stage_start", { stage: "sast", scanners: ["semgrep", "trivy"] }),
      audit("scanner_start", { scanner: "semgrep", stage: "sast" }),
      audit("scanner_done", { scanner: "semgrep", status: "ok", detail: "3 findings", duration_s: 12 }),
    ];
    const flood = Array.from({ length: 20000 }, (_, i) => ev({ type: "log", text: `semgrep: line ${i}` }));
    const all = [...early, ...flood, audit("stage_start", { stage: "dast", scanners: ["nuclei"] })];
    const kept = all.filter(isPipelineEvent);
    expect(kept.length).toBe(early.length + 1);
    expect(deriveProgress(kept)).toEqual(deriveProgress(all));
    const d = deriveProgress(kept);
    expect(d.steps.sast).toBe("done");
    expect(d.scanners.map((s) => `${s.name}:${s.status}`)).toEqual(["semgrep:ok", "trivy:pending", "nuclei:pending"]);
  });
});

