import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link, useParams } from "@tanstack/react-router";
import { AlertTriangle, Check, CircleDashed, Download, Loader2, OctagonX, ShieldBan, Wifi, WifiOff, X } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { CodeBlock, ConfirmDialog, ErrorView, PageHeader, SeverityCounts, StatusBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox, Input, Select } from "@/components/ui/form";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api } from "@/lib/api";
import { deriveProgress, STEPS, type StepState } from "@/lib/jobState";
import { isTerminal, useJobStream } from "@/lib/jobStream";
import type { Job, JobEvent } from "@/lib/types";
import { cn, fmtDuration } from "@/lib/utils";
import { KIND_LABEL } from "./JobsPage";

const STEP_LABEL: Record<string, [string, string]> = {
  preflight: ["step.preflight", "Preflight"], sast: ["step.sast", "SAST / SCA / Secrets"], dast: ["step.dast", "DAST"],
  postprocess: ["step.post", "Auswertung"], triage: ["step.triage", "Triage"], report: ["step.report", "Report"], gate: ["step.gate", "Gate"],
};
const LEVELS = ["quiet", "normal", "verbose", "debug"] as const;
const LEVEL_OF: Record<string, number> = { result: 0, warn: 0, error: 0, info: 1, verbose: 2, debug: 3 };

function StepIcon({ s }: { s: StepState }) {
  if (s === "done") return <Check className="size-4 text-ok-text" />;
  if (s === "active") return <Loader2 className="size-4 animate-spin text-info-text" />;
  if (s === "skipped") return <X className="size-4 text-muted-foreground" />;
  return <CircleDashed className="size-4 text-muted-foreground" />;
}

function useTick(active: boolean) {
  const [, set] = useState(0);
  useEffect(() => { if (!active) return; const i = setInterval(() => set((n) => n + 1), 1000); return () => clearInterval(i); }, [active]);
}

function Console({ events }: { events: JobEvent[] }) {
  const { t } = useTranslation();
  const [level, setLevel] = useState<(typeof LEVELS)[number]>("normal");
  const [q, setQ] = useState("");
  const [follow, setFollow] = useState(true);
  const [audit, setAudit] = useState(false);
  const ref = useRef<HTMLDivElement>(null);
  const lines = useMemo(() => {
    const max = LEVELS.indexOf(level);
    const out: { id: number; ts: string; level: string; text: string }[] = [];
    for (const e of events) {
      if (e.type === "log" && (LEVEL_OF[e.level ?? "info"] ?? 1) <= max) out.push({ id: e.id, ts: e.ts, level: e.level ?? "info", text: e.text ?? "" });
      else if (e.type === "audit" && audit) {
        const rest = Object.entries(e).filter(([k]) => !["id", "ts", "type", "event"].includes(k));
        out.push({ id: e.id, ts: e.ts, level: "audit", text: `${e.event} ${rest.map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join(" ")}` });
      }
    }
    const needle = q.trim().toLowerCase();
    return (needle ? out.filter((l) => l.text.toLowerCase().includes(needle)) : out).slice(-1500);
  }, [events, level, q, audit]);
  useEffect(() => { if (follow && ref.current) ref.current.scrollTop = ref.current.scrollHeight; }, [lines, follow]);
  const download = () => {
    const blob = new Blob([lines.map((l) => `${l.ts} [${l.level}] ${l.text}`).join("\n")], { type: "text/plain" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob); a.download = "job-log.txt"; a.click(); URL.revokeObjectURL(a.href);
  };
  const color = (l: string) => l === "error" ? "text-destructive" : l === "warn" ? "text-warn-text" : l === "audit" ? "text-info-text" : l === "verbose" || l === "debug" ? "text-muted-foreground" : "";
  return (
    <Card>
      <CardHeader className="flex-row flex-wrap items-center justify-between gap-2">
        <CardTitle>{t("job.console", "Konsole")}</CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <Select className="h-8 w-36 text-[13px]" value={level} onChange={(e) => setLevel(e.target.value as (typeof LEVELS)[number])} aria-label={t("job.level", "Detailgrad")}>
            <option value="quiet">{t("job.lvl.quiet", "Ruhig (-q)")}</option><option value="normal">{t("job.lvl.normal", "Normal")}</option>
            <option value="verbose">{t("job.lvl.verbose", "Ausführlich (-v)")}</option><option value="debug">{t("job.lvl.debug", "Debug (-vv)")}</option>
          </Select>
          <Input className="h-8 w-40 text-[13px]" value={q} onChange={(e) => setQ(e.target.value)} placeholder={t("job.search", "Filtern …")} aria-label={t("job.search", "Filtern …")} />
          <Checkbox checked={audit} onChange={setAudit} label={<span className="text-xs">{t("job.audit", "Audit-Events")}</span>} />
          <Checkbox checked={follow} onChange={setFollow} label={<span className="text-xs">{t("job.follow", "Mitscrollen")}</span>} />
          <Button size="sm" variant="outline" onClick={download}><Download />{t("common.download", "Herunterladen")}</Button>
        </div>
      </CardHeader>
      <CardContent>
        <div ref={ref} role="log" aria-live="off" className="h-[26rem] overflow-auto rounded-md border bg-muted/40 p-3 font-mono text-xs leading-relaxed scroll-thin">
          {lines.length === 0 && <p className="text-muted-foreground">{t("job.noLines", "Noch keine Ausgabe.")}</p>}
          {lines.map((l) => (
            <div key={l.id} className={cn("whitespace-pre-wrap break-all", color(l.level))}>
              <span className="select-none text-muted-foreground/60">{l.ts.slice(11, 19)} </span>
              {l.level === "warn" && "⚠ "}{l.level === "error" && "✖ "}{l.text}
            </div>
          ))}
        </div>
      </CardContent>
    </Card>
  );
}

function ResultCard({ job }: { job: Job }) {
  const { t } = useTranslation();
  const r = job.result;
  if (!r) return job.error ? <Card className="border-destructive/40"><CardContent className="pt-4 text-sm text-destructive">{job.error}</CardContent></Card> : null;
  if (job.kind === "scan" && r.targets) {
    return (
      <Card>
        <CardHeader><CardTitle>{t("job.result", "Ergebnis")}</CardTitle></CardHeader>
        <CardContent className="space-y-3">
          {Object.entries(r.targets as Record<string, any>).map(([name, res]) => (
            <div key={name} className="rounded-lg border p-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p className="font-medium">{name}</p>
                {res.exit === 0 && <Badge variant="success">{t("job.exit0", "OK")}</Badge>}
                {res.exit === 1 && <Badge variant="warning">{t("job.exit1", "Gate verletzt")}</Badge>}
                {res.exit === 2 && <Badge variant="danger">{t("job.exit2", "Fehler – nichts gescannt")}</Badge>}
              </div>
              {res.error && <p className="mt-1 text-sm text-destructive">{res.error}{res.reasons ? `: ${res.reasons.join("; ")}` : ""}</p>}
              {res.counts && (
                <div className="mt-2 space-y-2">
                  <SeverityCounts counts={res.counts} />
                  <p className="text-xs text-muted-foreground">
                    {res.diff?.previous_run ? t("job.diff", "Seit dem letzten Lauf: {{n}} neu, {{f}} behoben, {{u}} unverändert", { n: res.diff.new, f: res.diff.fixed, u: res.diff.unchanged }) : t("job.firstRun", "Erster Lauf")}
                    {res.gaps?.length > 0 && <> · <span className="text-warn-text">{t("job.gaps", "Lücken: {{g}}", { g: res.gaps.join(", ") })}</span></>}
                  </p>
                  <div className="flex gap-2">
                    <Button size="sm" asChild><Link to="/runs/$runId" params={{ runId: res.run_id }} search={{ app: name }}>{t("job.openRun", "Run öffnen")}</Link></Button>
                    <Button size="sm" variant="outline" asChild><Link to="/findings" search={{ app: name }}>{t("job.findings", "Findings")}</Link></Button>
                  </div>
                </div>
              )}
            </div>
          ))}
        </CardContent>
      </Card>
    );
  }
  return <Card><CardHeader><CardTitle>{t("job.result", "Ergebnis")}</CardTitle></CardHeader><CardContent><CodeBlock>{JSON.stringify(r, null, 2)}</CodeBlock></CardContent></Card>;
}

export function JobPage() {
  const { t } = useTranslation();
  const { jobId } = useParams({ from: "/jobs/$jobId" });
  const qc = useQueryClient();
  const { events, progress, job, connected } = useJobStream(jobId);
  const [confirmCancel, setConfirmCancel] = useState(false);
  const active = !!job && !isTerminal(job.status);
  useTick(active);
  const derived = useMemo(() => deriveProgress(progress), [progress]);

  const cancel = useMutation({
    mutationFn: () => api.post<Job>(`/jobs/${jobId}/cancel`),
    onSuccess: () => { toast.info(t("job.cancelling", "Abbruch angefordert")); setConfirmCancel(false); void qc.invalidateQueries({ queryKey: ["jobs"] }); },
    onError: (e) => toast.error((e as Error).message),
  });
  const answer = useMutation({
    mutationFn: (accept: boolean) => api.post<Job>(`/jobs/${jobId}/confirm`, { accept }),
    onError: (e) => toast.error((e as Error).message),
  });

  if (!job) return <div className="py-8 text-sm text-muted-foreground">{t("common.loading", "Lädt …")}</div>;
  const [lk, ld] = KIND_LABEL[job.kind] ?? [job.kind, job.kind];
  const pc = job.pending_confirmation;
  const isScan = job.kind === "scan";

  return (
    <>
      <PageHeader
        title={<span className="flex flex-wrap items-center gap-3">{t(lk, ld)} {job.targets.length > 0 && <span className="text-muted-foreground">· {job.targets.join(", ")}</span>}<StatusBadge status={job.status} exitCode={job.exit_code} /></span>}
        description={<span className="font-mono text-xs">{job.job_id} · {fmtDuration(job.started ?? job.created, job.finished)} · {connected ? <Wifi className="inline size-3" /> : <WifiOff className="inline size-3" />}</span>}
        actions={active && <Button variant="destructive" onClick={() => setConfirmCancel(true)}><OctagonX />{t("job.cancel", "Abbrechen")}</Button>} />

      {pc && (
        <Dialog open>
          <DialogContent closeLabel={t("common.close", "Schließen")} onInteractOutside={(e) => e.preventDefault()} onEscapeKeyDown={(e) => e.preventDefault()}>
            <DialogHeader><DialogTitle className="flex items-center gap-2"><AlertTriangle className="size-5 text-warn-text" />{t("job.costTitle", "Triage-Kosten über dem Budget")}</DialogTitle>
              <DialogDescription>{t("job.costDesc", "Die geschätzten Kosten betragen ${{est}}, das konfigurierte Budget ${{max}}. Soll die Triage trotzdem laufen? Ohne Antwort wird sie nach dem Timeout übersprungen (der Scan läuft weiter).", { est: pc.estimated_cost_usd.toFixed(2), max: pc.max_cost_usd.toFixed(2) })}</DialogDescription></DialogHeader>
            <DialogFooter>
              <Button variant="outline" disabled={answer.isPending} onClick={() => answer.mutate(false)}>{t("job.costNo", "Triage überspringen")}</Button>
              <Button disabled={answer.isPending} onClick={() => answer.mutate(true)}>{t("job.costYes", "Trotzdem ausführen")}</Button>
            </DialogFooter>
          </DialogContent>
        </Dialog>
      )}
      <ConfirmDialog open={confirmCancel} onOpenChange={setConfirmCancel} destructive busy={cancel.isPending} title={t("job.cancelTitle", "Job abbrechen?")}
        description={t("job.cancelDesc", "Laufende Scanner und Container werden beendet. Der Run wird als „unterbrochen“ markiert.")}
        confirmLabel={t("job.cancel", "Abbrechen")} cancelLabel={t("common.back", "Zurück")} onConfirm={() => cancel.mutate()} />

      {isScan && (
        <div className="mb-4 grid gap-4 lg:grid-cols-3">
          <Card className="lg:col-span-1">
            <CardHeader><CardTitle>{t("job.pipeline", "Ablauf")}</CardTitle></CardHeader>
            <CardContent>
              <ol className="space-y-2">
                {STEPS.map((s) => {
                  const st = derived.steps[s]; const [k, d] = STEP_LABEL[s];
                  return <li key={s} className={cn("flex items-center gap-2.5 text-sm", st === "pending" && "text-muted-foreground", st === "skipped" && "text-muted-foreground line-through")}
                    aria-current={st === "active" ? "step" : undefined}><StepIcon s={st} />{t(k, d)}</li>;
                })}
              </ol>
              {derived.currentTarget && <p className="mt-3 text-xs text-muted-foreground">{t("job.current", "Aktuelles Target")}: <span className="font-medium text-foreground">{derived.currentTarget}</span></p>}
            </CardContent>
          </Card>
          <Card className="lg:col-span-1">
            <CardHeader><CardTitle>{t("job.scanners", "Scanner")}</CardTitle></CardHeader>
            <CardContent className="space-y-2">
              {derived.scanners.length === 0 && <p className="text-sm text-muted-foreground">{t("job.noScanners", "Noch kein Scanner gestartet.")}</p>}
              {derived.scanners.map((s) => (
                <div key={s.name} className="flex items-start justify-between gap-2 rounded-md border px-3 py-2">
                  <div className="min-w-0"><p className="text-sm font-medium">{s.name} <span className="text-xs uppercase text-muted-foreground">{s.stage}</span></p>
                    {s.detail && <p className="truncate text-xs text-muted-foreground" title={s.detail}>{s.detail}</p>}</div>
                  <div className="text-right">
                    <Badge variant={s.status === "ok" ? "success" : s.status === "running" ? "info" : s.status === "pending" ? "default" : s.status === "skipped" ? "warning" : "danger"}>
                      {s.status === "running" && <Loader2 className="size-3 animate-spin" />}{s.status}</Badge>
                    {s.duration_s !== undefined && <p className="mt-0.5 text-[11px] tabular-nums text-muted-foreground">{s.duration_s.toFixed(1)}s</p>}
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
          <Card className="lg:col-span-1">
            <CardHeader><CardTitle>{t("job.proxy", "Scope-Proxy")}</CardTitle></CardHeader>
            <CardContent className="space-y-3 text-sm">
              <div className="grid grid-cols-2 gap-2">
                <div className="rounded-md border p-2"><p className="text-xs text-muted-foreground">{t("job.allowed", "Erlaubt")}</p><p className="text-xl font-semibold tabular-nums">{derived.proxy.allowed}</p></div>
                <div className={cn("rounded-md border p-2", derived.proxy.blocked > 0 && "border-warn/60")}><p className="flex items-center gap-1 text-xs text-muted-foreground"><ShieldBan className="size-3" />{t("job.blocked", "Blockiert")}</p><p className="text-xl font-semibold tabular-nums">{derived.proxy.blocked}</p></div>
              </div>
              {Object.keys(derived.blockedHosts).length > 0 && (
                <div><p className="mb-1 text-xs text-muted-foreground">{t("job.blockedHosts", "Blockierte Hosts")}</p>
                  <ul className="space-y-0.5 font-mono text-xs">{Object.entries(derived.blockedHosts).slice(0, 6).map(([h, n]) => <li key={h} className="flex justify-between gap-2"><span className="truncate">{h}</span><span>{n}</span></li>)}</ul></div>
              )}
              {derived.auth && <p className="text-xs"><Badge variant={derived.auth.ok ? "success" : "warning"}>{t("job.login", "Login")}: {derived.auth.method} {derived.auth.ok ? "OK" : "✖"}</Badge> <span className="text-muted-foreground">{derived.auth.detail}</span></p>}
            </CardContent>
          </Card>
        </div>
      )}

      {job.error && job.status !== "cancelled" && <div className="mb-4"><ErrorView error={new Error(job.error)} /></div>}
      {isTerminal(job.status) && <div className="mb-4"><ResultCard job={job} /></div>}
      <Console events={events} />
    </>
  );
}
