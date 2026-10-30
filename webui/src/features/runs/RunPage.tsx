import { useMutation } from "@tanstack/react-query";
import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams, useSearch } from "@tanstack/react-router";
import { Download, ExternalLink, FileText, GitCompareArrows, Sparkles, TriangleAlert } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { CodeBlock, ErrorView, KV, PageHeader, QueryBoundary, SeverityBar, SeverityCounts, Stat, StatusBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Spinner, Table, Td, Th } from "@/components/ui/misc";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, artifactUrl } from "@/lib/api";
import { useRun } from "@/lib/queries";
import type { Job, RunDetail } from "@/lib/types";
import { fmtBytes, fmtDate, fmtDuration } from "@/lib/utils";
import { FindingsExplorer } from "../findings/FindingsExplorer";

function Overview({ r }: { r: RunDetail }) {
  const { t } = useTranslation();
  const m = r.manifest;
  const c = r.counts;
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-3 md:grid-cols-4 xl:grid-cols-6">
        <Stat label={t("run.open", "Offen")} value={c.total_open} />
        <Stat label={t("sev.critical", "Kritisch")} value={c.critical} tone={c.critical ? "danger" : undefined} />
        <Stat label={t("sev.high", "Hoch")} value={c.high} tone={c.high ? "danger" : undefined} />
        <Stat label={t("run.new", "Neu")} value={r.diff.new.length} tone={r.diff.new.length ? "warn" : undefined} />
        <Stat label={t("run.fixed", "Behoben")} value={r.diff.fixed.length} tone={r.diff.fixed.length ? "ok" : undefined} />
        <Stat label={t("run.suppressed", "Unterdrückt")} value={c.suppressed} />
      </div>
      <Card><CardContent className="space-y-3 pt-4"><SeverityBar counts={c} height={12} /><SeverityCounts counts={c} /></CardContent></Card>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>{t("run.info", "Lauf")}</CardTitle></CardHeader>
          <CardContent><dl>
            <KV k="Run" mono>{r.run_id}</KV><KV k={t("run.app", "Anwendung")}>{r.app_id}</KV><KV k={t("run.profile", "Profil")}>{r.profile}</KV>
            <KV k={t("run.stages", "Stufen")}>{(m.stages ?? []).join(", ").toUpperCase() || "–"}</KV>
            <KV k={t("run.started", "Start")}>{fmtDate(r.started)}</KV><KV k={t("run.duration", "Dauer")}>{fmtDuration(r.started, r.finished)}</KV>
            <KV k={t("run.covered", "Abgedeckt")}>{r.covered.join(", ") || "–"}</KV>
            {r.diff.previous_run && <KV k={t("run.prev", "Vorheriger Run")} mono>{r.diff.previous_run}</KV>}
            {m.auth && <KV k={t("run.login", "DAST-Login")}>{m.auth.method} – {m.auth.ok ? "OK" : <span className="text-warn-text">{t("run.loginFailed", "fehlgeschlagen")}</span>} <span className="text-muted-foreground">{m.auth.detail}</span></KV>}
          </dl></CardContent>
        </Card>
        <div className="space-y-4">
          {m.proxy && (
            <Card><CardHeader><CardTitle>{t("run.proxy", "Scope-Proxy")}</CardTitle></CardHeader><CardContent>
              <dl><KV k={t("job.allowed", "Erlaubt")}>{m.proxy.allowed}</KV><KV k={t("job.blocked", "Blockiert")}>{m.proxy.blocked}</KV><KV k={t("run.errors", "Fehler")}>{m.proxy.errors}</KV>
                {m.proxy.circuit_breaker_tripped && <KV k="Circuit-Breaker"><Badge variant="danger">{t("run.tripped", "ausgelöst")}</Badge></KV>}</dl>
              {Object.keys(m.proxy.blocked_hosts ?? {}).length > 0 && <ul className="mt-2 space-y-0.5 font-mono text-xs">{Object.entries(m.proxy.blocked_hosts).map(([h, n]) => <li key={h} className="flex justify-between"><span className="truncate">{h}</span><span>{n}</span></li>)}</ul>}
            </CardContent></Card>
          )}
          {m.triage && (
            <Card><CardHeader><CardTitle className="flex items-center gap-2"><Sparkles className="size-4 text-primary" />{t("run.triage", "LLM-Triage")}</CardTitle></CardHeader><CardContent>
              <dl><KV k={t("run.triaged", "Triagiert")}>{m.triage.triaged} ({m.triage.cached} {t("run.cached", "aus Cache")}, {m.triage.fallback} Fallback)</KV><KV k={t("run.cost", "Kosten")}>${m.triage.cost_usd.toFixed(3)}</KV>
                {m.triage.skipped && <KV k={t("run.skipped", "Übersprungen")}><span className="text-warn-text">{m.triage.skipped}</span></KV>}</dl>
            </CardContent></Card>
          )}
          {(m.warnings?.length ?? 0) > 0 && (
            <Card className="border-warn/40"><CardHeader><CardTitle className="flex items-center gap-2"><TriangleAlert className="size-4 text-warn-text" />{t("run.warnings", "Warnungen")}</CardTitle></CardHeader>
              <CardContent><ul className="list-disc space-y-1 pl-5 text-sm">{m.warnings!.map((w, i) => <li key={i}>{w}</li>)}</ul></CardContent></Card>
          )}
        </div>
      </div>
    </div>
  );
}

function Coverage({ r }: { r: RunDetail }) {
  const { t } = useTranslation();
  const sc = r.manifest.scanners ?? [];
  return (
    <div className="space-y-3">
      {r.gaps.length > 0 && <p role="alert" className="flex items-center gap-2 rounded-md border border-warn/50 bg-warn/10 p-3 text-sm"><TriangleAlert className="size-4 text-warn-text" />{t("cov.gaps", "Abdeckungslücken: {{g}} – Findings dieser Scanner fehlen in diesem Lauf.", { g: r.gaps.join(", ") })}</p>}
      <Card><Table>
        <thead><tr><Th>Scanner</Th><Th>Status</Th><Th>{t("cov.detail", "Detail")}</Th><Th>{t("cov.version", "Version")}</Th><Th className="text-right">{t("cov.dur", "Dauer")}</Th></tr></thead>
        <tbody>{sc.map((s) => (
          <tr key={s.name}><Td className="font-medium">{s.name}</Td>
            <Td><Badge variant={s.status === "ok" ? "success" : s.status === "skipped" ? "warning" : "danger"}>{s.status}</Badge></Td>
            <Td className="max-w-md text-muted-foreground">{s.detail}</Td><Td className="font-mono text-xs">{s.version ?? "–"}</Td><Td className="text-right tabular-nums">{s.duration_s.toFixed(1)}s</Td></tr>
        ))}</tbody>
      </Table></Card>
    </div>
  );
}

function ReportTab({ r }: { r: RunDetail }) {
  const { t } = useTranslation();
  const has = (n: string) => r.artifacts.some((a) => a.name === n);
  if (!has("report/report.html")) return <p className="text-sm text-muted-foreground">{t("rep.none", "Für diesen Run gibt es keinen HTML-Report. Erzeuge ihn über „Reports erzeugen“.")}</p>;
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        {["report/report.html", "report/report.md", "report/report.pdf", "report/findings.sarif", "findings.json"].filter(has).map((n) => (
          <Button key={n} size="sm" variant="outline" asChild><a href={artifactUrl(r.run_id, n, r.app_id, true)}><Download />{n.split("/").pop()}</a></Button>
        ))}
        <Button size="sm" variant="ghost" asChild><a href={artifactUrl(r.run_id, "report/report.html", r.app_id)} target="_blank" rel="noreferrer noopener"><ExternalLink />{t("rep.newtab", "In neuem Tab")}</a></Button>
      </div>
      <iframe title={t("rep.frame", "Report")} src={artifactUrl(r.run_id, "report/report.html", r.app_id)} sandbox="" className="h-[75vh] w-full rounded-lg border bg-white" />
    </div>
  );
}

function AuditTab({ r }: { r: RunDetail }) {
  const { t } = useTranslation();
  const [ev, setEv] = useState(""); const [q, setQ] = useState(""); const [page, setPage] = useState(0);
  const res = useQuery({ queryKey: ["audit", r.run_id, ev, q, page], queryFn: () => api.get<{ total: number; events: Record<string, number>; items: Record<string, any>[] }>(`/runs/${r.run_id}/audit`, { app: r.app_id, event: ev || undefined, q: q || undefined, offset: page * 100, limit: 100 }) });
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap gap-2">
        <Select className="w-52" value={ev} onChange={(e) => { setEv(e.target.value); setPage(0); }} aria-label={t("aud.event", "Ereignis")}>
          <option value="">{t("aud.all", "Alle Ereignisse")}</option>{Object.entries(res.data?.events ?? {}).map(([k, n]) => <option key={k} value={k}>{k} ({n})</option>)}</Select>
        <Input className="w-64" placeholder={t("job.search", "Filtern …")} value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} aria-label={t("job.search", "Filtern …")} />
      </div>
      <QueryBoundary q={res}>
        {(d) => (
          <Card>
            <div className="max-h-[32rem] overflow-auto scroll-thin">
              <Table><thead><tr><Th>{t("aud.time", "Zeit")}</Th><Th>{t("aud.event", "Ereignis")}</Th><Th>{t("cov.detail", "Detail")}</Th></tr></thead>
                <tbody>{d.items.map((e, i) => {
                  const { ts, event, ...rest } = e;
                  return <tr key={i}><Td className="whitespace-nowrap font-mono text-xs text-muted-foreground">{String(ts).slice(11, 19)}</Td><Td className="font-medium">{event}</Td>
                    <Td className="break-all font-mono text-xs text-muted-foreground">{Object.entries(rest).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join("  ")}</Td></tr>;
                })}</tbody></Table>
            </div>
            <div className="flex items-center justify-between border-t px-3 py-2 text-sm"><span className="text-muted-foreground">{d.total} {t("aud.entries", "Einträge")}</span>
              <div className="flex gap-2"><Button size="sm" variant="outline" disabled={page === 0} onClick={() => setPage(page - 1)}>{t("common.back", "Zurück")}</Button>
                <Button size="sm" variant="outline" disabled={(page + 1) * 100 >= d.total} onClick={() => setPage(page + 1)}>{t("common.next", "Weiter")}</Button></div></div>
          </Card>
        )}
      </QueryBoundary>
    </div>
  );
}

function Artifacts({ r }: { r: RunDetail }) {
  const { t } = useTranslation();
  const raw = useQuery({ queryKey: ["raw", r.run_id], queryFn: () => api.get<{ name: string; size: number }[]>(`/runs/${r.run_id}/raw`, { app: r.app_id }) });
  return (
    <div className="space-y-4">
      <Card><CardHeader><CardTitle>{t("art.title", "Dateien")}</CardTitle></CardHeader><CardContent>
        <ul className="divide-y">{r.artifacts.map((a) => (
          <li key={a.name} className="flex items-center justify-between gap-2 py-2 text-sm"><span className="flex items-center gap-2"><FileText className="size-4 text-muted-foreground" />{a.name}</span>
            <span className="flex items-center gap-3 text-xs text-muted-foreground">{fmtBytes(a.size)}<Button size="sm" variant="outline" asChild><a href={artifactUrl(r.run_id, a.name, r.app_id, true)}><Download />{t("common.download", "Herunterladen")}</a></Button></span></li>
        ))}</ul>
      </CardContent></Card>
      {(raw.data?.length ?? 0) > 0 && (
        <Card><CardHeader><CardTitle>{t("art.raw", "Rohausgaben der Scanner")}</CardTitle></CardHeader><CardContent className="space-y-2">
          <p className="flex gap-2 text-xs text-warn-text"><TriangleAlert className="size-4 shrink-0" />{t("art.rawWarn", "Rohdaten sind nicht redigiert und können sensible Inhalte enthalten (z. B. Responses der Zielanwendung). Nur zur Fehlersuche verwenden.")}</p>
          <ul className="divide-y">{raw.data!.map((a) => (
            <li key={a.name} className="flex items-center justify-between gap-2 py-1.5 text-sm"><span className="truncate font-mono text-xs">{a.name}</span>
              <span className="flex shrink-0 items-center gap-3 text-xs text-muted-foreground">{fmtBytes(a.size)}<Button size="sm" variant="ghost" asChild><a href={artifactUrl(r.run_id, a.name, r.app_id, true)}><Download /></a></Button></span></li>
          ))}</ul></CardContent></Card>
      )}
    </div>
  );
}

function TriageDialog({ r, open, onOpenChange }: { r: RunDetail; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation();
  const nav = useNavigate();
  const [mode, setMode] = useState<"sync" | "batch">("sync"); const [dry, setDry] = useState(false);
  const go = useMutation({
    mutationFn: () => api.post<Job>(`/runs/${r.run_id}/triage`, { app: r.app_id, mode, dry_run: dry }),
    onSuccess: (j) => { onOpenChange(false); void nav({ to: "/jobs/$jobId", params: { jobId: j.job_id } }); },
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{t("tri.title", "Triage starten")}</DialogTitle>
          <DialogDescription>{t("tri.desc", "Sendet redigierte Finding-Auszüge an die Claude-API. Secret-Werte, Cookies und Tokens werden nie gesendet. Eine Kostenschätzung erhältst du über den Dry-Run.")}</DialogDescription></DialogHeader>
        <div className="mt-3 space-y-3">
          <Field label={t("scan.triageMode", "Modus")}><Select value={mode} onChange={(e) => setMode(e.target.value as "sync" | "batch")}>
            <option value="sync">{t("scan.sync", "sofort (sync)")}</option><option value="batch">{t("scan.batch", "Batch (≈50 % günstiger, später abholen)")}</option></Select></Field>
          <Checkbox checked={dry} onChange={setDry} label={t("tri.dry", "Dry-Run: Payloads schreiben und Kosten schätzen, nichts senden")} />
          {go.error && <ErrorView error={go.error} />}
        </div>
        <DialogFooter><Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.cancel", "Abbrechen")}</Button>
          <Button disabled={go.isPending} onClick={() => go.mutate()}>{go.isPending && <Spinner />}{dry ? t("tri.startDry", "Dry-Run starten") : t("tri.start", "Triage starten")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function ReportsDialog({ r, open, onOpenChange }: { r: RunDetail; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation();
  const nav = useNavigate();
  const ALL = ["md", "html", "pdf", "json", "sarif"];
  const [fm, setFm] = useState<string[]>(["md", "html", "json", "sarif"]);
  const go = useMutation({
    mutationFn: () => api.post<Job>(`/runs/${r.run_id}/reports`, { app: r.app_id, formats: fm }),
    onSuccess: (j) => { onOpenChange(false); toast.success(t("rep.started", "Report-Erzeugung gestartet")); void nav({ to: "/jobs/$jobId", params: { jobId: j.job_id } }); },
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{t("rep.title", "Reports neu erzeugen")}</DialogTitle><DialogDescription>{t("rep.desc", "Berücksichtigt auch spätere Overrides. PDF braucht WeasyPrint oder Chrome auf dem Server.")}</DialogDescription></DialogHeader>
        <div className="mt-3 grid grid-cols-2 gap-2">{ALL.map((f) => <Checkbox key={f} checked={fm.includes(f)} onChange={(v) => setFm(v ? [...fm, f] : fm.filter((x) => x !== f))} label={f} />)}</div>
        {go.error && <ErrorView error={go.error} />}
        <DialogFooter><Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.cancel", "Abbrechen")}</Button>
          <Button disabled={go.isPending || fm.length === 0} onClick={() => go.mutate()}>{go.isPending && <Spinner />}{t("rep.start", "Erzeugen")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function PayloadsDialog({ r, open, onOpenChange }: { r: RunDetail; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["payloads", r.run_id], enabled: open, queryFn: () => api.get<{ name: string; size: number; text: string }[]>(`/runs/${r.run_id}/triage/payloads`, { app: r.app_id }) });
  const [sel, setSel] = useState(0);
  const files = q.data ?? [];
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="max-w-4xl" closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{t("pay.title", "Triage-Payloads (Dry-Run)")}</DialogTitle><DialogDescription>{t("pay.desc", "Genau dieser Text würde an die API gesendet.")}</DialogDescription></DialogHeader>
        {files.length === 0 ? <p className="mt-3 text-sm text-muted-foreground">{t("pay.none", "Keine Payloads vorhanden – zuerst einen Dry-Run ausführen.")}</p> : (
          <div className="mt-3 grid min-h-0 flex-1 gap-3 md:grid-cols-[14rem_1fr]">
            <ul className="space-y-0.5 overflow-auto">{files.map((f, i) => <li key={f.name}><button className={`w-full rounded px-2 py-1 text-left text-sm hover:bg-muted ${i === sel ? "bg-accent font-medium" : ""}`} onClick={() => setSel(i)}>{f.name}</button></li>)}</ul>
            <CodeBlock maxHeight={480}>{files[sel]?.text ?? ""}</CodeBlock>
          </div>
        )}
      </DialogContent>
    </Dialog>
  );
}

export function RunPage() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const { runId } = useParams({ from: "/runs/$runId" });
  const { app, tab = "overview" } = useSearch({ from: "/runs/$runId" });
  const q = useRun(runId, app);
  const [dlg, setDlg] = useState<"triage" | "reports" | "payloads" | null>(null);
  const collect = useMutation({
    mutationFn: () => api.post<Job>(`/runs/${runId}/triage/collect`, undefined, { app }),
    onSuccess: (j) => void nav({ to: "/jobs/$jobId", params: { jobId: j.job_id } }),
    onError: (e) => toast.error((e as Error).message),
  });
  return (
    <QueryBoundary q={q}>
      {(r) => (
        <>
          <PageHeader
            title={<span className="flex flex-wrap items-center gap-3">{r.app_id} <StatusBadge status={r.status} /></span>}
            description={<span className="font-mono text-xs">{r.run_id} · {fmtDate(r.started)}</span>}
            actions={<>
              {r.batch_pending && <Button variant="secondary" disabled={collect.isPending} onClick={() => collect.mutate()}>{collect.isPending && <Spinner />}{t("run.collect", "Batch-Ergebnisse abholen")}</Button>}
              <Button variant="outline" onClick={() => setDlg("triage")}><Sparkles />{t("run.triageBtn", "Triage")}</Button>
              <Button variant="outline" onClick={() => setDlg("reports")}><FileText />{t("run.reportsBtn", "Reports erzeugen")}</Button>
              <Button variant="outline" onClick={() => void nav({ to: "/compare", search: { b: r.run_id, a: r.diff.previous_run ?? undefined, app: r.app_id } })}><GitCompareArrows />{t("runs.compare", "Vergleichen")}</Button>
              <Button asChild><Link to="/scan/new" search={{ target: r.app_id }}>{t("dash.scan", "Scannen")}</Link></Button>
            </>} />
          {r.batch_pending && <p className="mb-4 rounded-md border border-sev-low/40 bg-sev-low/10 p-3 text-sm">{t("run.batchPending", "Für diesen Run läuft eine Batch-Triage. Hole die Ergebnisse ab, sobald sie fertig sind.")}</p>}
          <Tabs value={tab} onValueChange={(v) => void nav({ to: "/runs/$runId", params: { runId }, search: { app, tab: v }, replace: true })}>
            <TabsList>
              <TabsTrigger value="overview">{t("run.tab.overview", "Übersicht")}</TabsTrigger>
              <TabsTrigger value="findings">{t("run.tab.findings", "Findings")} ({r.counts.total_open})</TabsTrigger>
              <TabsTrigger value="newfindings">{t("run.tab.new", "Neu / Behoben")}</TabsTrigger>
              <TabsTrigger value="coverage">{t("run.tab.coverage", "Abdeckung")}{r.gaps.length > 0 && <TriangleAlert className="ml-1 inline size-3.5 text-warn-text" />}</TabsTrigger>
              <TabsTrigger value="report">{t("run.tab.report", "Report")}</TabsTrigger>
              <TabsTrigger value="audit">{t("run.tab.audit", "Audit-Log")}</TabsTrigger>
              <TabsTrigger value="files">{t("run.tab.files", "Dateien")}</TabsTrigger>
            </TabsList>
            <TabsContent value="overview"><Overview r={r} /></TabsContent>
            <TabsContent value="findings"><FindingsExplorer run={r.run_id} app={r.app_id} /></TabsContent>
            <TabsContent value="newfindings">
              <div className="space-y-5">
                <section><h2 className="mb-2 text-sm font-semibold">{t("cmp.newT", "Neue Findings")} ({r.diff.new.length})</h2>
                  {r.diff.new.length ? <FindingsExplorer key="new" run={r.run_id} app={r.app_id} onlyNew /> : <p className="text-sm text-muted-foreground">{r.diff.previous_run ? t("cmp.noNew", "Keine neuen Findings.") : t("job.firstRun", "Erster Lauf")}</p>}</section>
                <section><h2 className="mb-2 text-sm font-semibold">{t("cmp.fixedT", "Behobene Findings")} ({r.diff.fixed.length})</h2>
                  {r.diff.fixed.length ? <Card><Table><tbody>{r.diff.fixed.map((f) => <tr key={f.fingerprint}><Td className="w-28"><Badge variant="success">{f.severity}</Badge></Td><Td>{f.title}</Td><Td className="text-muted-foreground">{f.category}</Td></tr>)}</tbody></Table></Card>
                    : <p className="text-sm text-muted-foreground">–</p>}</section>
                <Button variant="outline" size="sm" onClick={() => setDlg("payloads")}>{t("pay.open", "Triage-Payloads ansehen")}</Button>
              </div>
            </TabsContent>
            <TabsContent value="coverage"><Coverage r={r} /></TabsContent>
            <TabsContent value="report"><ReportTab r={r} /></TabsContent>
            <TabsContent value="audit"><AuditTab r={r} /></TabsContent>
            <TabsContent value="files"><Artifacts r={r} /></TabsContent>
          </Tabs>
          {dlg === "triage" && <TriageDialog r={r} open onOpenChange={(o) => !o && setDlg(null)} />}
          {dlg === "reports" && <ReportsDialog r={r} open onOpenChange={(o) => !o && setDlg(null)} />}
          {dlg === "payloads" && <PayloadsDialog r={r} open onOpenChange={(o) => !o && setDlg(null)} />}
        </>
      )}
    </QueryBoundary>
  );
}
