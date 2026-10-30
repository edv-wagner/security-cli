import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { CheckCircle2, Download, FileJson, RefreshCw, Trash2, XCircle } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { CodeBlock, ConfirmDialog, ErrorView, KV, PageHeader, QueryBoundary, UnifiedDiff } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Field, Input } from "@/components/ui/form";
import { Spinner, Table, Td, Th } from "@/components/ui/misc";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { useDoctor, useInfo } from "@/lib/queries";
import type { Job } from "@/lib/types";
import { fmtBytes, fmtDate } from "@/lib/utils";
import { useJobStream, isTerminal } from "@/lib/jobStream";

function Tools() {
  const { t } = useTranslation();
  const d = useDoctor();
  return (
    <QueryBoundary q={d}>
      {(r) => (
        <div className="space-y-4">
          <div className="grid gap-4 md:grid-cols-3">
            <Card><CardContent className="space-y-1 pt-4 text-sm"><p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Docker</p>
              <p className="flex items-center gap-2">{r.docker ? <CheckCircle2 className="size-4 text-ok-text" /> : <XCircle className="size-4 text-warn-text" />}{r.docker ? t("sys.dockerOk", "läuft") : t("sys.dockerNo", "nicht verfügbar – ZAP und testssl.sh fehlen dann als Abdeckungslücke")}</p></CardContent></Card>
            <Card><CardContent className="space-y-1 pt-4 text-sm"><p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">Anthropic</p>
              <p className="flex items-center gap-2">{r.anthropic_credentials ? <CheckCircle2 className="size-4 text-ok-text" /> : <XCircle className="size-4 text-muted-foreground" />}{r.anthropic_credentials ? t("sys.keyOk", "Credentials im Server-Prozess gefunden") : t("sys.keyNo", "nicht gesetzt (nur für die Triage nötig)")}</p></CardContent></Card>
            <Card><CardContent className="space-y-1 pt-4 text-sm"><p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">PDF</p>
              <p className="flex items-center gap-2">{r.pdf_engine ? <CheckCircle2 className="size-4 text-ok-text" /> : <XCircle className="size-4 text-muted-foreground" />}{r.pdf_engine ?? t("sys.pdfNo", "keine Engine – nur HTML")}</p></CardContent></Card>
          </div>
          <Card><Table>
            <thead><tr><Th>Tool</Th><Th>{t("sys.mode", "Modus")}</Th><Th>{t("cov.version", "Version")}</Th><Th>{t("cov.detail", "Detail")}</Th></tr></thead>
            <tbody>{r.tools.map((x) => (
              <tr key={x.name}><Td className="font-medium">{x.name}{x.required && <span className="ml-1 text-xs text-muted-foreground">*</span>}</Td>
                <Td><Badge variant={x.mode === "missing" ? (x.required ? "danger" : "warning") : "success"}>{x.mode}</Badge></Td>
                <Td className="font-mono text-xs">{x.version ?? (x.image ? x.image.slice(0, 48) : "–")}</Td><Td className="text-muted-foreground">{x.note}</Td></tr>
            ))}</tbody>
          </Table></Card>
          {r.notes.map((n, i) => <p key={i} className="text-xs text-muted-foreground">{n}</p>)}
          {r.warnings.map((n, i) => <p key={i} className="text-xs text-warn-text">{n}</p>)}
        </div>
      )}
    </QueryBoundary>
  );
}

function JobResult({ jobId, render }: { jobId: string; render: (job: Job) => React.ReactNode }) {
  const { t } = useTranslation();
  const { job, events } = useJobStream(jobId);
  if (!job) return <Spinner />;
  if (!isTerminal(job.status)) return <p className="flex items-center gap-2 text-sm text-muted-foreground"><Spinner />{events.filter((e) => e.type === "log").at(-1)?.text ?? t("common.loading", "Lädt …")}</p>;
  if (job.error && !job.result) return <ErrorView error={new Error(job.error)} />;
  return <>{render(job)}</>;
}

function Updates() {
  const { t } = useTranslation();
  const ro = !!useInfo().data?.settings.read_only;
  const [jobId, setJobId] = useState<string | null>(null);
  const [apply, setApply] = useState(false);
  const check = useMutation({ mutationFn: () => api.post<Job>("/system/update/check"), onSuccess: (j) => setJobId(j.job_id), onError: (e) => toast.error((e as Error).message) });
  const doApply = useMutation({ mutationFn: () => api.post<Job>("/system/update/apply"), onSuccess: (j) => { setApply(false); setJobId(j.job_id); }, onError: (e) => toast.error((e as Error).message) });
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2">
        <Button onClick={() => check.mutate()} disabled={check.isPending}>{check.isPending ? <Spinner /> : <RefreshCw />}{t("sys.check", "Auf Updates prüfen")}</Button>
        <Button variant="outline" disabled={ro} onClick={() => setApply(true)}>{t("sys.apply", "Aktualisieren")}</Button>
        <p className="text-xs text-muted-foreground">{t("sys.applyHint", "Aktualisiert brew-Tools und nuclei-Templates. Docker-Pins (ZAP, testssl.sh) bleiben bewusst manuell.")}</p>
      </div>
      {jobId && <JobResult jobId={jobId} render={(job) => (
        <Card><Table>
          <thead><tr><Th>{t("sys.component", "Komponente")}</Th><Th>{t("sys.installed", "Installiert")}</Th><Th>{t("sys.latest", "Neueste")}</Th><Th>Status</Th><Th>{t("sys.how", "Vorgehen")}</Th></tr></thead>
          <tbody>{((job.result?.rows ?? []) as { name: string; installed: string | null; latest: string | null; state: string; action: string }[]).map((r) => (
            <tr key={r.name}><Td className="font-medium">{r.name}</Td><Td className="font-mono text-xs">{r.installed ?? "–"}</Td><Td className="font-mono text-xs">{r.latest ?? "?"}</Td>
              <Td><Badge variant={r.state === "current" ? "success" : r.state === "outdated" ? "warning" : r.state === "missing" ? "danger" : "default"}>{r.state}</Badge></Td><Td className="text-xs text-muted-foreground">{r.state === "outdated" ? r.action : ""}</Td></tr>
          ))}</tbody>
        </Table></Card>
      )} />}
      <ConfirmDialog open={apply} onOpenChange={setApply} busy={doApply.isPending} title={t("sys.applyTitle", "Tools aktualisieren?")}
        description={t("sys.applyDesc", "Führt `brew upgrade` für semgrep, gitleaks, trivy und nuclei sowie `nuclei -ut` auf dem Server aus. Das verändert das System.")}
        confirmLabel={t("sys.apply", "Aktualisieren")} cancelLabel={t("common.cancel", "Abbrechen")} onConfirm={() => doApply.mutate()} />
    </div>
  );
}

function Maintenance() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const qc = useQueryClient();
  const ro = !!useInfo().data?.settings.read_only;
  const [days, setDays] = useState(30); const [keep, setKeep] = useState(""); const [jobId, setJobId] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const run = (dry: boolean) => api.post<Job>("/maintenance/prune", { raw_older_than: days, keep: keep ? Number(keep) : null, dry_run: dry });
  const dry = useMutation({ mutationFn: () => run(true), onSuccess: (j) => setJobId(j.job_id), onError: (e) => toast.error((e as Error).message) });
  const real = useMutation({ mutationFn: () => run(false), onSuccess: (j) => { setConfirm(false); toast.success(t("mt.started", "Aufräumen gestartet")); void qc.invalidateQueries({ queryKey: ["runs"] }); void nav({ to: "/jobs/$jobId", params: { jobId: j.job_id } }); }, onError: (e) => toast.error((e as Error).message) });
  const idx = useMutation({ mutationFn: () => api.post<Job>("/portfolio/index"), onSuccess: (j) => void nav({ to: "/jobs/$jobId", params: { jobId: j.job_id } }), onError: (e) => toast.error((e as Error).message) });
  return (
    <div className="space-y-4">
      <Card><CardHeader><CardTitle>{t("mt.prune", "Alte Daten aufräumen")}</CardTitle></CardHeader><CardContent className="space-y-4">
        <p className="text-sm text-muted-foreground">{t("mt.pruneDesc", "Der neueste abgeschlossene Run jeder Anwendung und laufende Runs werden nie gelöscht.")}</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t("mt.rawDays", "Rohausgaben löschen, wenn älter als (Tage)")}><Input type="number" min={0} value={days} onChange={(e) => setDays(Number(e.target.value))} /></Field>
          <Field label={t("mt.keep", "Nur die neuesten N Runs je Anwendung behalten")} hint={t("mt.keepHint", "Leer = keine Runs löschen")}><Input type="number" min={1} value={keep} onChange={(e) => setKeep(e.target.value)} /></Field>
        </div>
        <div className="flex gap-2"><Button variant="outline" onClick={() => dry.mutate()} disabled={dry.isPending}>{dry.isPending && <Spinner />}{t("mt.preview", "Vorschau (Dry-Run)")}</Button>
          <Button variant="destructive" disabled={ro} onClick={() => setConfirm(true)}><Trash2 />{t("mt.run", "Aufräumen")}</Button></div>
        {jobId && <JobResult jobId={jobId} render={(job) => {
          const r = job.result as { removed_runs: number; removed_raw: number; freed_bytes: number; actions: string[] } | null;
          return r ? <div className="space-y-2 text-sm"><p>{t("mt.result", "{{r}} Runs, {{w}} Rohverzeichnisse, {{s}}", { r: r.removed_runs, w: r.removed_raw, s: fmtBytes(r.freed_bytes) })}</p><CodeBlock maxHeight={200}>{r.actions.join("\n") || "–"}</CodeBlock></div> : null;
        }} />}
      </CardContent></Card>
      <Card><CardHeader><CardTitle>{t("mt.index", "Portfolio-Index")}</CardTitle></CardHeader><CardContent className="space-y-2">
        <p className="text-sm text-muted-foreground">{t("mt.indexDesc", "Schreibt eine Markdown-Übersicht aller Anwendungen nach <workspace>/reports/index.md (wie `secaudit report index`).")}</p>
        <Button variant="outline" disabled={ro || idx.isPending} onClick={() => idx.mutate()}>{t("mt.writeIndex", "index.md schreiben")}</Button></CardContent></Card>
      <ConfirmDialog open={confirm} onOpenChange={setConfirm} destructive busy={real.isPending} title={t("mt.confirmTitle", "Daten endgültig löschen?")}
        description={t("mt.confirmDesc", "Empfehlung: erst die Vorschau ansehen. Gelöschte Runs lassen sich nicht wiederherstellen.")}
        confirmLabel={t("mt.run", "Aufräumen")} cancelLabel={t("common.cancel", "Abbrechen")} onConfirm={() => real.mutate()} />
    </div>
  );
}

function ChangeLog() {
  const { t } = useTranslation();
  const q = useQuery({ queryKey: ["web-audit"], queryFn: () => api.get<{ total: number; items: Record<string, any>[] }>("/system/web-audit", { limit: 100 }) });
  const [open, setOpen] = useState<number | null>(null);
  return (
    <QueryBoundary q={q}>{(d) => d.items.length === 0 ? <p className="text-sm text-muted-foreground">{t("log.none", "Noch keine Änderungen über die Web-Oberfläche.")}</p> : (
      <Card><Table>
        <thead><tr><Th>{t("aud.time", "Zeit")}</Th><Th>{t("log.action", "Aktion")}</Th><Th>{t("log.who", "Von")}</Th><Th>{t("log.file", "Datei / Ziel")}</Th></tr></thead>
        <tbody>{d.items.map((r, i) => (
          <>
            <tr key={i} className="cursor-pointer hover:bg-muted/50" onClick={() => setOpen(open === i ? null : i)}>
              <Td className="whitespace-nowrap text-muted-foreground">{fmtDate(r.ts)}</Td><Td className="font-medium">{r.action}</Td>
              <Td className="font-mono text-xs">{r.actor?.user ?? r.actor?.ip ?? "–"}</Td><Td className="max-w-xs truncate font-mono text-xs" title={r.file ?? r.fingerprint}>{r.file ?? r.fingerprint ?? r.dest ?? ""}</Td>
            </tr>
            {open === i && r.diff && <tr key={`d${i}`}><td colSpan={4} className="p-3"><UnifiedDiff diff={r.diff} /></td></tr>}
          </>
        ))}</tbody>
      </Table></Card>
    )}</QueryBoundary>
  );
}

function Schema() {
  const { t } = useTranslation();
  const [which, setWhich] = useState("finding");
  const q = useQuery({ queryKey: ["schema", which], queryFn: () => api.get<Record<string, unknown>>(`/schema/${which}`) });
  const text = JSON.stringify(q.data ?? {}, null, 2);
  const dl = () => { const a = document.createElement("a"); a.href = URL.createObjectURL(new Blob([text], { type: "application/json" })); a.download = `${which}.schema.json`; a.click(); URL.revokeObjectURL(a.href); };
  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center gap-2">
        {(["finding", "config", "target"] as const).map((w) => <Button key={w} size="sm" variant={which === w ? "default" : "outline"} onClick={() => setWhich(w)}><FileJson />{w}</Button>)}
        <Button size="sm" variant="ghost" onClick={dl}><Download />{t("common.download", "Herunterladen")}</Button>
      </div>
      <CodeBlock maxHeight={560}>{text}</CodeBlock>
    </div>
  );
}

export function SystemPage() {
  const { t } = useTranslation();
  const info = useInfo();
  const i = info.data;
  const [tab, setTab] = useState("tools");
  return (
    <>
      <PageHeader title={t("nav.system", "System")} description={t("sys.desc", "Werkzeuge, Updates, Wartung und Änderungsprotokoll")} />
      {i && <Card className="mb-4"><CardContent className="pt-4"><dl className="grid gap-x-8 sm:grid-cols-2">
        <KV k="secaudit" mono>{i.version}</KV><KV k="Python" mono>{i.python}</KV><KV k={t("sys.cfg", "Config")} mono>{i.config_path}</KV><KV k="Workspace" mono>{i.workspace}</KV>
        <KV k={t("sys.bind", "Erreichbar über")} mono>{i.settings.host}:{i.settings.port}</KV><KV k={t("sys.clients", "Erlaubte Clients")} mono>{i.settings.allow_cidrs.join(", ")}</KV>
        <KV k="Max. Jobs">{i.settings.max_jobs}</KV><KV k={t("sys.mode", "Modus")}>{i.settings.read_only ? t("readonly.badge", "Schreibgeschützt") : t("sys.rw", "Lesen & Schreiben")}</KV>
      </dl></CardContent></Card>}
      <Tabs value={tab} onValueChange={setTab}>
        <TabsList><TabsTrigger value="tools">{t("sys.tab.tools", "Tools")}</TabsTrigger><TabsTrigger value="updates">{t("sys.tab.updates", "Updates")}</TabsTrigger>
          <TabsTrigger value="maint">{t("sys.tab.maint", "Wartung")}</TabsTrigger><TabsTrigger value="log">{t("sys.tab.log", "Änderungsprotokoll")}</TabsTrigger><TabsTrigger value="schema">{t("sys.tab.schema", "Schemas")}</TabsTrigger></TabsList>
        <TabsContent value="tools"><Tools /></TabsContent><TabsContent value="updates"><Updates /></TabsContent>
        <TabsContent value="maint"><Maintenance /></TabsContent><TabsContent value="log"><ChangeLog /></TabsContent><TabsContent value="schema"><Schema /></TabsContent>
      </Tabs>
    </>
  );
}
