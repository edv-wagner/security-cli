import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { BadgeCheck, EyeOff, Pencil, Sparkles, Undo2 } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { CodeBlock, ErrorView, KV, Loading, SeverityBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, Input, Select, Textarea } from "@/components/ui/form";
import { Spinner } from "@/components/ui/misc";
import { api } from "@/lib/api";
import { useFinding, useInfo } from "@/lib/queries";
import type { FindingDetail, FindingFull } from "@/lib/types";
import { cn, fmtDate, SEVERITIES } from "@/lib/utils";

const VERDICTS = ["true_positive", "likely_true_positive", "needs_review", "likely_false_positive", "false_positive"] as const;

export function verdictLabel(t: (k: string, d: string) => string, v?: string | null) {
  const m: Record<string, [string, string]> = {
    true_positive: ["verdict.tp", "Echter Fund"], likely_true_positive: ["verdict.ltp", "Wahrscheinlich echt"], needs_review: ["verdict.review", "Prüfen"],
    likely_false_positive: ["verdict.lfp", "Wahrscheinlich Fehlalarm"], false_positive: ["verdict.fp", "Fehlalarm"],
  };
  return v && m[v] ? t(m[v][0], m[v][1]) : "–";
}

function Location({ f }: { f: FindingFull }) {
  const { t } = useTranslation();
  const L = f.location;
  const rows: [string, string][] = [];
  if (L.kind === "code") { rows.push([t("fd.file", "Datei"), `${L.path}${L.start_line ? `:${L.start_line}` : ""}`]); if (L.commit) rows.push(["Commit", L.commit]); }
  if (L.kind === "dependency") rows.push([t("fd.pkg", "Paket"), `${L.package} ${L.installed_version} (${L.ecosystem})`], [t("fd.manifest", "Manifest"), L.manifest_path], [t("fd.fixed", "Behoben in"), (L.fixed_versions ?? []).join(", ") || "–"]);
  if (L.kind === "image") rows.push([t("fd.image", "Image"), L.image], [t("fd.pkg", "Paket"), `${L.package} ${L.installed_version}`], [t("fd.fixed", "Behoben in"), (L.fixed_versions ?? []).join(", ") || "–"]);
  if (L.kind === "http") rows.push(["URL", `${L.method} ${L.url}`], ...(L.parameter ? [[t("fd.param", "Parameter"), L.parameter] as [string, string]] : []));
  if (L.kind === "tls") rows.push(["Host", `${L.host}:${L.port}${L.starttls ? ` (${L.starttls})` : ""}`]);
  return (
    <>
      <dl>{rows.map(([k, v]) => <KV key={k} k={k} mono>{v}</KV>)}</dl>
      {L.kind === "code" && L.snippet && <CodeBlock className="mt-2">{L.snippet}</CodeBlock>}
      {f.additional_locations.length > 0 && <p className="mt-2 text-xs text-muted-foreground">{t("fd.more", "+ {{n}} weitere Fundorte", { n: f.additional_locations.length })}</p>}
    </>
  );
}

function TriageBlock({ f }: { f: FindingFull }) {
  const { t } = useTranslation();
  if (!f.triage) return <p className="text-sm text-muted-foreground">{t("fd.noTriage", "Noch nicht triagiert.")}</p>;
  const r = f.triage.result;
  return (
    <div className="space-y-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <Badge variant={r.verdict.includes("false") ? "success" : r.verdict.includes("true") ? "danger" : "warning"}>{verdictLabel(t, r.verdict)}</Badge>
        <Badge variant="outline">{t("fd.conf", "Konfidenz")}: {r.confidence}</Badge>
        <SeverityBadge severity={r.adjusted_severity} />
        {r.injection_suspected && <Badge variant="danger">{t("fd.injection", "Prompt-Injection vermutet")}</Badge>}
        <Badge variant="outline">{f.triage.source}{f.triage.model ? ` · ${f.triage.model}` : ""}</Badge>
      </div>
      <p className="text-muted-foreground">{r.severity_rationale}</p>
      <dl>
        <KV k={t("fd.risk", "Risiko")}>{r.risk.impact}</KV>
        <KV k={t("fd.pre", "Voraussetzungen")}>{r.risk.preconditions}</KV>
        <KV k={t("fd.surface", "Angriffsfläche")}>{r.risk.attack_surface}{r.risk.auth_required ? ` · ${t("fd.authReq", "Login nötig")}` : ""}</KV>
        <KV k={t("fd.reach", "Erreichbarkeit")}>{r.reachability}</KV>
        <KV k={t("fd.cause", "Ursache")}>{r.root_cause}</KV>
      </dl>
      <div>
        <p className="mb-1 font-medium">{t("fd.fix", "Behebung")} <Badge variant="outline">{t("fd.effort", "Aufwand")} {r.fix.effort}</Badge></p>
        <p>{r.fix.summary}</p>
        {r.fix.steps.length > 0 && <ol className="mt-1 list-decimal space-y-0.5 pl-5">{r.fix.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>}
        {r.fix.patch_suggestion && (
          <pre className="mt-2 max-h-72 overflow-auto rounded-md border bg-muted/40 py-2 font-mono text-xs scroll-thin">
            {r.fix.patch_suggestion.split("\n").map((l, i) => <div key={i} className={cn("px-3 whitespace-pre", l.startsWith("+") && "bg-ok/15 text-ok-text", l.startsWith("-") && "bg-destructive/15 text-destructive")}>{l || " "}</div>)}
          </pre>
        )}
      </div>
      {r.reviewer_notes && <p className="text-xs text-muted-foreground">{r.reviewer_notes}</p>}
    </div>
  );
}

function AcceptDialog({ open, onOpenChange, fp, app, onDone }: { open: boolean; onOpenChange: (o: boolean) => void; fp: string; app: string; onDone: () => void }) {
  const { t } = useTranslation();
  const [reason, setReason] = useState(""); const [days, setDays] = useState(90);
  const m = useMutation({
    mutationFn: () => api.post(`/findings/${encodeURIComponent(fp)}/accept`, { reason, days, app }),
    onSuccess: () => { toast.success(t("fd.accepted", "Als Unterdrückung gespeichert")); onOpenChange(false); onDone(); },
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{t("fd.acceptTitle", "Finding akzeptieren")}</DialogTitle>
          <DialogDescription>{t("fd.acceptDesc", "Schreibt eine befristete Unterdrückung in {{app}}.ignore.yaml. Das Finding bleibt im Report sichtbar (als „unterdrückt“); die Wirkung gilt ab dem nächsten Scan.", { app })}</DialogDescription></DialogHeader>
        <div className="mt-3 space-y-3">
          <Field label={t("fd.reason", "Begründung")} error={m.error ? (m.error as Error).message : null}><Textarea value={reason} onChange={(e) => setReason(e.target.value)} placeholder={t("fd.reasonPh", "Warum ist das Risiko akzeptabel?")} /></Field>
          <Field label={t("fd.days", "Gültig für (Tage, max. 365)")}><Input type="number" min={1} max={365} value={days} onChange={(e) => setDays(Number(e.target.value))} /></Field>
        </div>
        <DialogFooter><Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.cancel", "Abbrechen")}</Button>
          <Button disabled={m.isPending || reason.trim().length < 3} onClick={() => m.mutate()}>{m.isPending && <Spinner />}{t("fd.accept", "Akzeptieren")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function OverrideDialog({ open, onOpenChange, f, app, onDone }: { open: boolean; onOpenChange: (o: boolean) => void; f: FindingFull; app: string; onDone: () => void }) {
  const { t } = useTranslation();
  const [reason, setReason] = useState(f.override?.reason ?? ""); const [sev, setSev] = useState<string>(f.override?.severity ?? ""); const [verdict, setVerdict] = useState<string>(f.override?.verdict ?? "");
  const m = useMutation({
    mutationFn: () => api.put(`/findings/${encodeURIComponent(f.fingerprint)}/override`, { reason, severity: sev || null, verdict: verdict || null, app }),
    onSuccess: () => { toast.success(t("fd.overridden", "Override gespeichert")); onOpenChange(false); onDone(); },
  });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{t("fd.overrideTitle", "Bewertung übersteuern")}</DialogTitle>
          <DialogDescription>{t("fd.overrideDesc", "Deine Entscheidung schlägt die LLM-Triage und gilt in allen Läufen dieser Anwendung.")}</DialogDescription></DialogHeader>
        <div className="mt-3 space-y-3">
          <Field label={t("fd.severity", "Severity")}><Select value={sev} onChange={(e) => setSev(e.target.value)}><option value="">{t("fd.keep", "unverändert")}</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}</Select></Field>
          <Field label={t("fd.verdict", "Urteil")}><Select value={verdict} onChange={(e) => setVerdict(e.target.value)}><option value="">{t("fd.keep", "unverändert")}</option>{VERDICTS.map((v) => <option key={v} value={v}>{verdictLabel(t, v)}</option>)}</Select></Field>
          <Field label={t("fd.reason", "Begründung")} error={m.error ? (m.error as Error).message : null}><Textarea value={reason} onChange={(e) => setReason(e.target.value)} /></Field>
        </div>
        <DialogFooter><Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.cancel", "Abbrechen")}</Button>
          <Button disabled={m.isPending || reason.trim().length < 3 || (!sev && !verdict)} onClick={() => m.mutate()}>{m.isPending && <Spinner />}{t("common.save", "Speichern")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

function Body({ d, run, onChanged }: { d: FindingDetail; run: string; onChanged: () => void }) {
  const { t } = useTranslation();
  const info = useInfo();
  const ro = info.data?.settings.read_only;
  const f = d.finding;
  const [acc, setAcc] = useState(false); const [ovr, setOvr] = useState(false);
  const qc = useQueryClient();
  const removeOv = useMutation({
    mutationFn: () => api.del(`/findings/${encodeURIComponent(f.fingerprint)}/override`, { app: d.app_id }),
    onSuccess: () => { toast.success(t("fd.ovRemoved", "Override entfernt")); onChanged(); void qc.invalidateQueries({ queryKey: ["overrides"] }); },
  });
  const eff = f.override?.severity ?? f.triage?.result.adjusted_severity ?? f.severity;
  return (
    <div className="space-y-5 overflow-y-auto px-5 pb-6 scroll-thin">
      <div className="flex flex-wrap items-center gap-2">
        <SeverityBadge severity={eff} />
        {eff !== f.severity && <span className="text-xs text-muted-foreground">{t("fd.orig", "Scanner: {{s}}", { s: f.severity })}</span>}
        {d.is_new && <Badge variant="danger">{t("fd.new", "neu")}</Badge>}
        {f.status === "suppressed" && <Badge variant="default"><EyeOff className="size-3" />{t("fd.suppressed", "unterdrückt")}</Badge>}
        {f.override && <Badge variant="info"><Pencil className="size-3" />{t("fd.override", "übersteuert")}</Badge>}
        <Badge variant="outline">{f.category}</Badge>
      </div>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" variant="outline" disabled={ro} onClick={() => setAcc(true)}><BadgeCheck />{t("fd.accept", "Akzeptieren")}</Button>
        <Button size="sm" variant="outline" disabled={ro} onClick={() => setOvr(true)}><Pencil />{t("fd.overrideBtn", "Übersteuern")}</Button>
        {f.override && <Button size="sm" variant="ghost" disabled={ro || removeOv.isPending} onClick={() => removeOv.mutate()}><Undo2 />{t("fd.removeOv", "Override entfernen")}</Button>}
        {ro && <span className="self-center text-xs text-warn-text">{t("readonly.badge", "Schreibgeschützt")}</span>}
      </div>
      {f.suppression && <p className="rounded-md bg-muted p-2 text-sm">{t("fd.supInfo", "Unterdrückt bis {{d}}: {{r}}", { d: f.suppression.expires, r: f.suppression.reason })}</p>}
      {f.override && <p className="rounded-md bg-sev-low/10 p-2 text-sm">{t("fd.ovInfo", "Override: {{r}}", { r: f.override.reason })}</p>}

      <section><h3 className="mb-1 text-sm font-semibold">{t("fd.desc", "Beschreibung")}</h3><p className="whitespace-pre-wrap text-sm">{f.description || "–"}</p></section>
      <section><h3 className="mb-1 text-sm font-semibold">{t("fd.where", "Fundort")}</h3><Location f={f} /></section>
      {f.evidence && <section><h3 className="mb-1 text-sm font-semibold">{t("fd.evidence", "Evidenz (redigiert)")}</h3><CodeBlock>{f.evidence}</CodeBlock></section>}
      <section>
        <h3 className="mb-1 text-sm font-semibold">{t("fd.meta", "Details")}</h3>
        <dl>
          <KV k={t("fd.source", "Quelle")}>{f.sources.map((s) => `${s.tool}${s.tool_version ? ` ${s.tool_version}` : ""} · ${s.rule_id}`).join("; ")}</KV>
          {f.cwe.length > 0 && <KV k="CWE">{f.cwe.join(", ")}</KV>}
          {f.vuln_ids.length > 0 && <KV k="CVE / ID">{f.vuln_ids.join(", ")}</KV>}
          {f.owasp.length > 0 && <KV k="OWASP">{f.owasp.join(", ")}</KV>}
          {f.cvss && <KV k="CVSS">{f.cvss.score} ({f.cvss.version}){f.cvss.vector ? ` ${f.cvss.vector}` : ""}</KV>}
          <KV k={t("fd.occ", "Vorkommen")}>{f.occurrences}</KV>
          <KV k={t("fd.seen", "Zuerst / zuletzt gesehen")}>{fmtDate(f.first_seen)} / {fmtDate(f.last_seen)}</KV>
          <KV k="Fingerprint" mono>{f.fingerprint}</KV>
        </dl>
      </section>
      {f.remediation && <section><h3 className="mb-1 text-sm font-semibold">{t("fd.remediation", "Empfehlung des Scanners")}</h3><p className="whitespace-pre-wrap text-sm">{f.remediation}</p></section>}
      <section><h3 className="mb-2 flex items-center gap-1.5 text-sm font-semibold"><Sparkles className="size-4 text-primary" />{t("fd.triage", "LLM-Triage")}</h3><TriageBlock f={f} /></section>
      <section>
        <h3 className="mb-1 text-sm font-semibold">{t("fd.history", "Verlauf")}</h3>
        <ul className="space-y-1 text-sm">
          {d.history.runs.map((r) => (
            <li key={r.run_id} className="flex items-center justify-between gap-2">
              <Link to="/runs/$runId" params={{ runId: r.run_id }} search={{ app: d.app_id }} className={cn("font-mono text-xs hover:underline", r.run_id === run && "font-bold")}>{r.run_id}</Link>
              <span className="text-xs text-muted-foreground">{fmtDate(r.started)} · {r.severity} · {r.status}</span>
            </li>
          ))}
        </ul>
      </section>
      {f.references.length > 0 && <section><h3 className="mb-1 text-sm font-semibold">{t("fd.refs", "Referenzen")}</h3>
        <ul className="space-y-0.5 text-sm">{f.references.slice(0, 10).map((r) => <li key={r} className="break-all"><a className="text-primary hover:underline" href={r} target="_blank" rel="noreferrer noopener">{r}</a></li>)}</ul></section>}
      <AcceptDialog open={acc} onOpenChange={setAcc} fp={f.fingerprint} app={d.app_id} onDone={() => { onChanged(); void qc.invalidateQueries({ queryKey: ["suppressions-all"] }); }} />
      {ovr && <OverrideDialog open={ovr} onOpenChange={setOvr} f={f} app={d.app_id} onDone={() => { onChanged(); void qc.invalidateQueries({ queryKey: ["overrides"] }); }} />}
    </div>
  );
}

export function FindingDrawer({ fp, run, app, onClose }: { fp: string | null; run: string; app?: string; onClose: () => void }) {
  const { t } = useTranslation();
  const q = useFinding(fp, run, app);
  const qc = useQueryClient();
  const refresh = () => { void q.refetch(); void qc.invalidateQueries({ queryKey: ["findings"] }); void qc.invalidateQueries({ queryKey: ["run"] }); };
  return (
    <Dialog open={!!fp} onOpenChange={(o) => !o && onClose()}>
      <DialogContent side="right" closeLabel={t("common.close", "Schließen")}>
        <DialogHeader className="border-b px-5 py-4"><DialogTitle className="pr-6 text-base leading-snug">{q.data?.finding.title ?? t("common.loading", "Lädt …")}</DialogTitle>
          <DialogDescription className="font-mono text-xs">{fp}</DialogDescription></DialogHeader>
        <div className="mt-4 flex min-h-0 flex-1 flex-col">
          {q.isLoading && <div className="px-5"><Loading /></div>}
          {q.error && <div className="px-5"><ErrorView error={q.error} /></div>}
          {q.data && <Body d={q.data} run={run} onChanged={refresh} />}
        </div>
      </DialogContent>
    </Dialog>
  );
}
