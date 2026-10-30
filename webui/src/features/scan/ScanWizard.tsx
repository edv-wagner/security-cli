import { useMutation } from "@tanstack/react-query";
import { useNavigate, useSearch } from "@tanstack/react-router";
import { AlertTriangle, Check, ChevronLeft, ChevronRight, Info, Play, ShieldAlert } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { ErrorView, Loading, PageHeader, QueryBoundary } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox, Field, Input, Select } from "@/components/ui/form";
import { Spinner, Table, Td, Th } from "@/components/ui/misc";
import { api, ApiError } from "@/lib/api";
import { useDoctor, useInfo, useRuns, useTargets } from "@/lib/queries";
import type { Job, Plan, PlanResponse, ScanBody } from "@/lib/types";
import { cn, fmtDate } from "@/lib/utils";

const STEPS = ["target", "options", "plan"] as const;

export function ScanWizard() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const search = useSearch({ from: "/scan/new" });
  const targets = useTargets();
  const doctor = useDoctor();
  const info = useInfo();
  const [step, setStep] = useState(0);
  const [all, setAll] = useState(false);
  const [app, setApp] = useState<string>(search.target ?? "");
  const [profile, setProfile] = useState<"passive" | "active">("passive");
  const [sast, setSast] = useState(true);
  const [dast, setDast] = useState(true);
  const [triage, setTriage] = useState(false);
  const [triageMode, setTriageMode] = useState<"sync" | "batch">("sync");
  const [triageDry, setTriageDry] = useState(false);
  const [baseline, setBaseline] = useState("");
  const [requireAuth, setRequireAuth] = useState(false);
  const [sarif, setSarif] = useState("");
  const [typed, setTyped] = useState("");

  const runs = useRuns({ app: app || undefined, status: "completed", limit: 20 });
  const usable = (targets.data ?? []).filter((x) => x.status !== "INVALID");
  useEffect(() => { if (!app && usable.length === 1) setApp(usable[0].key); }, [usable, app]);

  const target = (targets.data ?? []).find((x) => x.key === app);
  const stages = useMemo(() => [...(sast ? ["sast" as const] : []), ...(dast ? ["dast" as const] : [])], [sast, dast]);
  const body: ScanBody = {
    app: all ? null : app, all_targets: all, profile, stages, triage: triage || triageDry, triage_dry_run: triageDry,
    triage_mode: triageMode, baseline: !all && baseline ? baseline : null, require_auth: requireAuth,
    confirm_target_id: typed || null, sarif_export: sarif || null,
  };

  const plan = useMutation({ mutationFn: () => api.post<PlanResponse>("/scans/plan", body) });
  const start = useMutation({
    mutationFn: () => api.post<Job>("/scans", body),
    onSuccess: (j) => { toast.success(t("scan.started", "Scan gestartet")); void nav({ to: "/jobs/$jobId", params: { jobId: j.job_id } }); },
  });

  const needsTyped = profile === "active" && dast && !all;
  const canNext0 = all || !!app;
  const canNext1 = stages.length > 0;
  const planOk = plan.data?.plans.every((p) => p.gate.ok) ?? false;
  const planAny = plan.data?.plans.some((p) => p.gate.ok) ?? false;
  const canStart = (all ? planAny : planOk) && (!needsTyped || typed === app) && !start.isPending;

  const go = (n: number) => { setStep(n); if (n === 2) { setTyped(""); plan.mutate(); } };
  const allowActive = target?.allow_active;

  return (
    <>
      <PageHeader title={t("scan.title", "Neuer Scan")} description={t("scan.desc", "SAST → DAST → (Triage) → Report – wie `secaudit scan`, mit Vorschau vor dem Start.")} />
      <ol className="mb-5 flex flex-wrap gap-2" aria-label={t("scan.steps", "Schritte")}>
        {STEPS.map((s, i) => (
          <li key={s}>
            <button type="button" disabled={i > step} onClick={() => go(i)} aria-current={i === step ? "step" : undefined}
              className={cn("flex items-center gap-2 rounded-full border px-3 py-1.5 text-sm", i === step ? "border-primary bg-accent font-medium text-accent-foreground" : i < step ? "text-foreground" : "text-muted-foreground")}>
              <span className={cn("grid size-5 place-items-center rounded-full text-[11px]", i < step ? "bg-primary text-primary-foreground" : "bg-muted")}>{i < step ? <Check className="size-3" /> : i + 1}</span>
              {t(`scan.step.${s}`, { target: "Ziel", options: "Optionen", plan: "Plan & Start" }[s])}
            </button>
          </li>
        ))}
      </ol>

      {step === 0 && (
        <Card>
          <CardHeader><CardTitle>{t("scan.s1.title", "Was soll gescannt werden?")}</CardTitle>
            <CardDescription>{t("scan.s1.desc", "Gescannt wird nur, was in der Scope-Allowlist steht. Targets mit Fehlern sind nicht auswählbar.")}</CardDescription></CardHeader>
          <CardContent className="space-y-4">
            <QueryBoundary q={targets}>
              {(rows) => rows.length === 0 ? <p className="text-sm text-muted-foreground">{t("scan.noTargets", "Es gibt noch keine Targets. Lege zuerst unter „Targets“ eines an.")}</p> : (
                <>
                  <Checkbox checked={all} onChange={setAll} label={t("scan.all", "Alle Targets nacheinander scannen")}
                    hint={t("scan.allHint", "Nur passiv und ohne Baseline (wie `scan --all`).")} />
                  <div className={cn("grid gap-2 sm:grid-cols-2", all && "pointer-events-none opacity-50")} role="radiogroup" aria-label={t("scan.target", "Target")}>
                    {rows.map((tg) => (
                      <label key={tg.key} className={cn("flex cursor-pointer items-start gap-3 rounded-lg border p-3", app === tg.key && "border-primary bg-accent/50", tg.status === "INVALID" && "cursor-not-allowed opacity-60")}>
                        <input type="radio" name="target" className="mt-1 accent-[var(--primary)]" disabled={tg.status === "INVALID"} checked={app === tg.key} onChange={() => setApp(tg.key)} />
                        <span className="min-w-0 flex-1">
                          <span className="flex items-center gap-2 font-medium">{tg.id}
                            {tg.status === "BLOCKED" && <Badge variant="danger">{t("targets.blocked", "Gesperrt")}</Badge>}
                            {tg.status === "INVALID" && <Badge variant="danger">{t("targets.invalid", "Ungültig")}</Badge>}
                          </span>
                          <span className="block truncate text-xs text-muted-foreground">{tg.name} · {tg.environment} · {tg.stages.join(", ")}</span>
                          {tg.status === "BLOCKED" && <span className="mt-1 block text-xs text-destructive">{tg.reasons[0]}</span>}
                        </span>
                      </label>
                    ))}
                  </div>
                </>
              )}
            </QueryBoundary>
          </CardContent>
        </Card>
      )}

      {step === 1 && (
        <div className="grid gap-4 lg:grid-cols-2">
          <Card>
            <CardHeader><CardTitle>{t("scan.s2.scope", "Umfang")}</CardTitle></CardHeader>
            <CardContent className="space-y-4">
              <Field label={t("scan.profile", "Profil")}>
                <Select value={profile} onChange={(e) => setProfile(e.target.value as "passive" | "active")} disabled={all}>
                  <option value="passive">{t("scan.passive", "passiv (empfohlen)")}</option>
                  <option value="active">{t("scan.active", "aktiv")}</option>
                </Select>
              </Field>
              {profile === "active" && (
                <div role="alert" className="flex gap-2 rounded-md border border-warn/50 bg-warn/10 p-3 text-sm">
                  <AlertTriangle className="mt-0.5 size-4 shrink-0 text-warn-text" />
                  <div>
                    <p className="font-medium">{t("scan.activeWarn", "Aktiver Scan")}</p>
                    <p>{t("scan.activeWarnText", "ZAP sendet Formulare und kann Daten auf dem Ziel verändern. Nur gegen Wegwerf-Umgebungen mit dedizierten Testkonten – nie gegen Produktion.")}</p>
                    {target && !allowActive && <p className="mt-1 text-destructive">{t("scan.activeBlocked", "Dieses Target hat allow_active: false – der Scan wird abgelehnt.")}</p>}
                  </div>
                </div>
              )}
              <fieldset className="space-y-2">
                <legend className="mb-1 text-[13px] font-medium">{t("scan.stages", "Stufen")}</legend>
                <Checkbox checked={sast} onChange={setSast} label="SAST" hint={t("scan.sastHint", "semgrep, gitleaks, trivy – Code, Abhängigkeiten, Secrets, Container-Config")} />
                <Checkbox checked={dast} onChange={setDast} label="DAST" hint={t("scan.dastHint", "testssl.sh, nuclei, OWASP ZAP – laufende Anwendung, über den Scope-Proxy")} />
                {!canNext1 && <p className="text-xs text-destructive">{t("scan.needStage", "Mindestens eine Stufe wählen.")}</p>}
              </fieldset>
              <Checkbox checked={requireAuth} onChange={setRequireAuth} label={t("scan.requireAuth", "Abbrechen, wenn der DAST-Login fehlschlägt")}
                hint={t("scan.requireAuthHint", "Sonst läuft DAST unauthentifiziert weiter (mit Warnung).")} />
            </CardContent>
          </Card>
          <div className="space-y-4">
            <Card>
              <CardHeader><CardTitle>{t("scan.s2.triage", "LLM-Triage (optional)")}</CardTitle>
                <CardDescription>{t("scan.triageDesc", "Ohne diese Option verlässt nichts den Rechner. Gesendet werden nur redigierte Auszüge, nie Secret-Werte.")}</CardDescription></CardHeader>
              <CardContent className="space-y-3">
                <Checkbox checked={triage} onChange={(v) => { setTriage(v); if (v) setTriageDry(false); }} label={t("scan.triage", "Findings von Claude triagieren lassen")} />
                {triage && !doctor.isLoading && !doctor.data?.anthropic_credentials && (
                  <p className="flex gap-2 rounded-md bg-warn/10 p-2 text-xs text-warn-text"><Info className="size-4 shrink-0" />{t("scan.noKey", "Auf dem Server sind keine Anthropic-Credentials gesetzt – die Triage wird übersprungen.")}</p>
                )}
                <Field label={t("scan.triageMode", "Modus")}>
                  <Select value={triageMode} onChange={(e) => setTriageMode(e.target.value as "sync" | "batch")} disabled={!triage && !triageDry}>
                    <option value="sync">{t("scan.sync", "sofort (sync)")}</option>
                    <option value="batch">{t("scan.batch", "Batch (≈50 % günstiger, später abholen)")}</option>
                  </Select>
                </Field>
                <Checkbox checked={triageDry} onChange={(v) => { setTriageDry(v); if (v) setTriage(false); }} label={t("scan.triageDry", "Nur Dry-Run: Payloads schreiben, nichts senden")} />
              </CardContent>
            </Card>
            <Card>
              <CardHeader><CardTitle>{t("scan.s2.compare", "Vergleich & Export")}</CardTitle></CardHeader>
              <CardContent className="space-y-3">
                <Field label={t("scan.baseline", "Baseline")} hint={t("scan.baselineHint", "Mit Baseline zählt das Gate nur NEUE Findings (CI-Modus).")}>
                  <Select value={baseline} onChange={(e) => setBaseline(e.target.value)} disabled={all || !app}>
                    <option value="">{t("scan.noBaseline", "keine – alle Findings zählen")}</option>
                    <option value="latest">{t("scan.latest", "letzter Lauf (latest)")}</option>
                    {(runs.data?.items ?? []).map((r) => <option key={r.run_id} value={r.run_id}>{r.run_id} · {fmtDate(r.started)}</option>)}
                  </Select>
                </Field>
                <Field label={t("scan.sarif", "SARIF zusätzlich exportieren")} hint={t("scan.sarifHint", "Dateiname, wird unter <workspace>/exports/ abgelegt. Der SARIF-Download am Run ist immer verfügbar.")}>
                  <Input value={sarif} onChange={(e) => setSarif(e.target.value)} placeholder="secaudit.sarif" />
                </Field>
              </CardContent>
            </Card>
          </div>
        </div>
      )}

      {step === 2 && (
        <div className="space-y-4">
          {plan.isPending && <Loading label={t("scan.planning", "Gates und Tools werden geprüft …")} />}
          {plan.error && <ErrorView error={plan.error} retry={() => plan.mutate()} />}
          {plan.data && (
            <>
              {plan.data.plans.map((p) => <PlanCard key={p.target} plan={p} />)}
              <Card>
                <CardContent className="space-y-3 pt-4 text-sm">
                  <p>{t("scan.summary", "Profil: {{p}} · Stufen: {{s}}", { p: profile, s: stages.join(" + ").toUpperCase() })}
                    {plan.data.triage && <> · {t("scan.triageOn", "Triage: {{m}} ({{model}}, Budget ${{b}})", { m: plan.data.triage, model: plan.data.model, b: plan.data.budget_usd.toFixed(2) })}</>}</p>
                  {needsTyped && (
                    <div className="max-w-md rounded-md border border-warn/50 bg-warn/10 p-3">
                      <Field label={t("scan.typeId", "Zur Bestätigung die Target-ID „{{id}}“ eintippen", { id: app })}>
                        <Input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" placeholder={app} aria-label={t("scan.typeIdLabel", "Target-ID zur Bestätigung")} />
                      </Field>
                    </div>
                  )}
                  {start.error && <ErrorView error={start.error as ApiError} />}
                </CardContent>
              </Card>
            </>
          )}
        </div>
      )}

      <div className="mt-6 flex items-center justify-between">
        <Button variant="outline" disabled={step === 0} onClick={() => go(step - 1)}><ChevronLeft />{t("common.back", "Zurück")}</Button>
        {step < 2 ? (
          <Button disabled={step === 0 ? !canNext0 : !canNext1} onClick={() => go(step + 1)}>{t("common.next", "Weiter")}<ChevronRight /></Button>
        ) : (
          <Button size="lg" disabled={!canStart || info.data?.running_jobs === undefined} onClick={() => start.mutate()}>
            {start.isPending ? <Spinner /> : <Play />}{t("scan.start", "Scan starten")}
          </Button>
        )}
      </div>
    </>
  );
}

function PlanCard({ plan }: { plan: Plan }) {
  const { t } = useTranslation();
  return (
    <Card className={cn(!plan.gate.ok && "border-destructive/50")}>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2"><ShieldAlert className="size-4" />{plan.target}
          {plan.environment && <Badge variant="outline">{plan.environment}</Badge>}</CardTitle>
        {plan.gate.ok ? <Badge variant="success"><Check className="size-3" />{t("scan.gateOk", "Freigegeben")}</Badge> : <Badge variant="danger">{t("scan.gateNo", "Abgelehnt – nichts wird gescannt")}</Badge>}
      </CardHeader>
      <CardContent className="space-y-3">
        {plan.error && <p className="text-sm text-destructive">{plan.error}</p>}
        {plan.gate.reasons.length > 0 && <ul className="list-disc pl-5 text-sm text-destructive">{plan.gate.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
        {plan.gate.notes.length > 0 && <ul className="list-disc pl-5 text-xs text-muted-foreground">{plan.gate.notes.map((r, i) => <li key={i}>{r}</li>)}</ul>}
        {plan.steps.length > 0 && (
          <Table>
            <thead><tr><Th>{t("scan.col.stage", "Stufe")}</Th><Th>{t("scan.col.tool", "Tool")}</Th><Th>{t("scan.col.what", "Was")}</Th><Th>{t("scan.col.ready", "Bereit")}</Th></tr></thead>
            <tbody>
              {plan.steps.map((s, i) => (
                <tr key={i}><Td className="uppercase text-xs">{s.stage}</Td><Td className="font-medium">{s.tool}</Td><Td className="text-muted-foreground">{s.what}</Td>
                  <Td>{s.ready ? <Badge variant="success">{t("common.yes", "ja")}</Badge> : <Badge variant="warning" title={s.note}>{t("scan.missing", "fehlt")}</Badge>}</Td></tr>
              ))}
            </tbody>
          </Table>
        )}
        {plan.missing_tools.length > 0 && (
          <p className="flex gap-2 text-sm text-warn-text"><AlertTriangle className="size-4 shrink-0" />{t("scan.missingTools", "Diese Scanner werden übersprungen und erscheinen als Abdeckungslücke: {{tools}}", { tools: plan.missing_tools.join(", ") })}</p>
        )}
      </CardContent>
    </Card>
  );
}
