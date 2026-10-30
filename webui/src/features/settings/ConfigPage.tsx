import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, History, Plus, Save, ShieldQuestion, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { ErrorView, PageHeader, QueryBoundary, UnifiedDiff } from "@/components/common";
import { HistoryDialog } from "@/components/HistoryDialog";
import { YamlEditor } from "@/components/YamlEditorLazy";
import { ListField, SelectField, TextField, type Setter } from "@/components/YamlFields";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Checkbox, Input, Select, Switch } from "@/components/ui/form";
import { Spinner } from "@/components/ui/misc";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, ApiError } from "@/lib/api";
import { useConfig, useInfo } from "@/lib/queries";
import type { Validation } from "@/lib/types";
import { getIn, setIn, tryParse } from "@/lib/yamlDoc";

interface ScopeEntry { host?: string; cidr?: string; ports?: number[] }

function ScopeList({ text, set, kind, ro }: { text: string; set: Setter; kind: "allow" | "deny"; ro: boolean }) {
  const { t } = useTranslation();
  const entries = (getIn(text, ["scope", kind]) as ScopeEntry[] | undefined) ?? [];
  const write = (next: ScopeEntry[]) => set(["scope", kind], next.length ? next : kind === "allow" ? [] : undefined);
  const upd = (i: number, patch: Partial<ScopeEntry> & { __kind?: "host" | "cidr"; __value?: string; __ports?: string }) => {
    const cur = { ...entries[i] };
    const e: ScopeEntry = {};
    const k: "host" | "cidr" = patch.__kind ?? (cur.cidr !== undefined ? "cidr" : "host");
    const val = patch.__value ?? cur.host ?? cur.cidr ?? "";
    e[k] = val;
    const ports = patch.__ports !== undefined ? patch.__ports.split(",").map((x) => parseInt(x.trim(), 10)).filter((n) => !Number.isNaN(n)) : cur.ports;
    if (ports && ports.length) e.ports = ports;
    write(entries.map((x, j) => (j === i ? e : x)));
  };
  return (
    <div className="space-y-2">
      {entries.length === 0 && <p className="text-sm text-muted-foreground">{kind === "allow" ? t("cfg.noAllow", "Leer – ohne Allowlist wird nichts gescannt (und die Config ist ungültig).") : t("cfg.noDeny", "Keine Sperren.")}</p>}
      {entries.map((e, i) => (
        <div key={i} className="flex flex-wrap items-center gap-2">
          <Select className="w-28" disabled={ro} value={e.cidr !== undefined ? "cidr" : "host"} onChange={(ev) => upd(i, { __kind: ev.target.value as "host" | "cidr" })} aria-label={t("cfg.kind", "Art")}><option value="host">Host</option><option value="cidr">CIDR</option></Select>
          <Input className="min-w-48 flex-1 font-mono" disabled={ro} value={e.host ?? e.cidr ?? ""} placeholder={e.cidr !== undefined ? "10.20.0.0/24" : "*.staging.example.com"} onChange={(ev) => upd(i, { __value: ev.target.value })} aria-label={t("cfg.value", "Wert")} />
          <Input className="w-40" disabled={ro} value={(e.ports ?? []).join(", ")} placeholder={t("cfg.ports", "Ports (alle)")} onChange={(ev) => upd(i, { __ports: ev.target.value })} aria-label="Ports" />
          <Button variant="ghost" size="icon" disabled={ro} aria-label={t("common.delete", "Löschen")} onClick={() => write(entries.filter((_, j) => j !== i))}><Trash2 /></Button>
        </div>
      ))}
      <Button size="sm" variant="outline" disabled={ro} onClick={() => write([...entries, { host: "" }])}><Plus />{t("cfg.addEntry", "Eintrag hinzufügen")}</Button>
    </div>
  );
}

function ScopeTester({ text }: { text: string }) {
  const { t } = useTranslation();
  const [value, setValue] = useState("");
  const [resolve, setResolve] = useState(false);
  const m = useMutation({ mutationFn: () => api.post<{ allowed: boolean; reason: string; ips: string[] }>("/config/scope-test", { value, scope_text: text, resolve }) });
  return (
    <Card>
      <CardHeader><CardTitle className="flex items-center gap-2"><ShieldQuestion className="size-4" />{t("cfg.tester", "Scope-Tester")}</CardTitle></CardHeader>
      <CardContent className="space-y-3">
        <p className="text-sm text-muted-foreground">{t("cfg.testerDesc", "Prüft eine URL, einen Host oder host:port gegen den aktuell bearbeiteten (auch ungespeicherten) Scope.")}</p>
        <div className="flex flex-wrap gap-2">
          <Input className="min-w-60 flex-1 font-mono" value={value} onChange={(e) => setValue(e.target.value)} onKeyDown={(e) => e.key === "Enter" && value && m.mutate()} placeholder="https://shop.staging.example.com:443/login" aria-label={t("cfg.testerInput", "Adresse")} />
          <Button disabled={!value || m.isPending} onClick={() => m.mutate()}>{m.isPending && <Spinner />}{t("cfg.test", "Prüfen")}</Button>
        </div>
        <Checkbox checked={resolve} onChange={setResolve} label={t("cfg.resolve", "DNS auflösen und die IPs gegen Deny-Liste und Sperrnetze prüfen")} />
        {m.error && <ErrorView error={m.error} />}
        {m.data && <p role="status" className={m.data.allowed ? "flex items-center gap-2 text-sm text-ok-text" : "flex items-center gap-2 text-sm text-destructive"}>
          {m.data.allowed ? <Check className="size-4" /> : <X className="size-4" />}{m.data.allowed ? t("cfg.allowed", "Erlaubt") : t("cfg.denied", "Abgelehnt")}: <span className="text-foreground">{m.data.reason}</span>{m.data.ips?.length ? <span className="font-mono text-xs text-muted-foreground"> ({m.data.ips.join(", ")})</span> : null}</p>}
      </CardContent>
    </Card>
  );
}

const FORMATS = ["md", "html", "pdf", "json", "sarif"];
const SEVS = ["low", "medium", "high", "critical", "info"];

function Editor({ initial, etag, path }: { initial: string; etag: string; path: string }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const ro = !!useInfo().data?.settings.read_only;
  const [text, setText] = useState(initial);
  const [tab, setTab] = useState("general");
  const [hist, setHist] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [currentEtag, setCurrentEtag] = useState(etag);
  const dirty = text !== initial;
  const parsed = useMemo(() => tryParse(text), [text]);
  const [deb, setDeb] = useState(text);
  useEffect(() => { const h = setTimeout(() => setDeb(text), 450); return () => clearTimeout(h); }, [text]);
  const val = useQuery({ queryKey: ["config-validate", deb], placeholderData: (p) => p, queryFn: () => api.post<Validation>("/config/validate", { text: deb }) });
  const v = val.data;
  const set: Setter = (p, value) => setText((cur) => setIn(cur, p, value));
  const save = useMutation({
    mutationFn: () => api.put<{ etag: string }>("/config", { text, etag: currentEtag }),
    onSuccess: (r) => { toast.success(t("cfg.saved", "Konfiguration gespeichert")); setCurrentEtag(r.etag); setConfirm(false); void qc.invalidateQueries(); window.setTimeout(() => window.location.reload(), 400); },
  });
  const restore = useMutation({
    mutationFn: (version: string) => api.post("/config/restore", { version }),
    onSuccess: () => { toast.success(t("hist.restored", "Version wiederhergestellt")); window.location.reload(); },
    onError: (e) => toast.error((e as Error).message),
  });
  const scopeChanges = v?.scope_changes && Object.keys(v.scope_changes).length > 0;
  const canSave = !ro && !parsed.error && !!v?.ok && dirty && !val.isFetching;
  const conflict = (save.error as ApiError | null)?.status === 409;
  const num = (path: string[], label: string, hint?: string) => <TextField text={text} set={set} path={path} label={label} hint={hint} type="number" />;
  const bool = (path: string[], label: string, dflt: boolean) => <Switch checked={(getIn(text, path) as boolean | undefined) ?? dflt} onChange={(x) => set(path, x === dflt ? undefined : x)} label={label} disabled={ro} />;
  const fm = (getIn(text, ["report", "formats"]) as string[] | undefined) ?? ["md", "html", "json", "sarif"];
  const sevs = (getIn(text, ["tools", "nuclei", "severity"]) as string[] | undefined) ?? ["low", "medium", "high", "critical"];

  return (
    <>
      <PageHeader title={t("nav.settings", "Konfiguration")} description={<span className="font-mono text-xs">{path}</span>}
        actions={<><Button variant="outline" onClick={() => setHist(true)}><History />{t("hist.title", "Versionen")}</Button>
          <Button disabled={!canSave} onClick={() => setConfirm(true)}>{save.isPending ? <Spinner /> : <Save />}{t("common.save", "Speichern")}</Button></>} />
      {ro && <p className="mb-4 rounded-md border border-warn/40 bg-warn/10 p-3 text-sm">{t("readonly.edit", "Der Server läuft schreibgeschützt – Änderungen können nicht gespeichert werden.")}</p>}
      {save.error && (conflict ? <p role="alert" className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">{t("tg.conflict", "Die Datei wurde zwischenzeitlich geändert. Lade die Seite neu und übernimm deine Änderungen erneut.")}</p> : <div className="mb-4"><ErrorView error={save.error} /></div>)}
      <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
        <div className="min-w-0">
          <Tabs value={tab} onValueChange={setTab}>
            <TabsList>
              {([["general", "Allgemein"], ["scope", "Scope"], ["report", "Berichte"], ["tools", "Tools"], ["triage", "Triage"], ["webui", "Web-UI"], ["yaml", "YAML"]] as const).map(([k, d]) => <TabsTrigger key={k} value={k}>{t(`cfg.tab.${k}`, d)}</TabsTrigger>)}
            </TabsList>
            {parsed.error && tab !== "yaml" ? <div className="pt-4"><ErrorView error={new Error(`YAML: ${parsed.error}`)} /></div> : (
              <fieldset disabled={ro}>
                <TabsContent value="general"><Card><CardContent className="grid gap-4 pt-4 sm:grid-cols-2">
                  <TextField text={text} set={set} path={["workspace"]} label="Workspace" hint={t("cfg.wsHint", "Datenbank, Runs, Historie. Relativ zur Config-Datei.")} />
                  <TextField text={text} set={set} path={["targets_dir"]} label="targets_dir" />
                  <SelectField text={text} set={set} path={["fail_on"]} label={t("cfg.failOn", "Gate: Fehler ab Severity")} dflt="high" options={["none", "info", "low", "medium", "high", "critical"].map((x) => [x, x] as [string, string])} hint={t("cfg.failOnHint", "Ein Scan endet mit Exit 1, wenn Findings ab dieser Stufe offen sind.")} />
                  <SelectField text={text} set={set} path={["gate_uses"]} label={t("cfg.gateUses", "Gate bewertet")} dflt="raw" options={[["raw", t("cfg.raw", "Scanner-Severity (raw)")], ["triaged", t("cfg.triaged", "Severity nach Triage")]]} />
                  {num(["max_run_minutes"], t("cfg.maxRun", "Zeitbudget je Scan (Minuten)"), "1–1440")}
                </CardContent></Card></TabsContent>
                <TabsContent value="scope"><div className="space-y-4">
                  <Card><CardHeader><CardTitle>Allowlist</CardTitle></CardHeader><CardContent className="space-y-3">
                    <p className="text-sm text-muted-foreground">{t("cfg.allowDesc", "Nur was hier steht, darf gescannt werden. Wildcards (*.example.com) gelten nur für Subdomains. Ein einziger Verstoß lehnt das ganze Target ab.")}</p>
                    <ScopeList text={text} set={set} kind="allow" ro={ro} /></CardContent></Card>
                  <Card><CardHeader><CardTitle>Denylist</CardTitle></CardHeader><CardContent className="space-y-3">
                    <p className="text-sm text-muted-foreground">{t("cfg.denyDesc", "Gewinnt immer gegen die Allowlist. Cloud-Metadaten (169.254.0.0/16) und Link-Local sind fest gesperrt.")}</p>
                    <ScopeList text={text} set={set} kind="deny" ro={ro} /></CardContent></Card>
                  <Card><CardContent className="space-y-3 pt-4">
                    {bool(["scope", "dns_check_resolved_ips"], t("cfg.dns", "Aufgelöste IPs gegen Deny-Liste und Sperrnetze prüfen"), true)}
                    {bool(["scope", "egress_proxy"], t("cfg.proxy", "Gesamten DAST-Verkehr über den Scope-Proxy leiten"), true)}</CardContent></Card>
                  <ScopeTester text={text} />
                </div></TabsContent>
                <TabsContent value="report"><Card><CardContent className="grid gap-4 pt-4 sm:grid-cols-2">
                  <SelectField text={text} set={set} path={["report", "language"]} label={t("cfg.lang", "Report-Sprache")} dflt="de" options={[["de", "Deutsch"], ["en", "English"]]} />
                  <fieldset className="space-y-2"><legend className="mb-1 text-[13px] font-medium">{t("cfg.formats", "Formate")}</legend>
                    {FORMATS.map((f) => <Checkbox key={f} checked={fm.includes(f)} label={f} onChange={(c) => set(["report", "formats"], FORMATS.filter((x) => (x === f ? c : fm.includes(x))))} />)}</fieldset>
                </CardContent></Card></TabsContent>
                <TabsContent value="tools"><div className="space-y-4">
                  <Card><CardContent className="grid gap-4 pt-4 sm:grid-cols-2">
                    <SelectField text={text} set={set} path={["tools", "prefer"]} label={t("cfg.prefer", "Bevorzugte Ausführung")} dflt="native" options={[["native", "native"], ["docker", "docker"]]} />
                    <div className="sm:col-span-2"><ListField text={text} set={set} path={["tools", "semgrep", "configs"]} label={t("cfg.semgrep", "semgrep-Regelsätze (einer pro Zeile)")} hint={t("cfg.semgrepHint", "Leer = Standard (p/default, p/php, …). Lokale Pfade relativ zur Config.")} placeholder="p/default" /></div>
                  </CardContent></Card>
                  <Card><CardHeader><CardTitle>nuclei</CardTitle></CardHeader><CardContent className="grid gap-4 sm:grid-cols-2">
                    <fieldset className="space-y-2"><legend className="mb-1 text-[13px] font-medium">{t("cfg.nucSev", "Severity")}</legend>
                      {SEVS.map((s) => <Checkbox key={s} checked={sevs.includes(s)} label={s} onChange={(c) => set(["tools", "nuclei", "severity"], SEVS.filter((x) => (x === s ? c : sevs.includes(x))))} />)}</fieldset>
                    <div className="space-y-4"><ListField text={text} set={set} path={["tools", "nuclei", "include_tags"]} label={t("cfg.nucTags", "Tags einschließen")} /><ListField text={text} set={set} path={["tools", "nuclei", "exclude_tags_passive"]} label={t("cfg.nucEx", "Tags ausschließen (passiv)")} /></div>
                  </CardContent></Card>
                  <Card><CardHeader><CardTitle>OWASP ZAP</CardTitle></CardHeader><CardContent className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    {num(["tools", "zap", "spider_minutes"], "Spider (min)")}{num(["tools", "zap", "ajax_minutes"], "AJAX-Spider (min)")}{num(["tools", "zap", "passive_wait_minutes"], t("cfg.passiveWait", "Passiv-Wartezeit (min)"))}{num(["tools", "zap", "active_minutes"], t("cfg.activeMin", "Aktiv (min)"))}
                  </CardContent></Card>
                  <Card><CardHeader><CardTitle>{t("cfg.images", "Docker-Images (Digest-Pins)")}</CardTitle></CardHeader><CardContent className="grid gap-4">
                    <p className="text-sm text-muted-foreground">{t("cfg.imagesHint", "Über die Oberfläche geänderte Images müssen per Digest fixiert sein (repo:tag@sha256:…).")}</p>
                    <TextField text={text} set={set} path={["tools", "images", "zap"]} label="ZAP" /><TextField text={text} set={set} path={["tools", "images", "testssl"]} label="testssl.sh" /></CardContent></Card>
                </div></TabsContent>
                <TabsContent value="triage"><Card><CardContent className="grid gap-4 pt-4 sm:grid-cols-2">
                  <TextField text={text} set={set} path={["triage", "model"]} label={t("cfg.model", "Modell")} placeholder="claude-opus-5-5" />
                  <SelectField text={text} set={set} path={["triage", "effort"]} label="Effort" dflt="medium" options={["low", "medium", "high", "xhigh", "max"].map((x) => [x, x] as [string, string])} />
                  <SelectField text={text} set={set} path={["triage", "min_severity"]} label={t("cfg.minSev", "Mindest-Severity")} dflt="low" options={["info", "low", "medium", "high", "critical"].map((x) => [x, x] as [string, string])} />
                  {num(["triage", "max_findings"], t("cfg.maxFindings", "Max. Findings je Lauf"))}
                  {num(["triage", "max_cost_usd"], t("cfg.maxCost", "Kostenbudget (USD)"), t("cfg.maxCostHint", "Darüber fragt der Job nach."))}
                  {num(["triage", "group_size"], t("cfg.group", "Gruppengröße (1–10)"))}{num(["triage", "concurrency"], t("cfg.conc", "Parallele Anfragen (1–16)"))}
                  <div className="space-y-3 sm:col-span-2">
                    {bool(["triage", "send_code_snippets"], t("cfg.snippets", "Code-Ausschnitte senden (±25 Zeilen)"), true)}
                    {bool(["triage", "send_http_evidence"], t("cfg.http", "HTTP-Evidenz senden"), true)}
                    {bool(["triage", "fallbacks"], t("cfg.fallbacks", "Server-seitige Fallback-Modelle erlauben"), true)}</div>
                </CardContent></Card></TabsContent>
                <TabsContent value="webui"><Card><CardContent className="grid gap-4 pt-4 sm:grid-cols-2">
                  <p className="rounded-md bg-sev-low/10 p-3 text-sm sm:col-span-2">{t("cfg.webLocked", "Wer die Oberfläche erreicht (Bind-Adresse, Netze, Host-Header, Schreibschutz, Roh-Downloads) wird aus Sicherheitsgründen nur direkt auf dem Server in secaudit.yaml geändert und wirkt nach einem Neustart. Hier lassen sich nur die Job-Einstellungen ändern.")}</p>
                  <fieldset disabled className="grid gap-4 opacity-70 sm:col-span-2 sm:grid-cols-2">
                    <TextField text={text} set={set} path={["webui", "host"]} label="Host (Bind)" placeholder="127.0.0.1" />{num(["webui", "port"], "Port")}
                    <div className="sm:col-span-2"><ListField text={text} set={set} path={["webui", "allow_cidrs"]} label={t("cfg.cidrs", "Erlaubte Client-Netze (eine pro Zeile)")} hint={t("cfg.cidrsHint", "Es gibt keine Anmeldung: nur diese Netze erreichen die Oberfläche.")} placeholder="10.20.0.0/24" /></div>
                    <div className="sm:col-span-2"><ListField text={text} set={set} path={["webui", "allowed_hosts"]} label={t("cfg.hosts", "Erlaubte Host-Header")} placeholder="secaudit.intern" /></div>
                    <div className="sm:col-span-2">{bool(["webui", "read_only"], t("cfg.readOnly", "Schreibgeschützt (keine Änderungen an Config, Targets, Unterdrückungen)"), false)}</div>
                  </fieldset>
                  {num(["webui", "max_jobs"], t("cfg.maxJobs", "Parallele Jobs (1–8)"))}{num(["webui", "confirm_timeout_minutes"], t("cfg.confirmTimeout", "Timeout für Rückfragen (min)"))}
                </CardContent></Card></TabsContent>
              </fieldset>
            )}
            <TabsContent value="yaml"><YamlEditor value={text} onChange={setText} readOnly={ro} height="620px" ariaLabel="YAML" />{parsed.error && <p role="alert" className="mt-2 text-sm text-destructive">{parsed.error}</p>}</TabsContent>
          </Tabs>
        </div>
        <Card className="h-fit xl:sticky xl:top-4">
          <CardHeader className="flex-row items-center justify-between"><CardTitle>{t("val.title", "Prüfung")}</CardTitle>{val.isFetching ? <Spinner /> : v?.ok ? <Badge variant="success"><Check className="size-3" />{t("val.ok", "gültig")}</Badge> : <Badge variant="danger"><X className="size-3" />{t("val.bad", "Fehler")}</Badge>}</CardHeader>
          <CardContent className="space-y-3 text-sm">
            {v?.errors.map((e, i) => <p key={i} className="text-destructive"><code className="font-mono text-xs">{e.loc}</code>: {e.msg}</p>)}
            {v?.warnings.map((w, i) => <p key={i} className="flex gap-1.5 text-warn-text"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" />{w}</p>)}
            {dirty && v?.ok && <p className="text-muted-foreground">{t("cfg.unsaved", "Ungespeicherte Änderungen")}</p>}
            {scopeChanges && <p className="font-medium text-warn-text">{t("cfg.scopeChanged", "Der Scope wird geändert – beim Speichern musst du das bestätigen.")}</p>}
          </CardContent>
        </Card>
      </div>
      <HistoryDialog base="/config" open={hist} onOpenChange={setHist} onRestore={(x) => restore.mutate(x)} busy={restore.isPending} readOnly={ro} />
      <Dialog open={confirm} onOpenChange={setConfirm}>
        <DialogContent className="max-w-2xl" closeLabel={t("common.close", "Schließen")}>
          <DialogHeader><DialogTitle>{scopeChanges ? t("cfg.confirmScope", "Scope-Änderung bestätigen") : t("cfg.confirmSave", "Änderungen speichern?")}</DialogTitle>
            <DialogDescription>{scopeChanges ? t("cfg.confirmScopeDesc", "Der Scope bestimmt, welche Ziele gescannt werden dürfen. Prüfe die Änderung sorgfältig.") : t("cfg.confirmSaveDesc", "Der vorherige Stand wird als Version gesichert.")}</DialogDescription></DialogHeader>
          <div className="mt-3 space-y-3">
            {scopeChanges && Object.entries(v!.scope_changes!).map(([kind, ch]) => (
              <div key={kind} className="rounded-md border p-3 text-sm"><p className="mb-1 font-semibold">{kind === "allow" ? "Allowlist" : "Denylist"}</p>
                {ch.added.map((a) => <p key={a} className="font-mono text-xs text-ok-text">+ {a}</p>)}{ch.removed.map((a) => <p key={a} className="font-mono text-xs text-destructive">− {a}</p>)}</div>
            ))}
            <UnifiedDiff diff={v?.diff ?? ""} />
          </div>
          <DialogFooter><Button variant="outline" onClick={() => setConfirm(false)}>{t("common.cancel", "Abbrechen")}</Button>
            <Button disabled={save.isPending} onClick={() => save.mutate()}>{save.isPending && <Spinner />}{t("common.save", "Speichern")}</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}

export function ConfigPage() {
  const q = useConfig();
  return <QueryBoundary q={q}>{(c) => <Editor key={c.etag} initial={c.text} etag={c.etag} path={c.path} />}</QueryBoundary>;
}
