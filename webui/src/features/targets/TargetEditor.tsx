import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useNavigate, useParams } from "@tanstack/react-router";
import { AlertTriangle, Check, Copy, History, KeyRound, Play, Save, Trash2, X } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { ConfirmDialog, ErrorView, PageHeader, QueryBoundary, UnifiedDiff } from "@/components/common";
import { HistoryDialog } from "@/components/HistoryDialog";
import { YamlEditor } from "@/components/YamlEditorLazy";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, Input, Select, Switch, Textarea } from "@/components/ui/form";
import { Spinner } from "@/components/ui/misc";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api, ApiError } from "@/lib/api";
import { useInfo, useSecrets, useTarget } from "@/lib/queries";
import type { EnvStatus, TargetDetail, Validation } from "@/lib/types";
import { SecretDialog } from "@/features/secrets/SecretDialog";
import { ListField, TextField, type Setter } from "@/components/YamlFields";
import { envName, envRef, getIn, isPlain, NEW_TARGET, setIn, tryParse } from "@/lib/yamlDoc";

type EnvMap = Record<string, EnvStatus>;
type SetSecret = ((name: string) => void) | undefined;

/** "gesetzt" says nothing about who set it: the vault is ours to change, the server environment is not. */
function EnvBadge({ status }: { status?: EnvStatus }) {
  const { t } = useTranslation();
  if (!status?.set) return <Badge variant="warning">{t("tg.env.unset", "nicht gesetzt")}</Badge>;
  return <Badge variant="success">{status.source === "vault" ? t("tg.env.vault", "gesetzt (Vault)") : status.source === "env" ? t("tg.env.fromEnv", "gesetzt (Umgebung)") : t("tg.env.set", "gesetzt")}</Badge>;
}

function SetSecretButton({ name, status, onSetSecret }: { name: string; status?: EnvStatus; onSetSecret: SetSecret }) {
  const { t } = useTranslation();
  if (!onSetSecret) return null;
  return (
    <Button type="button" size="sm" variant="ghost" onClick={() => onSetSecret(name)}>
      <KeyRound />{status?.source === "vault" ? t("sec.replace", "Ersetzen") : t("sec.set", "Wert setzen")}
    </Button>
  );
}

function CredField({ text, set, path, label, env, onSetSecret }: { text: string; set: Setter; path: string[]; label: string; env: EnvMap; onSetSecret: SetSecret }) {
  const { t } = useTranslation();
  const v = getIn(text, path);
  const name = envName(v);
  const plain = isPlain(v);
  return (
    <Field label={label} hint={t("tg.cred.hint", "Name der Variablen – der Wert steht nie in der Datei, sondern in der Server-Umgebung oder im verschlüsselten Vault.")}
      error={plain ? t("tg.cred.plain", "Klartext-Wert gefunden – ersetze ihn durch einen ENV-Namen.") : null}>
      <div className="flex items-center gap-2">
        <span className="font-mono text-sm text-muted-foreground">{"${"}</span>
        <Input className="font-mono" placeholder="SHOP_TEST_PASS" value={name} onChange={(e) => set(path, envRef(e.target.value.replace(/[^A-Za-z0-9_]/g, "")))} />
        <span className="font-mono text-sm text-muted-foreground">{"}"}</span>
        {name && <><EnvBadge status={env[name]} /><SetSecretButton name={name} status={env[name]} onSetSecret={onSetSecret} /></>}
      </div>
    </Field>
  );
}

function Form({ text, set, env, isNew, onSetSecret }: { text: string; set: Setter; env: EnvMap; isNew: boolean; onSetSecret: SetSecret }) {
  const { t } = useTranslation();
  const hasRepo = getIn(text, ["repo"]) !== undefined;
  const hasWeb = getIn(text, ["web"]) !== undefined;
  const authType = (getIn(text, ["web", "auth", "type"]) as string | undefined) ?? "none";
  const sel = (path: string[], opts: [string, string][], dflt: string) => (
    <Select value={(getIn(text, path) as string) ?? dflt} onChange={(e) => set(path, e.target.value)}>{opts.map(([v, l]) => <option key={v} value={v}>{l}</option>)}</Select>
  );
  const bool = (path: string[], label: string, dflt = false) => <Switch checked={(getIn(text, path) as boolean | undefined) ?? dflt} onChange={(v) => set(path, v === dflt ? undefined : v)} label={label} />;
  return (
    <div className="space-y-4">
      <Card><CardHeader><CardTitle>{t("tg.f.general", "Allgemein")}</CardTitle></CardHeader><CardContent className="grid gap-4 sm:grid-cols-2">
        <TextField text={text} set={set} path={["id"]} label="ID" hint={t("tg.f.idHint", "Kleinbuchstaben, Ziffern, „-“; entspricht dem Dateinamen.")} disabled={!isNew} />
        <TextField text={text} set={set} path={["name"]} label={t("tg.f.name", "Name")} />
        <Field label={t("tg.col.env", "Umgebung")}>{sel(["environment"], [["local", "local"], ["staging", "staging"], ["production", "production"]], "local")}</Field>
        <Field label={t("tg.f.exposure", "Erreichbarkeit")} hint={t("tg.f.exposureHint", "Kontext für die Triage")}>{sel(["exposure"], [["internal", "internal"], ["internet", "internet"], ["local", "local"]], "internal")}</Field>
        <ListField text={text} set={set} path={["data_classes"]} label={t("tg.f.data", "Datenklassen (eine pro Zeile)")} placeholder="personal_data" />
        <Field label={t("tg.f.notes", "Kontext-Notizen")} hint={t("tg.f.notesHint", "Wird der Triage als Hintergrund mitgegeben.")}>
          <Textarea rows={3} value={(getIn(text, ["context_notes"]) as string) ?? ""} onChange={(e) => set(["context_notes"], e.target.value)} /></Field>
      </CardContent></Card>

      <Card><CardHeader><CardTitle>{t("tg.f.authz", "Autorisierung & Freigaben")}</CardTitle></CardHeader><CardContent className="grid gap-4 sm:grid-cols-2">
        <TextField text={text} set={set} path={["authorization", "statement"]} label={t("tg.f.statement", "Erklärung")} hint={t("tg.f.statementHint", "Warum darf dieses Ziel geprüft werden?")} />
        <TextField text={text} set={set} path={["authorization", "valid_until"]} label={t("tg.f.until", "Gültig bis")} type="date" hint={t("tg.f.untilHint", "Danach werden Scans abgelehnt.")} />
        <div className="space-y-3 sm:col-span-2">
          {bool(["allow_active"], t("tg.f.active", "Aktive Scans erlauben (Gate 1)"))}
          {bool(["allow_production_passive"], t("tg.f.prod", "Passive Scans gegen Produktion erlauben"))}
        </div>
      </CardContent></Card>

      <Card><CardHeader className="flex-row items-center justify-between"><CardTitle>{t("tg.f.repo", "Quellcode")}</CardTitle>
        <Switch checked={hasRepo} onChange={(v) => set(["repo"], v ? { path: "~/code/app" } : undefined)} label={t("tg.f.enable", "aktiv")} /></CardHeader>
        {hasRepo && <CardContent className="grid gap-4 sm:grid-cols-2">
          <TextField text={text} set={set} path={["repo", "path"]} label={t("tg.f.path", "Pfad auf dem Server")} />
          <div className="pt-6">{bool(["repo", "history"], t("tg.f.history", "Git-Historie nach Secrets durchsuchen"), true)}</div>
          <div className="sm:col-span-2"><ListField text={text} set={set} path={["repo", "exclude"]} label={t("tg.f.exclude", "Ausschlüsse (eine pro Zeile)")} hint={t("tg.f.excludeHint", "Leer = Standardliste (vendor/, node_modules/, var/ …)")} /></div>
        </CardContent>}</Card>

      <Card><CardHeader><CardTitle>{t("tg.f.images", "Container-Images")}</CardTitle></CardHeader><CardContent>
        <ListField text={text} set={set} path={["images"]} label={t("tg.f.imagesLabel", "Images (eine pro Zeile)")} placeholder="shop-php:latest" /></CardContent></Card>

      <Card><CardHeader className="flex-row items-center justify-between"><CardTitle>{t("tg.f.web", "Laufende Webanwendung (DAST)")}</CardTitle>
        <Switch checked={hasWeb} onChange={(v) => set(["web"], v ? { base_url: "https://" } : undefined)} label={t("tg.f.enable", "aktiv")} /></CardHeader>
        {hasWeb && <CardContent className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-2">
            <TextField text={text} set={set} path={["web", "base_url"]} label="Base URL" placeholder="https://shop.staging.example.com" />
            <TextField text={text} set={set} path={["web", "openapi"]} label="OpenAPI" placeholder="/api/docs.json" />
            <TextField text={text} set={set} path={["web", "rate_limit_rps"]} label={t("tg.f.rps", "Max. Anfragen pro Sekunde")} type="number" />
            <div className="pt-6">{bool(["web", "spa"], t("tg.f.spa", "Single-Page-App (AJAX-Spider)"))}</div>
            <div className="sm:col-span-2"><ListField text={text} set={set} path={["web", "exclude_paths"]} label={t("tg.f.exPaths", "Pfade ausschließen (Regex, eine pro Zeile)")} placeholder="^/logout" /></div>
          </div>
          <div className="space-y-4 rounded-lg border p-4">
            <Field label={t("tg.f.authType", "Login-Verfahren")}>{sel(["web", "auth", "type"], ["none", "bearer_static", "cookie_static", "json_login", "form_login"].map((x) => [x, x] as [string, string]), "none")}</Field>
            {authType !== "none" && (
              <div className="grid gap-4 sm:grid-cols-2">
                {(authType === "json_login" || authType === "form_login") && <>
                  <TextField text={text} set={set} path={["web", "auth", "login_url"]} label="Login URL" placeholder="/login" />
                  <CredField text={text} set={set} path={["web", "auth", "username"]} label={t("tg.f.user", "Benutzername")} env={env} onSetSecret={onSetSecret} />
                  <CredField text={text} set={set} path={["web", "auth", "password"]} label={t("tg.f.pass", "Passwort")} env={env} onSetSecret={onSetSecret} />
                  <TextField text={text} set={set} path={["web", "auth", "username_field"]} label={t("tg.f.userField", "Feldname Benutzer")} placeholder="_username" />
                  <TextField text={text} set={set} path={["web", "auth", "password_field"]} label={t("tg.f.passField", "Feldname Passwort")} placeholder="_password" />
                </>}
                {authType === "form_login" && <TextField text={text} set={set} path={["web", "auth", "csrf_field"]} label={t("tg.f.csrf", "CSRF-Feld")} placeholder="_csrf_token" />}
                {authType === "json_login" && <TextField text={text} set={set} path={["web", "auth", "token_json_path"]} label={t("tg.f.tokenPath", "Token-Pfad in der Antwort")} placeholder="token" />}
                {authType === "bearer_static" && <CredField text={text} set={set} path={["web", "auth", "token"]} label="Token" env={env} onSetSecret={onSetSecret} />}
                {authType === "cookie_static" && <CredField text={text} set={set} path={["web", "auth", "cookie"]} label="Cookie" env={env} onSetSecret={onSetSecret} />}
                <TextField text={text} set={set} path={["web", "auth", "verify_path"]} label={t("tg.f.verify", "Prüfpfad (nur eingeloggt erreichbar)")} placeholder="/account" />
                <TextField text={text} set={set} path={["web", "auth", "logged_in_indicator"]} label={t("tg.f.indicator", "Erkennungsmerkmal „eingeloggt“")} placeholder="/logout" />
              </div>
            )}
          </div>
        </CardContent>}</Card>

      <Card><CardHeader><CardTitle>{t("tg.f.tls", "TLS-Endpunkte")}</CardTitle></CardHeader><CardContent>
        <ListField text={text} set={set} path={["tls", "endpoints"]} label={t("tg.f.tlsLabel", "host:port oder host:port/starttls-proto (eine pro Zeile)")} placeholder="db.staging.example.com:5432/postgres" /></CardContent></Card>
    </div>
  );
}

function ValidationPanel({ v, loading, onSetSecret }: { v: Validation | undefined; loading: boolean; onSetSecret: SetSecret }) {
  const { t } = useTranslation();
  if (!v) return <Card><CardContent className="pt-4 text-sm text-muted-foreground">{loading ? <Spinner /> : "–"}</CardContent></Card>;
  return (
    <Card className="sticky top-4">
      <CardHeader className="flex-row items-center justify-between"><CardTitle>{t("val.title", "Prüfung")}</CardTitle>{loading ? <Spinner /> : v.ok ? <Badge variant="success"><Check className="size-3" />{t("val.ok", "gültig")}</Badge> : <Badge variant="danger"><X className="size-3" />{t("val.bad", "Fehler")}</Badge>}</CardHeader>
      <CardContent className="space-y-3 text-sm">
        {v.errors.length > 0 && <ul className="space-y-1">{v.errors.map((e, i) => <li key={i} className="text-destructive"><code className="font-mono text-xs">{e.loc}</code>: {e.msg}</li>)}</ul>}
        {v.warnings.length > 0 && <ul className="space-y-1">{v.warnings.map((w, i) => <li key={i} className="flex gap-1.5 text-warn-text"><AlertTriangle className="mt-0.5 size-3.5 shrink-0" />{w}</li>)}</ul>}
        {v.gate && (
          <div className="rounded-md border p-2.5">
            <p className="mb-1 flex items-center gap-1.5 font-medium">{v.gate.ok ? <Check className="size-4 text-ok-text" /> : <X className="size-4 text-destructive" />}{t("val.gate", "Scope & Gates (passiv)")}</p>
            {v.gate.ok ? <p className="text-xs text-muted-foreground">{t("val.gateOk", "Alle Adressen liegen im Scope.")}</p> : <ul className="list-disc space-y-0.5 pl-4 text-xs text-destructive">{v.gate.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>}
          </div>
        )}
        {(v.env?.length ?? 0) > 0 && (
          <div><p className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{t("val.env", "Umgebungsvariablen")}</p>
            <ul className="space-y-1">{v.env!.map((e) => <li key={e.name} className="flex items-center justify-between gap-2 font-mono text-xs">{e.name}<span className="flex items-center gap-1"><EnvBadge status={e} /><SetSecretButton name={e.name} status={e} onSetSecret={onSetSecret} /></span></li>)}</ul></div>
        )}
      </CardContent>
    </Card>
  );
}

function Editor({ id, initial, etag, isNew, detail }: { id: string | null; initial: string; etag: string | null; isNew: boolean; detail?: TargetDetail }) {
  const { t } = useTranslation();
  const nav = useNavigate();
  const qc = useQueryClient();
  const ro = !!useInfo().data?.settings.read_only;
  const [text, setText] = useState(initial);
  const [tab, setTab] = useState("form");
  const [hist, setHist] = useState(false); const [del, setDel] = useState(false); const [dup, setDup] = useState(false);
  const [dupId, setDupId] = useState("");
  const [currentEtag, setCurrentEtag] = useState(etag);
  const parsed = useMemo(() => tryParse(text), [text]);
  const targetId = (getIn(text, ["id"]) as string | undefined) ?? id ?? "";
  const dirty = text !== initial;

  const [debounced, setDebounced] = useState(text);
  useEffect(() => { const h = setTimeout(() => setDebounced(text), 450); return () => clearTimeout(h); }, [text]);
  const validation = useQuery({
    queryKey: ["target-validate", debounced, id], placeholderData: (p) => p,
    queryFn: () => api.post<Validation>("/targets/validate", { text: debounced, id: id ?? (getIn(debounced, ["id"]) as string | undefined) ?? null }),
  });
  const v = validation.data;
  const env: EnvMap = Object.fromEntries((v?.env ?? detail?.env ?? []).map((e) => [e.name, e]));
  const secrets = useSecrets();
  const [secretFor, setSecretFor] = useState<string | null>(null);
  // only offered when the server would accept the write (not read-only, not a remote client)
  const onSetSecret: SetSecret = secrets.data?.can_write ? setSecretFor : undefined;

  const save = useMutation({
    mutationFn: () => isNew ? api.post<{ etag: string }>("/targets", { id: targetId, text }) : api.put<{ etag: string }>(`/targets/${id}`, { text, etag: currentEtag }),
    onSuccess: (r) => {
      toast.success(t("tg.saved", "Target gespeichert"));
      void qc.invalidateQueries({ queryKey: ["targets"] }); void qc.invalidateQueries({ queryKey: ["target"] });
      if (isNew) void nav({ to: "/targets/$id", params: { id: targetId }, replace: true });
      else setCurrentEtag(r.etag);
    },
  });
  const remove = useMutation({
    mutationFn: () => api.del(`/targets/${id}`),
    onSuccess: () => { toast.success(t("tg.deleted", "Target gelöscht (Version bleibt in der Historie)")); void qc.invalidateQueries({ queryKey: ["targets"] }); void nav({ to: "/targets" }); },
    onError: (e) => toast.error((e as Error).message),
  });
  const duplicate = useMutation({
    mutationFn: () => api.post(`/targets/${id}/duplicate`, { new_id: dupId }),
    onSuccess: () => { toast.success(t("tg.duplicated", "Target dupliziert")); setDup(false); void qc.invalidateQueries({ queryKey: ["targets"] }); void nav({ to: "/targets/$id", params: { id: dupId } }); },
  });
  const restore = useMutation({
    mutationFn: (version: string) => api.post(`/targets/${id}/restore`, { version }),
    onSuccess: () => { toast.success(t("hist.restored", "Version wiederhergestellt")); void qc.invalidateQueries({ queryKey: ["target"] }); window.location.reload(); },
    onError: (e) => toast.error((e as Error).message),
  });
  const set: Setter = (path, value) => setText((cur) => setIn(cur, path, value));
  const conflict = (save.error as ApiError | null)?.status === 409;
  const canSave = !ro && !parsed.error && (v?.ok ?? false) && (dirty || isNew) && !save.isPending;

  return (
    <>
      <PageHeader title={isNew ? t("tg.newTitle", "Neues Target") : id!}
        description={detail?.path ?? t("tg.newDesc", "Wird als YAML-Datei in targets_dir angelegt.")}
        actions={<>
          {!isNew && <>
            <Button variant="outline" onClick={() => void nav({ to: "/scan/new", search: { target: id! } })}><Play />{t("dash.scan", "Scannen")}</Button>
            <Button variant="outline" onClick={() => setHist(true)}><History />{t("hist.title", "Versionen")}</Button>
            <Button variant="outline" disabled={ro} onClick={() => { setDupId(`${id}-copy`); setDup(true); }}><Copy />{t("tg.duplicate", "Duplizieren")}</Button>
            <Button variant="outline" className="text-destructive" disabled={ro} onClick={() => setDel(true)}><Trash2 />{t("common.delete", "Löschen")}</Button>
          </>}
          <Button disabled={!canSave} onClick={() => save.mutate()}>{save.isPending ? <Spinner /> : <Save />}{t("common.save", "Speichern")}</Button>
        </>} />
      {ro && <p className="mb-4 rounded-md border border-warn/40 bg-warn/10 p-3 text-sm">{t("readonly.edit", "Der Server läuft schreibgeschützt – Änderungen können nicht gespeichert werden.")}</p>}
      {detail?.has_plaintext_credentials && <p role="alert" className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">{t("tg.plainFound", "In der Datei stehen Klartext-Zugangsdaten. Sie werden hier nicht angezeigt (ersetzt durch einen Marker). Ersetze sie durch ${ENV}-Referenzen, bevor du speicherst.")}</p>}
      {save.error && (conflict ? <p role="alert" className="mb-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">{t("tg.conflict", "Die Datei wurde zwischenzeitlich geändert. Lade die Seite neu und übernimm deine Änderungen erneut.")}</p> : <div className="mb-4"><ErrorView error={save.error} /></div>)}
      <div className="grid gap-4 xl:grid-cols-[1fr_22rem]">
        <div className="min-w-0">
          <Tabs value={tab} onValueChange={setTab}>
            <TabsList><TabsTrigger value="form">{t("tg.tab.form", "Formular")}</TabsTrigger><TabsTrigger value="yaml">YAML</TabsTrigger>{dirty && <TabsTrigger value="diff">{t("tg.tab.diff", "Änderungen")}</TabsTrigger>}</TabsList>
            <TabsContent value="form">{parsed.error ? <ErrorView error={new Error(`YAML: ${parsed.error}`)} /> : <fieldset disabled={ro}><Form text={text} set={set} env={env} isNew={isNew} onSetSecret={onSetSecret} /></fieldset>}</TabsContent>
            <TabsContent value="yaml"><YamlEditor value={text} onChange={setText} readOnly={ro} height="560px" ariaLabel="YAML" />{parsed.error && <p role="alert" className="mt-2 text-sm text-destructive">{parsed.error}</p>}</TabsContent>
            {dirty && <TabsContent value="diff"><DiffOf a={initial} b={text} /></TabsContent>}
          </Tabs>
        </div>
        <ValidationPanel v={v} loading={validation.isFetching} onSetSecret={onSetSecret} />
      </div>
      {secretFor && <SecretDialog key={secretFor} name={secretFor} row={secrets.data?.items.find((r) => r.name === secretFor)} open onOpenChange={(o) => !o && setSecretFor(null)} />}
      {!isNew && <HistoryDialog base={`/targets/${id}`} open={hist} onOpenChange={setHist} onRestore={(ver) => restore.mutate(ver)} busy={restore.isPending} readOnly={ro} />}
      <ConfirmDialog open={del} onOpenChange={setDel} destructive busy={remove.isPending} title={t("tg.delTitle", "Target „{{id}}“ löschen?", { id })}
        description={t("tg.delDesc", "Die Datei wird entfernt; die letzte Version bleibt in der Historie. Bisherige Runs bleiben erhalten.")}
        confirmLabel={t("common.delete", "Löschen")} cancelLabel={t("common.cancel", "Abbrechen")} onConfirm={() => remove.mutate()} />
      <Dialog open={dup} onOpenChange={setDup}><DialogContent closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{t("tg.duplicate", "Duplizieren")}</DialogTitle><DialogDescription>{t("tg.dupDesc", "Legt eine Kopie mit neuer ID an.")}</DialogDescription></DialogHeader>
        <div className="mt-3"><Field label={t("tg.dupId", "Neue ID")} error={duplicate.error ? (duplicate.error as Error).message : null}><Input value={dupId} onChange={(e) => setDupId(e.target.value)} /></Field></div>
        <DialogFooter><Button variant="outline" onClick={() => setDup(false)}>{t("common.cancel", "Abbrechen")}</Button><Button disabled={!dupId || duplicate.isPending} onClick={() => duplicate.mutate()}>{t("tg.duplicate", "Duplizieren")}</Button></DialogFooter>
      </DialogContent></Dialog>
    </>
  );
}

function DiffOf({ a, b }: { a: string; b: string }) {
  const diff = useMemo(() => {
    const la = a.split("\n"), lb = b.split("\n");
    const out: string[] = [];
    const sa = new Set(la), sb = new Set(lb);
    la.forEach((l) => { if (!sb.has(l)) out.push(`-${l}`); });
    lb.forEach((l) => { if (!sa.has(l)) out.push(`+${l}`); });
    return out.join("\n");
  }, [a, b]);
  return <UnifiedDiff diff={diff} />;
}

export function TargetEditPage() {
  const { id } = useParams({ from: "/targets/$id" });
  const q = useTarget(id);
  return <QueryBoundary q={q}>{(d) => <Editor key={d.etag} id={id} initial={d.text} etag={d.etag} isNew={false} detail={d} />}</QueryBoundary>;
}

export function TargetNewPage() {
  return <Editor id={null} initial={NEW_TARGET} etag={null} isNew />;
}
