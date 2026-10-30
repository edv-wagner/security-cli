import { useMutation, useQueryClient } from "@tanstack/react-query";
import { EyeOff, Plus, Trash2, Undo2 } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { ConfirmDialog, EmptyState, ErrorView, PageHeader, QueryBoundary, SeverityBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, Input, Select, Textarea } from "@/components/ui/form";
import { Spinner, Table, Td, Th } from "@/components/ui/misc";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { useInfo, useOverrides, useSuppressionsAll } from "@/lib/queries";
import type { SuppressionItem } from "@/lib/types";
import { fmtDate } from "@/lib/utils";

type Kind = "fingerprint" | "rule" | "vuln";
const iso = (days: number) => new Date(Date.now() + days * 86400000).toISOString().slice(0, 10);

function matcherOf(it: SuppressionItem): string {
  if (it.fingerprint) return `fingerprint: ${it.fingerprint}`;
  if (it.rule_id) return `${it.rule_id} @ ${it.path_glob}`;
  return `${it.vuln_id} / ${it.package}`;
}

function RuleDialog({ scope, item, open, onOpenChange }: { scope: string; item?: SuppressionItem; open: boolean; onOpenChange: (o: boolean) => void }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const initKind: Kind = item?.rule_id ? "rule" : item?.vuln_id ? "vuln" : "fingerprint";
  const [kind, setKind] = useState<Kind>(initKind);
  const [f, setF] = useState({ fingerprint: item?.fingerprint ?? "", rule_id: item?.rule_id ?? "", path_glob: item?.path_glob ?? "", vuln_id: item?.vuln_id ?? "", package: item?.package ?? "", reason: item?.reason ?? "", expires: item?.expires ?? iso(90) });
  const body = () => ({ reason: f.reason, expires: f.expires, ...(kind === "fingerprint" ? { fingerprint: f.fingerprint } : kind === "rule" ? { rule_id: f.rule_id, path_glob: f.path_glob } : { vuln_id: f.vuln_id, package: f.package }) });
  const save = useMutation({
    mutationFn: () => item ? api.put(`/suppressions/${item.index}`, body(), { scope }) : api.post("/suppressions", body(), { scope }),
    onSuccess: () => { toast.success(t("sup.saved", "Unterdrückung gespeichert")); void qc.invalidateQueries({ queryKey: ["suppressions-all"] }); onOpenChange(false); },
  });
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) => setF({ ...f, [k]: e.target.value });
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent closeLabel={t("common.close", "Schließen")}>
        <DialogHeader><DialogTitle>{item ? t("sup.edit", "Unterdrückung bearbeiten") : t("sup.add", "Unterdrückung hinzufügen")}</DialogTitle>
          <DialogDescription>{t("sup.desc", "Begründung und Ablaufdatum (max. 365 Tage) sind Pflicht. Abgelaufene Einträge gelten nicht mehr.")}</DialogDescription></DialogHeader>
        <div className="mt-3 space-y-3">
          <Field label={t("sup.matcher", "Wie wird das Finding erkannt?")}>
            <Select value={kind} onChange={(e) => setKind(e.target.value as Kind)}>
              <option value="fingerprint">{t("sup.m.fp", "Fingerprint (ein bestimmtes Finding)")}</option>
              <option value="rule">{t("sup.m.rule", "Regel + Pfad-Glob (z. B. in einem Verzeichnis)")}</option>
              <option value="vuln">{t("sup.m.vuln", "CVE + Paket (eine Schwachstelle in einem Paket)")}</option></Select></Field>
          {kind === "fingerprint" && <Field label="Fingerprint"><Input className="font-mono" value={f.fingerprint} onChange={set("fingerprint")} placeholder="v1:…" /></Field>}
          {kind === "rule" && <><Field label={t("sup.ruleId", "Regel-ID")}><Input value={f.rule_id} onChange={set("rule_id")} /></Field><Field label={t("sup.glob", "Pfad-Glob")}><Input value={f.path_glob} onChange={set("path_glob")} placeholder="src/Legacy/*" /></Field></>}
          {kind === "vuln" && <><Field label="CVE / ID"><Input value={f.vuln_id} onChange={set("vuln_id")} placeholder="CVE-2024-…" /></Field><Field label={t("sup.pkg", "Paket")}><Input value={f.package} onChange={set("package")} /></Field></>}
          <Field label={t("fd.reason", "Begründung")}><Textarea value={f.reason} onChange={set("reason")} /></Field>
          <Field label={t("sup.expires", "Läuft ab am")} error={save.error ? (save.error as Error).message : null}><Input type="date" value={f.expires} min={iso(0)} max={iso(365)} onChange={set("expires")} /></Field>
        </div>
        <DialogFooter><Button variant="outline" onClick={() => onOpenChange(false)}>{t("common.cancel", "Abbrechen")}</Button>
          <Button disabled={save.isPending || f.reason.trim().length < 3} onClick={() => save.mutate()}>{save.isPending && <Spinner />}{t("common.save", "Speichern")}</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function SuppressionsPage() {
  const { t } = useTranslation();
  const q = useSuppressionsAll();
  const ov = useOverrides();
  const qc = useQueryClient();
  const ro = !!useInfo().data?.settings.read_only;
  const [scope, setScope] = useState("global");
  const [dlg, setDlg] = useState<{ item?: SuppressionItem } | null>(null);
  const [del, setDel] = useState<SuppressionItem | null>(null);
  const remove = useMutation({
    mutationFn: (i: number) => api.del(`/suppressions/${i}`, { scope }),
    onSuccess: () => { toast.success(t("sup.deleted", "Unterdrückung entfernt")); setDel(null); void qc.invalidateQueries({ queryKey: ["suppressions-all"] }); },
    onError: (e) => toast.error((e as Error).message),
  });
  const rmOv = useMutation({
    mutationFn: (o: { app_id: string; fingerprint: string }) => api.del(`/findings/${encodeURIComponent(o.fingerprint)}/override`, { app: o.app_id }),
    onSuccess: () => { void qc.invalidateQueries({ queryKey: ["overrides"] }); },
    onError: (e) => toast.error((e as Error).message),
  });
  const stateBadge = (s: SuppressionItem["state"]) => <Badge variant={s === "active" ? "success" : s === "expiring" ? "warning" : "danger"}>{s === "active" ? t("sup.active", "aktiv") : s === "expiring" ? t("sup.expiring", "läuft bald ab") : s === "expired" ? t("sup.expired", "abgelaufen") : t("sup.invalid", "ungültig")}</Badge>;

  return (
    <>
      <PageHeader title={t("nav.suppressions", "Unterdrückungen")} description={t("sup.page", "Befristete Ausnahmen und manuelle Bewertungen. Unterdrückte Findings bleiben im Report sichtbar.")} />
      <QueryBoundary q={q}>
        {(lists) => {
          const cur = lists.find((l) => l.scope === scope) ?? lists[0];
          return (
            <Tabs value={cur.scope} onValueChange={setScope}>
              <TabsList>{lists.map((l) => <TabsTrigger key={l.scope} value={l.scope}>{l.scope === "global" ? t("sup.global", "Global") : l.scope} ({l.items.length})</TabsTrigger>)}</TabsList>
              {lists.map((l) => (
                <TabsContent key={l.scope} value={l.scope}>
                  <div className="mb-3 flex items-center justify-between gap-2"><p className="truncate font-mono text-xs text-muted-foreground">{l.path}</p>
                    <Button disabled={ro} onClick={() => setDlg({})}><Plus />{t("sup.add", "Unterdrückung hinzufügen")}</Button></div>
                  {l.error ? <ErrorView error={new Error(l.error)} /> : l.items.length === 0 ? <EmptyState icon={<EyeOff />} title={t("sup.empty", "Keine Unterdrückungen")} /> : (
                    <Card><Table>
                      <thead><tr><Th>{t("sup.col.match", "Erkennung")}</Th><Th>{t("fd.reason", "Begründung")}</Th><Th>{t("sup.expires", "Läuft ab am")}</Th><Th>Status</Th><Th><span className="sr-only">{t("common.actions", "Aktionen")}</span></Th></tr></thead>
                      <tbody>{l.items.map((it) => (
                        <tr key={it.index}><Td className="max-w-xs break-all font-mono text-xs">{matcherOf(it)}</Td><Td className="max-w-sm">{it.reason}</Td><Td className="whitespace-nowrap">{it.expires}</Td><Td>{stateBadge(it.state)}</Td>
                          <Td><span className="flex justify-end gap-1"><Button size="sm" variant="ghost" disabled={ro} onClick={() => setDlg({ item: it })}>{t("common.edit", "Bearbeiten")}</Button>
                            <Button size="sm" variant="ghost" className="text-destructive" disabled={ro} aria-label={t("common.delete", "Löschen")} onClick={() => setDel(it)}><Trash2 /></Button></span></Td></tr>
                      ))}</tbody>
                    </Table></Card>
                  )}
                  {dlg && cur.scope === l.scope && <RuleDialog key={dlg.item?.index ?? "new"} scope={l.scope} item={dlg.item} open onOpenChange={(o) => !o && setDlg(null)} />}
                </TabsContent>
              ))}
            </Tabs>
          );
        }}
      </QueryBoundary>
      <Card className="mt-8">
        <CardHeader><CardTitle>{t("ov.title", "Manuelle Bewertungen (Overrides)")}</CardTitle></CardHeader>
        <CardContent>
          <QueryBoundary q={ov}>{(rows) => rows.length === 0 ? <p className="text-sm text-muted-foreground">{t("ov.empty", "Keine Overrides. Sie entstehen im Finding-Detail über „Übersteuern“.")}</p> : (
            <Table><thead><tr><Th>{t("run.app", "Anwendung")}</Th><Th>Fingerprint</Th><Th>{t("ov.decision", "Entscheidung")}</Th><Th>{t("fd.reason", "Begründung")}</Th><Th>{t("ov.since", "Seit")}</Th><Th /></tr></thead>
              <tbody>{rows.map((o) => (
                <tr key={`${o.app_id}${o.fingerprint}`}><Td>{o.app_id}</Td><Td className="max-w-[14rem] truncate font-mono text-xs" title={o.fingerprint}>{o.fingerprint}</Td>
                  <Td><span className="flex flex-wrap gap-1">{o.severity && <SeverityBadge severity={o.severity} />}{o.verdict && <Badge variant="outline">{o.verdict}</Badge>}</span></Td>
                  <Td className="max-w-sm">{o.reason}</Td><Td className="whitespace-nowrap text-muted-foreground">{fmtDate(o.created, false)}</Td>
                  <Td><Button size="sm" variant="ghost" disabled={ro || rmOv.isPending} onClick={() => rmOv.mutate(o)}><Undo2 />{t("ov.remove", "Entfernen")}</Button></Td></tr>
              ))}</tbody></Table>
          )}</QueryBoundary>
        </CardContent>
      </Card>
      <ConfirmDialog open={!!del} onOpenChange={(o) => !o && setDel(null)} destructive busy={remove.isPending} title={t("sup.delTitle", "Unterdrückung entfernen?")}
        description={del ? matcherOf(del) : null} confirmLabel={t("common.delete", "Löschen")} cancelLabel={t("common.cancel", "Abbrechen")} onConfirm={() => del && remove.mutate(del.index)} />
    </>
  );
}
