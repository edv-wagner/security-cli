import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { AlertTriangle, KeyRound, Lock, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { ConfirmDialog, EmptyState, PageHeader, QueryBoundary } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, Td, Th } from "@/components/ui/misc";
import { Tip } from "@/components/ui/tooltip";
import { api } from "@/lib/api";
import { useSecrets } from "@/lib/queries";
import type { SecretRow, SecretsOverview } from "@/lib/types";
import { fmtDate } from "@/lib/utils";
import { SecretDialog } from "./SecretDialog";

function SourceBadge({ row }: { row: SecretRow }) {
  const { t } = useTranslation();
  if (row.source === "vault") return <Badge variant="success">{t("sec.src.vault", "im Vault")}</Badge>;
  if (row.source === "env") return <Badge variant="info">{t("sec.src.env", "aus der Server-Umgebung")}</Badge>;
  return <Badge variant="warning">{t("sec.src.none", "nicht gesetzt")}</Badge>;
}

function Notices({ data }: { data: SecretsOverview }) {
  const { t } = useTranslation();
  const v = data.vault;
  return (
    <div className="mb-4 space-y-2">
      {v.error && (
        <div role="alert" className="flex gap-2 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-sm">
          <AlertTriangle className="mt-0.5 size-4 shrink-0 text-destructive" />
          <div><p className="font-medium">{t("sec.vaultBroken", "Der Vault ist nicht lesbar")}</p><p className="mt-0.5 break-words">{v.error}</p></div>
        </div>
      )}
      {v.key_inside_workspace && (
        <p role="note" className="flex gap-2 rounded-md border border-warn/40 bg-warn/10 p-3 text-sm">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" />
          {t("sec.keyInside", "Der Master-Key liegt im Workspace, direkt neben den Daten, die er schützt. Verschiebe ihn (SECAUDIT_MASTER_KEY_FILE).")}
        </p>
      )}
      {data.write_blocked === "read_only" && (
        <p role="note" className="rounded-md border border-warn/40 bg-warn/10 p-3 text-sm">{t("sec.roBlocked", "Der Server läuft schreibgeschützt – Werte können nicht geändert werden.")}</p>
      )}
      {data.write_blocked === "local_only" && (
        <p role="note" className="rounded-md border border-warn/40 bg-warn/10 p-3 text-sm">
          {t("sec.localOnly", "Werte lassen sich nur von dem Rechner aus ändern, auf dem der Server läuft (webui.secrets_remote_write erlaubt andere Clients).")}
        </p>
      )}
    </div>
  );
}

export function SecretsPage() {
  const { t } = useTranslation();
  const q = useSecrets();
  const qc = useQueryClient();
  const [dlg, setDlg] = useState<{ name?: string; row?: SecretRow } | null>(null);
  const [del, setDel] = useState<SecretRow | null>(null);
  const remove = useMutation({
    mutationFn: (name: string) => api.del(`/secrets/${encodeURIComponent(name)}`),
    onSuccess: (_r, name) => {
      toast.success(t("sec.removed", "{{name}} aus dem Vault entfernt", { name }));
      setDel(null);
      for (const key of ["secrets", "targets", "target", "target-validate"]) void qc.invalidateQueries({ queryKey: [key] });
    },
    onError: (e) => toast.error((e as Error).message),
  });

  return (
    <>
      <PageHeader title={t("nav.secrets", "Zugangsdaten")}
        description={t("sec.page", "Die Werte hinter den ${VAR}-Referenzen deiner Targets. Sie werden verschlüsselt gespeichert und nie wieder angezeigt.")}
        actions={<QueryBoundary q={q}>{(d) => <Button disabled={!d.can_write} onClick={() => setDlg({})}><Plus />{t("sec.new", "Variable hinzufügen")}</Button>}</QueryBoundary>} />
      <QueryBoundary q={q}>
        {(d) => (
          <>
            <Notices data={d} />
            {d.items.length === 0 ? <EmptyState icon={<KeyRound />} title={t("sec.empty", "Keine Variablen")} description={t("sec.emptyDesc", "Targets verweisen mit ${NAME} auf ihre Zugangsdaten. Sobald eines das tut, taucht die Variable hier auf.")} /> : (
              <Card><Table>
                <thead><tr><Th>{t("sec.col.name", "Variable")}</Th><Th>{t("sec.col.used", "Verwendet von")}</Th><Th>{t("sec.col.source", "Herkunft")}</Th><Th>{t("sec.col.updated", "Geändert")}</Th><Th><span className="sr-only">{t("common.actions", "Aktionen")}</span></Th></tr></thead>
                <tbody>{d.items.map((r) => (
                  <tr key={r.name}>
                    <Td className="font-mono text-xs">{r.name}</Td>
                    <Td>
                      <span className="flex flex-wrap gap-1">
                        {r.referenced_by.length === 0 && <span className="text-xs text-muted-foreground">{t("sec.unused", "von keinem Target verwendet")}</span>}
                        {r.referenced_by.map((u) => u === "triage"
                          ? <Badge key={u} variant="outline">{t("sec.triage", "Triage (Claude)")}</Badge>
                          : <Link key={u} to="/targets/$id" params={{ id: u }}><Badge variant="outline">{u}</Badge></Link>)}
                      </span>
                    </Td>
                    <Td>
                      <span className="flex flex-wrap items-center gap-1.5">
                        <SourceBadge row={r} />
                        {r.shadowed && <Tip content={t("sec.shadowedTip", "Die Umgebung des Servers hat Vorrang vor dem gespeicherten Wert. Entferne die Umgebungsvariable, damit der Vault-Wert gilt.")}><Badge variant="warning">{t("sec.shadowed", "überschreibt Vault")}</Badge></Tip>}
                      </span>
                    </Td>
                    <Td className="whitespace-nowrap text-muted-foreground">{fmtDate(r.updated)}</Td>
                    <Td>
                      <span className="flex justify-end gap-1">
                        {r.settable ? (
                          <Button size="sm" variant="ghost" disabled={!d.can_write} onClick={() => setDlg({ name: r.name, row: r })}>
                            {r.in_vault ? t("sec.replace", "Ersetzen") : t("sec.set", "Wert setzen")}
                          </Button>
                        ) : (
                          <Tip content={t("sec.lockedTip", "Variable des Hosts – nur über die Server-Umgebung, nie aus dem Vault.")}>
                            <span className="inline-flex items-center gap-1 px-2 text-xs text-muted-foreground"><Lock className="size-3.5" />{t("sec.locked", "gesperrt")}</span>
                          </Tip>
                        )}
                        {r.in_vault && (
                          <Button size="sm" variant="ghost" className="text-destructive" disabled={!d.can_write}
                            aria-label={t("sec.removeAria", "{{name}} aus dem Vault entfernen", { name: r.name })} onClick={() => setDel(r)}><Trash2 /></Button>
                        )}
                      </span>
                    </Td>
                  </tr>
                ))}</tbody>
              </Table></Card>
            )}
            <p className="mt-4 max-w-3xl text-xs leading-relaxed text-muted-foreground">
              {t("sec.how", "Gespeichert wird mit AES-256-GCM in {{path}}. Der Schlüssel liegt getrennt in {{key}}. Eine Kopie des Workspace enthält also keine nutzbaren Zugangsdaten. Wer auf dem Server unter demselben Benutzer läuft, kann Datei und Schlüssel dennoch lesen. Die Server-Umgebung hat immer Vorrang.", { path: d.vault.path, key: d.vault.key_file })}
            </p>
          </>
        )}
      </QueryBoundary>
      {dlg && <SecretDialog key={dlg.name ?? "new"} name={dlg.name} row={dlg.row} open onOpenChange={(o) => !o && setDlg(null)} />}
      <ConfirmDialog open={!!del} onOpenChange={(o) => !o && setDel(null)} destructive busy={remove.isPending}
        title={t("sec.delTitle", "{{name}} entfernen?", { name: del?.name ?? "" })}
        description={t("sec.delDesc", "Der gespeicherte Wert wird gelöscht. Targets, die ihn brauchen, sind danach ungültig, bis du ihn neu setzt.")}
        confirmLabel={t("common.delete", "Löschen")} cancelLabel={t("common.cancel", "Abbrechen")} onConfirm={() => del && remove.mutate(del.name)} />
    </>
  );
}
