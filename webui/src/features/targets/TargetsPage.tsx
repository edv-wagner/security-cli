import { Link, useNavigate } from "@tanstack/react-router";
import { useQueryClient } from "@tanstack/react-query";
import { Pencil, Play, Plus, RefreshCw, Target } from "lucide-react";
import { useTranslation } from "react-i18next";
import { EmptyState, PageHeader, QueryBoundary } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Table, Td, Th } from "@/components/ui/misc";
import { useInfo, useTargets } from "@/lib/queries";
import { daysUntil } from "@/lib/utils";

export function TargetsPage() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const qc = useQueryClient();
  const targets = useTargets();
  const ro = useInfo().data?.settings.read_only;
  return (
    <>
      <PageHeader title={t("nav.targets", "Targets")} description={t("tg.desc", "Zu prüfende Anwendungen. Jede Adresse muss in der Scope-Allowlist stehen.")}
        actions={<><Button variant="outline" onClick={() => void qc.invalidateQueries({ queryKey: ["targets"] })}><RefreshCw />{t("tg.revalidate", "Neu validieren")}</Button>
          <Button disabled={ro} onClick={() => void nav({ to: "/targets/new" })}><Plus />{t("tg.new", "Neues Target")}</Button></>} />
      <QueryBoundary q={targets}>
        {(rows) => rows.length === 0 ? <EmptyState icon={<Target />} title={t("tg.empty", "Keine Targets")} description={t("tg.emptyDesc", "Lege das erste Target an, um Scans zu starten.")}
          action={<Button disabled={ro} onClick={() => void nav({ to: "/targets/new" })}><Plus />{t("tg.new", "Neues Target")}</Button>} /> : (
          <Card><Table>
            <thead><tr><Th>ID</Th><Th>{t("tg.col.env", "Umgebung")}</Th><Th>{t("tg.col.what", "Umfang")}</Th><Th>{t("tg.col.auth", "Autorisiert bis")}</Th><Th>Status</Th><Th><span className="sr-only">{t("common.actions", "Aktionen")}</span></Th></tr></thead>
            <tbody>{rows.map((r) => {
              const d = daysUntil(r.valid_until);
              return (
                <tr key={r.key} className="hover:bg-muted/50 align-top">
                  <Td><Link to="/targets/$id" params={{ id: r.key }} className="font-medium hover:underline">{r.id}</Link><p className="text-xs text-muted-foreground">{r.name}</p></Td>
                  <Td><Badge variant={r.environment === "production" ? "danger" : "outline"}>{r.environment}</Badge> <span className="text-xs text-muted-foreground">{r.exposure}</span></Td>
                  <Td><span className="flex flex-wrap gap-1">{r.stages.map((s) => <Badge key={s} variant="outline">{s}</Badge>)}</span></Td>
                  <Td className="whitespace-nowrap">{r.valid_until}{d !== null && d <= 14 && <Badge className="ml-2" variant={d < 0 ? "danger" : "warning"}>{d < 0 ? t("tg.expired", "abgelaufen") : t("tg.days", "{{d}} Tage", { d })}</Badge>}</Td>
                  <Td>
                    {r.status === "ok" && <Badge variant="success">OK</Badge>}
                    {r.status === "BLOCKED" && <><Badge variant="danger">{t("targets.blocked", "Gesperrt")}</Badge><p className="mt-1 max-w-xs text-xs text-destructive">{r.reasons[0]}</p></>}
                    {r.status === "INVALID" && <><Badge variant="danger">{t("targets.invalid", "Ungültig")}</Badge><p className="mt-1 max-w-xs whitespace-pre-wrap break-words text-xs text-destructive">{(r.error ?? "").split("\n").slice(-2).join("\n")}</p></>}
                  </Td>
                  <Td><span className="flex justify-end gap-1">
                    <Button size="sm" variant="outline" disabled={r.status === "INVALID"} onClick={() => void nav({ to: "/scan/new", search: { target: r.key } })}><Play />{t("dash.scan", "Scannen")}</Button>
                    <Button size="sm" variant="ghost" onClick={() => void nav({ to: "/targets/$id", params: { id: r.key } })} aria-label={t("common.edit", "Bearbeiten")}><Pencil /></Button></span></Td>
                </tr>
              );
            })}</tbody>
          </Table></Card>
        )}
      </QueryBoundary>
    </>
  );
}
