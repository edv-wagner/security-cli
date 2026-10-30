import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { GitCompareArrows, History } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { EmptyState, PageHeader, QueryBoundary, StatusBadge } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/form";
import { Table, Td, Th } from "@/components/ui/misc";
import { useRuns, useTargets } from "@/lib/queries";
import { fmtDate } from "@/lib/utils";

const PAGE = 25;

export function RunsPage() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const { app } = useSearch({ from: "/runs" });
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(0);
  const [sel, setSel] = useState<string[]>([]);
  const targets = useTargets();
  const runs = useRuns({ app, status: status || undefined, limit: PAGE, offset: page * PAGE });
  const toggle = (id: string) => setSel((s) => s.includes(id) ? s.filter((x) => x !== id) : [...s.slice(-1), id]);
  const rows = runs.data?.items ?? [];
  const selRows = rows.filter((r) => sel.includes(r.run_id));
  const sameApp = selRows.length === 2 && selRows[0].app_id === selRows[1].app_id;

  return (
    <>
      <PageHeader title={t("nav.runs", "Runs")} description={t("runs.desc", "Alle bisherigen Scans. Zwei Runs derselben Anwendung lassen sich vergleichen.")}
        actions={<>
          <Select className="w-48" value={app ?? ""} onChange={(e) => { setPage(0); void nav({ to: "/runs", search: { app: e.target.value || undefined } }); }} aria-label={t("runs.app", "Anwendung")}>
            <option value="">{t("runs.allApps", "Alle Anwendungen")}</option>{(targets.data ?? []).map((x) => <option key={x.key} value={x.id}>{x.id}</option>)}</Select>
          <Select className="w-40" value={status} onChange={(e) => { setStatus(e.target.value); setPage(0); }} aria-label="Status">
            <option value="">{t("jobs.all", "Alle Status")}</option><option value="completed">completed</option><option value="aborted">aborted</option><option value="running">running</option></Select>
          <Button disabled={!sameApp} onClick={() => void nav({ to: "/compare", search: { a: selRows[1].started < selRows[0].started ? selRows[1].run_id : selRows[0].run_id, b: selRows[1].started < selRows[0].started ? selRows[0].run_id : selRows[1].run_id, app: selRows[0].app_id } })}>
            <GitCompareArrows />{t("runs.compare", "Vergleichen")}</Button></>} />
      <QueryBoundary q={runs}>
        {(data) => data.items.length === 0 ? <EmptyState icon={<History />} title={t("runs.empty", "Keine Runs")} description={t("runs.emptyDesc", "Starte einen Scan, dann erscheint er hier.")} /> : (
          <Card>
            <Table>
              <thead><tr><Th className="w-8"><span className="sr-only">{t("runs.select", "Auswählen")}</span></Th><Th>Run</Th><Th>{t("runs.col.app", "Anwendung")}</Th><Th>{t("runs.col.started", "Start")}</Th><Th>Status</Th><Th className="text-right">Findings</Th></tr></thead>
              <tbody>
                {data.items.map((r) => (
                  <tr key={r.run_id} className="hover:bg-muted/50">
                    <Td><input type="checkbox" className="accent-[var(--primary)]" checked={sel.includes(r.run_id)} onChange={() => toggle(r.run_id)} aria-label={`${t("runs.select", "Auswählen")} ${r.run_id}`} /></Td>
                    <Td><Link to="/runs/$runId" params={{ runId: r.run_id }} search={{ app: r.app_id }} className="font-mono text-xs font-medium hover:underline">{r.run_id}</Link></Td>
                    <Td>{r.app_id}</Td><Td className="whitespace-nowrap text-muted-foreground">{fmtDate(r.started)}</Td>
                    <Td><StatusBadge status={r.status} /></Td><Td className="text-right tabular-nums">{r.findings}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
            <div className="flex items-center justify-between border-t px-3 py-2 text-sm">
              <span className="text-muted-foreground">{t("fx.range", "{{a}}–{{b}} von {{n}}", { a: page * PAGE + 1, b: Math.min(data.total, (page + 1) * PAGE), n: data.total })}</span>
              <div className="flex gap-2"><Button size="sm" variant="outline" disabled={page === 0} onClick={() => setPage(page - 1)}>{t("common.back", "Zurück")}</Button>
                <Button size="sm" variant="outline" disabled={(page + 1) * PAGE >= data.total} onClick={() => setPage(page + 1)}>{t("common.next", "Weiter")}</Button></div>
            </div>
          </Card>
        )}
      </QueryBoundary>
    </>
  );
}
