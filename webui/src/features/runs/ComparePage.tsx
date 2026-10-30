import { Link, useNavigate, useSearch } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { ArrowRight } from "lucide-react";
import { useTranslation } from "react-i18next";
import { EmptyState, PageHeader, QueryBoundary, SeverityBadge, Stat } from "@/components/common";
import { Card, CardHeader, CardTitle } from "@/components/ui/card";
import { Select } from "@/components/ui/form";
import { Table, Td } from "@/components/ui/misc";
import { api } from "@/lib/api";
import { useRuns } from "@/lib/queries";
import type { FindingSummary } from "@/lib/types";
import { fmtDate, SEVERITIES } from "@/lib/utils";

interface Diff { app_id: string; old: string; new: string; unchanged: number; new_findings: FindingSummary[]; fixed_findings: FindingSummary[] }

function FindingTable({ rows, empty }: { rows: FindingSummary[]; empty: string }) {
  if (!rows.length) return <p className="px-5 pb-4 text-sm text-muted-foreground">{empty}</p>;
  const sorted = [...rows].sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
  return (
    <Table>
      <tbody>{sorted.map((f) => (
        <tr key={f.fingerprint}><Td className="w-28"><SeverityBadge severity={f.severity} /></Td>
          <Td><p className="font-medium">{f.title}</p><p className="text-xs text-muted-foreground">{f.tool} · {f.location}</p></Td></tr>
      ))}</tbody>
    </Table>
  );
}

export function ComparePage() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const { a, b, app } = useSearch({ from: "/compare" });
  const runs = useRuns({ app, limit: 100 });
  const diff = useQuery({ queryKey: ["diff", a, b, app], enabled: !!a && !!b, queryFn: () => api.get<Diff>("/runs/diff", { a, b, app }) });
  const items = runs.data?.items.filter((r) => r.status === "completed") ?? [];
  const set = (k: "a" | "b", v: string) => void nav({ to: "/compare", search: { a, b, app, [k]: v } });
  return (
    <>
      <PageHeader title={t("cmp.title", "Runs vergleichen")} description={t("cmp.desc", "Was ist zwischen zwei Läufen derselben Anwendung neu, behoben oder unverändert?")} />
      <Card className="mb-5 p-4">
        <div className="grid items-end gap-3 sm:grid-cols-[1fr_auto_1fr]">
          <label className="text-sm">{t("cmp.old", "Älterer Run")}<Select value={a ?? ""} onChange={(e) => set("a", e.target.value)}><option value="">–</option>{items.map((r) => <option key={r.run_id} value={r.run_id}>{r.app_id} · {fmtDate(r.started)}</option>)}</Select></label>
          <ArrowRight className="mb-2 hidden size-5 text-muted-foreground sm:block" />
          <label className="text-sm">{t("cmp.new", "Neuerer Run")}<Select value={b ?? ""} onChange={(e) => set("b", e.target.value)}><option value="">–</option>{items.map((r) => <option key={r.run_id} value={r.run_id}>{r.app_id} · {fmtDate(r.started)}</option>)}</Select></label>
        </div>
      </Card>
      {!a || !b ? <EmptyState title={t("cmp.pick", "Wähle zwei Runs")} /> : (
        <QueryBoundary q={diff}>
          {(d) => (
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-3">
                <Stat label={t("cmp.newN", "Neu")} value={d.new_findings.length} tone={d.new_findings.length ? "danger" : "ok"} />
                <Stat label={t("cmp.fixedN", "Behoben")} value={d.fixed_findings.length} tone={d.fixed_findings.length ? "ok" : undefined} />
                <Stat label={t("cmp.unchanged", "Unverändert")} value={d.unchanged} />
              </div>
              <Card><CardHeader><CardTitle>{t("cmp.newT", "Neue Findings")}</CardTitle></CardHeader><FindingTable rows={d.new_findings} empty={t("cmp.noNew", "Keine neuen Findings.")} /></Card>
              <Card><CardHeader><CardTitle>{t("cmp.fixedT", "Behobene Findings")}</CardTitle></CardHeader><FindingTable rows={d.fixed_findings} empty={t("cmp.noFixed", "Nichts behoben (nur Kategorien, die in beiden Runs gescannt wurden, zählen).")} /></Card>
              <p className="text-xs text-muted-foreground"><Link to="/runs/$runId" params={{ runId: d.new }} search={{ app: d.app_id }} className="text-primary hover:underline">{t("cmp.open", "Neueren Run öffnen")}</Link></p>
            </div>
          )}
        </QueryBoundary>
      )}
    </>
  );
}
