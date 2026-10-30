import { useNavigate, useSearch } from "@tanstack/react-router";
import { History } from "lucide-react";
import { useTranslation } from "react-i18next";
import { EmptyState, PageHeader, QueryBoundary } from "@/components/common";
import { Select } from "@/components/ui/form";
import { Link } from "@tanstack/react-router";
import { usePortfolio } from "@/lib/queries";
import { FindingsExplorer } from "./FindingsExplorer";

/** Findings of the latest completed run of one app. */
export function FindingsPage() {
  const { t } = useTranslation();
  const nav = useNavigate();
  const { app } = useSearch({ from: "/findings" });
  const pf = usePortfolio();
  return (
    <>
      <PageHeader title={t("nav.findings", "Findings")} description={t("fx.desc", "Aktueller Stand je Anwendung (letzter abgeschlossener Run)")}
        actions={<Select className="w-56" value={app ?? (pf.data?.length === 1 ? pf.data[0].app : "")} onChange={(e) => void nav({ to: "/findings", search: { app: e.target.value || undefined } })} aria-label={t("fx.app", "Anwendung")}>
          <option value="">{t("fx.chooseApp", "Anwendung wählen …")}</option>{(pf.data ?? []).map((r) => <option key={r.app} value={r.app}>{r.app}</option>)}</Select>} />
      <QueryBoundary q={pf}>
        {(rows) => {
          const cur = rows.find((r) => r.app === app) ?? (rows.length === 1 ? rows[0] : undefined);
          if (!cur) return <EmptyState icon={<History />} title={rows.length ? t("fx.pick", "Wähle eine Anwendung") : t("fx.noRuns", "Noch keine Runs")}
            description={rows.length ? undefined : t("fx.noRunsDesc", "Sobald ein Scan abgeschlossen ist, erscheinen die Findings hier.")} />;
          return (
            <>
              <p className="mb-3 text-sm text-muted-foreground">{t("fx.run", "Run")}: <Link to="/runs/$runId" params={{ runId: cur.run_id }} search={{ app: cur.app }} className="font-mono text-xs text-primary hover:underline">{cur.run_id}</Link></p>
              <FindingsExplorer key={cur.run_id} run={cur.run_id} app={cur.app} />
            </>
          );
        }}
      </QueryBoundary>
    </>
  );
}
