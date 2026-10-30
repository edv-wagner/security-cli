import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { EmptyState, PageHeader, QueryBoundary, StatusBadge } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Select } from "@/components/ui/form";
import { Table, Td, Th } from "@/components/ui/misc";
import { useJobs } from "@/lib/queries";
import { fmtDate, fmtDuration } from "@/lib/utils";
import { Activity, Play } from "lucide-react";

export const KIND_LABEL: Record<string, [string, string]> = {
  scan: ["job.scan", "Scan"], triage: ["job.triage", "Triage"], triage_collect: ["job.collect", "Triage abholen"],
  report: ["job.report", "Reports"], portfolio_index: ["job.index", "Portfolio-Index"], prune: ["job.prune", "Aufräumen"],
  update_check: ["job.updcheck", "Update-Prüfung"], update_apply: ["job.updapply", "Update"],
};

export function JobsPage() {
  const { t } = useTranslation();
  const jobs = useJobs(3000);
  const [status, setStatus] = useState("");
  return (
    <>
      <PageHeader title={t("jobs.title", "Jobs")} description={t("jobs.desc", "Scans und andere Hintergrundaufgaben")}
        actions={<><Select className="w-44" value={status} onChange={(e) => setStatus(e.target.value)} aria-label={t("jobs.filter", "Status filtern")}>
          <option value="">{t("jobs.all", "Alle Status")}</option>
          {["queued", "running", "waiting_confirmation", "succeeded", "failed", "cancelled", "aborted"].map((s) => <option key={s} value={s}>{s}</option>)}
        </Select><Button asChild><Link to="/scan/new"><Play />{t("nav.scan", "Neuer Scan")}</Link></Button></>} />
      <QueryBoundary q={jobs}>
        {(rows) => {
          const list = rows.filter((j) => !status || j.status === status);
          if (!list.length) return <EmptyState icon={<Activity />} title={t("jobs.empty", "Keine Jobs")} description={t("jobs.emptyDesc", "Gestartete Scans und Aufgaben erscheinen hier.")} />;
          return (
            <Card><Table>
              <thead><tr><Th>{t("jobs.col.kind", "Art")}</Th><Th>{t("jobs.col.targets", "Targets")}</Th><Th>{t("jobs.col.status", "Status")}</Th><Th>{t("jobs.col.started", "Start")}</Th><Th>{t("jobs.col.dur", "Dauer")}</Th></tr></thead>
              <tbody>
                {list.map((j) => {
                  const [k, d] = KIND_LABEL[j.kind] ?? [j.kind, j.kind];
                  return (
                    <tr key={j.job_id} className="hover:bg-muted/50">
                      <Td><Link to="/jobs/$jobId" params={{ jobId: j.job_id }} className="font-medium hover:underline">{t(k, d)}</Link></Td>
                      <Td className="text-muted-foreground">{(j.targets.length ? j.targets : [j.params?.app ?? "–"]).join(", ")}</Td>
                      <Td><StatusBadge status={j.status} exitCode={j.exit_code} /></Td>
                      <Td className="whitespace-nowrap text-muted-foreground">{fmtDate(j.created)}</Td>
                      <Td className="tabular-nums text-muted-foreground">{fmtDuration(j.started, j.finished)}</Td>
                    </tr>
                  );
                })}
              </tbody>
            </Table></Card>
          );
        }}
      </QueryBoundary>
    </>
  );
}
