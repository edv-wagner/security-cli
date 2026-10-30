import { Link, useNavigate } from "@tanstack/react-router";
import { AlertTriangle, ArrowRight, CalendarClock, Play, ShieldAlert, ShieldCheck, TriangleAlert } from "lucide-react";
import { useTranslation } from "react-i18next";
import { EmptyState, PageHeader, QueryBoundary, SeverityBar, SeverityCounts, Stat, StatusBadge } from "@/components/common";
import { Sparkline } from "@/components/Sparkline";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Skeleton } from "@/components/ui/misc";
import { useJobs, usePortfolio, useSuppressionsAll, useTargets } from "@/lib/queries";
import type { PortfolioRow } from "@/lib/types";
import { daysUntil, fmtRelative } from "@/lib/utils";

function AppCard({ row }: { row: PortfolioRow }) {
  const { t, i18n } = useTranslation();
  const nav = useNavigate();
  return (
    <Card className="flex flex-col">
      <CardHeader className="flex-row items-start justify-between gap-2 pb-1">
        <div className="min-w-0">
          <CardTitle className="truncate text-base">
            <Link to="/runs/$runId" params={{ runId: row.run_id }} search={{ app: row.app }} className="hover:underline">{row.app}</Link>
          </CardTitle>
          <p className="text-xs text-muted-foreground">{fmtRelative(row.started, i18n.language)} · {row.profile}</p>
        </div>
        <Sparkline values={row.trend} label={t("dash.trend", "Offene Findings je Run")} />
      </CardHeader>
      <CardContent className="mt-auto space-y-3">
        <SeverityBar counts={row} />
        <div className="flex items-center justify-between gap-2">
          <SeverityCounts counts={row} />
          <span className="text-xs text-muted-foreground tabular-nums">{t("dash.open", "{{n}} offen", { n: row.total })}</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {row.new > 0 && <Badge variant="danger">{t("dash.new", "{{n}} neu", { n: row.new })}</Badge>}
          {row.fixed > 0 && <Badge variant="success">{t("dash.fixed", "{{n}} behoben", { n: row.fixed })}</Badge>}
          {row.gaps.length > 0 && <Badge variant="warning"><TriangleAlert className="size-3" />{t("dash.gaps", "Lücke: {{g}}", { g: row.gaps.join(", ") })}</Badge>}
          {row.new === 0 && row.gaps.length === 0 && <Badge variant="outline">{t("dash.stable", "keine Änderung")}</Badge>}
        </div>
        <div className="flex gap-2 pt-1">
          <Button size="sm" onClick={() => void nav({ to: "/scan/new", search: { target: row.app } })}><Play />{t("dash.scan", "Scannen")}</Button>
          <Button size="sm" variant="outline" onClick={() => void nav({ to: "/findings", search: { app: row.app } })}>{t("dash.findings", "Findings")}<ArrowRight /></Button>
        </div>
      </CardContent>
    </Card>
  );
}

export function Dashboard() {
  const { t } = useTranslation();
  const pf = usePortfolio();
  const targets = useTargets();
  const sups = useSuppressionsAll();
  const jobs = useJobs(4000);
  const running = (jobs.data ?? []).filter((j) => ["running", "waiting_confirmation", "queued"].includes(j.status));

  const attention: { key: string; text: string; to: string; tone: "danger" | "warning" }[] = [];
  for (const tg of targets.data ?? []) {
    if (tg.status === "INVALID") attention.push({ key: `i-${tg.key}`, text: t("dash.att.invalid", "Target {{id}} ist ungültig", { id: tg.key }), to: `/targets/${tg.key}`, tone: "danger" });
    else if (tg.status === "BLOCKED") attention.push({ key: `b-${tg.key}`, text: t("dash.att.blocked", "Target {{id}} wird von den Gates abgelehnt", { id: tg.id }), to: `/targets/${tg.key}`, tone: "danger" });
    const d = daysUntil(tg.valid_until);
    if (tg.status === "ok" && d !== null && d <= 14) attention.push({ key: `a-${tg.key}`, text: t("dash.att.auth", "Autorisierung von {{id}} läuft in {{d}} Tagen ab", { id: tg.id, d }), to: `/targets/${tg.key}`, tone: "warning" });
  }
  for (const s of sups.data ?? []) for (const it of s.items) {
    if (it.state === "expiring" || it.state === "expired") attention.push({ key: `s-${s.scope}-${it.index}`, text: t(it.state === "expired" ? "dash.att.supExpired" : "dash.att.supExpiring", it.state === "expired" ? "Unterdrückung ({{s}}) ist abgelaufen" : "Unterdrückung ({{s}}) läuft bald ab", { s: s.scope }), to: "/suppressions", tone: it.state === "expired" ? "danger" : "warning" });
  }

  const rows = pf.data ?? [];
  const sum = (k: "critical" | "high" | "new") => rows.reduce((a, r) => a + r[k], 0);

  return (
    <>
      <PageHeader title={t("dash.title", "Dashboard")} description={t("dash.desc", "Zustand aller Anwendungen auf einen Blick")}
        actions={<Button asChild><Link to="/scan/new"><Play />{t("nav.scan", "Neuer Scan")}</Link></Button>} />
      <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label={t("dash.apps", "Anwendungen")} value={rows.length} />
        <Stat label={t("dash.crit", "Kritisch / Hoch")} value={`${sum("critical")} / ${sum("high")}`} tone={sum("critical") + sum("high") > 0 ? "danger" : "ok"} />
        <Stat label={t("dash.newAll", "Neue Findings")} value={sum("new")} tone={sum("new") > 0 ? "warn" : undefined} />
        <Stat label={t("dash.running", "Laufende Jobs")} value={running.length} />
      </div>

      {running.length > 0 && (
        <Card className="mb-6">
          <CardHeader><CardTitle>{t("dash.runningTitle", "Aktive Jobs")}</CardTitle></CardHeader>
          <CardContent className="divide-y">
            {running.map((j) => (
              <Link key={j.job_id} to="/jobs/$jobId" params={{ jobId: j.job_id }} className="flex items-center justify-between gap-3 py-2 hover:bg-muted/60">
                <span className="truncate text-sm"><span className="font-medium">{j.kind}</span> <span className="text-muted-foreground">{j.targets.join(", ")}</span></span>
                <StatusBadge status={j.status} />
              </Link>
            ))}
          </CardContent>
        </Card>
      )}

      {attention.length > 0 && (
        <Card className="mb-6 border-warn/40">
          <CardHeader><CardTitle className="flex items-center gap-2"><AlertTriangle className="size-4 text-warn-text" />{t("dash.attention", "Braucht Aufmerksamkeit")}</CardTitle></CardHeader>
          <CardContent>
            <ul className="space-y-1">
              {attention.slice(0, 8).map((a) => (
                <li key={a.key}><Link to={a.to} className="flex items-center gap-2 rounded px-1 py-1 text-sm hover:bg-muted">
                  <CalendarClock className={a.tone === "danger" ? "size-4 text-destructive" : "size-4 text-warn-text"} />{a.text}</Link></li>
              ))}
            </ul>
          </CardContent>
        </Card>
      )}

      <QueryBoundary q={pf} skeleton={<div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{[0, 1, 2].map((i) => <Skeleton key={i} className="h-48" />)}</div>}>
        {(data) => data.length === 0 ? (
          <EmptyState icon={<ShieldCheck />} title={t("dash.empty", "Noch keine Ergebnisse")}
            description={t("dash.emptyDesc", "Starte den ersten Scan, um hier den Zustand deiner Anwendungen zu sehen.")}
            action={<Button asChild><Link to="/scan/new"><ShieldAlert />{t("dash.firstScan", "Ersten Scan starten")}</Link></Button>} />
        ) : (
          <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">{data.map((r) => <AppCard key={r.app} row={r} />)}</div>
        )}
      </QueryBoundary>
    </>
  );
}
