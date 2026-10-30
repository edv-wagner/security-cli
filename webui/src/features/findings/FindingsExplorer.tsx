import { Layers, Search, Sparkles, X } from "lucide-react";
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { EmptyState, ErrorView, SeverityBadge } from "@/components/common";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Checkbox, Input, Select } from "@/components/ui/form";
import { Skeleton, Table, Td, Th } from "@/components/ui/misc";
import { useFindings } from "@/lib/queries";
import type { FindingSummary } from "@/lib/types";
import { cn, SEVERITIES } from "@/lib/utils";
import { FindingDrawer, verdictLabel } from "./FindingDrawer";

const PAGE = 50;
type Filters = { severity: string[]; category: string[]; tool: string[]; status: string[]; verdict: string[] };
const EMPTY: Filters = { severity: [], category: [], tool: [], status: ["open"], verdict: [] };

function Facet({ title, values, selected, onToggle, order, label }: { title: string; values: Record<string, number>; selected: string[]; onToggle: (v: string) => void; order?: readonly string[]; label?: (v: string) => string }) {
  const keys = Object.keys(values).sort((a, b) => order ? order.indexOf(a) - order.indexOf(b) : values[b] - values[a]);
  if (!keys.length) return null;
  return (
    <fieldset className="space-y-1.5">
      <legend className="mb-1 text-xs font-semibold uppercase tracking-wide text-muted-foreground">{title}</legend>
      {keys.map((k) => (
        <label key={k} className="flex cursor-pointer items-center justify-between gap-2 text-sm">
          <span className="flex items-center gap-2"><input type="checkbox" className="accent-[var(--primary)]" checked={selected.includes(k)} onChange={() => onToggle(k)} />{label ? label(k) : k}</span>
          <span className="tabular-nums text-xs text-muted-foreground">{values[k]}</span>
        </label>
      ))}
    </fieldset>
  );
}

function Row({ r, onOpen }: { r: FindingSummary; onOpen: (fp: string) => void }) {
  const { t } = useTranslation();
  return (
    <tr className="cursor-pointer hover:bg-muted/50" onClick={() => onOpen(r.fingerprint)} tabIndex={0} onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onOpen(r.fingerprint); } }} aria-label={r.title}>
      <Td className="w-28 whitespace-nowrap"><SeverityBadge severity={r.effective_severity} />{r.effective_severity !== r.severity && <span className="ml-1 text-[10px] text-muted-foreground" title={t("fd.orig", "Scanner: {{s}}", { s: r.severity })}>*</span>}</Td>
      <Td><div className="max-w-[26rem] min-w-40"><p className="truncate font-medium" title={r.title}>{r.title}</p><p className="truncate text-xs text-muted-foreground">{r.tool} · {r.rule_id}</p><p className="truncate font-mono text-[11px] text-muted-foreground 2xl:hidden" title={r.location}>{r.location}</p></div></Td>
      <Td className="hidden 2xl:table-cell"><div className="max-w-[18rem]"><p className="truncate font-mono text-xs text-muted-foreground" title={r.location}>{r.location}</p></div></Td>
      <Td className="whitespace-nowrap">
        <span className="flex flex-wrap items-center gap-1">
          {r.is_new && <Badge variant="danger">{t("fd.new", "neu")}</Badge>}
          {r.status === "suppressed" && <Badge>{t("fd.suppressed", "unterdrückt")}</Badge>}
          {r.overridden && <Badge variant="info">{t("fd.override", "übersteuert")}</Badge>}
          {r.triaged && <Badge variant="outline" title={verdictLabel(t, r.verdict)}><Sparkles className="size-3" />{verdictLabel(t, r.verdict)}</Badge>}
        </span>
      </Td>
    </tr>
  );
}

export function FindingsExplorer({ run, app, onlyNew: initialOnlyNew = false }: { run: string; app?: string; onlyNew?: boolean }) {
  const { t } = useTranslation();
  const [f, setF] = useState<Filters>(EMPTY);
  const [q, setQ] = useState("");
  const [onlyNew, setOnlyNew] = useState(initialOnlyNew);
  const [sort, setSort] = useState("severity");
  const [page, setPage] = useState(0);
  const [group, setGroup] = useState(false);
  const [open, setOpen] = useState<string | null>(null);

  const params = { app, severity: f.severity, category: f.category, tool: f.tool, status: f.status, verdict: f.verdict, q: q || undefined, only_new: onlyNew || undefined, sort, limit: PAGE, offset: page * PAGE };
  const res = useFindings(run, params);
  const toggle = (k: keyof Filters) => (v: string) => { setPage(0); setF((p) => ({ ...p, [k]: p[k].includes(v) ? p[k].filter((x) => x !== v) : [...p[k], v] })); };
  const active = f.severity.length + f.category.length + f.tool.length + f.verdict.length + (f.status.length === 1 && f.status[0] === "open" ? 0 : f.status.length) + (onlyNew ? 1 : 0) + (q ? 1 : 0);
  const reset = () => { setF(EMPTY); setQ(""); setOnlyNew(false); setPage(0); };
  const rows = useMemo(() => res.data?.items ?? [], [res.data]);
  const groups = useMemo(() => {
    if (!group) return null;
    const m = new Map<string, FindingSummary[]>();
    for (const r of rows) { const k = `${r.tool} · ${r.rule_id}`; m.set(k, [...(m.get(k) ?? []), r]); }
    return [...m.entries()];
  }, [rows, group]);
  const total = res.data?.total ?? 0;
  const pages = Math.max(1, Math.ceil(total / PAGE));

  return (
    <div className="grid gap-4 lg:grid-cols-[15rem_1fr]">
      <Card className="h-fit space-y-4 p-4">
        <div className="flex items-center justify-between"><p className="text-sm font-semibold">{t("fx.filters", "Filter")}</p>
          {active > 0 && <Button size="sm" variant="ghost" onClick={reset}><X />{t("fx.reset", "Zurücksetzen")}</Button>}</div>
        <Checkbox checked={onlyNew} onChange={(v) => { setOnlyNew(v); setPage(0); }} label={t("fx.onlyNew", "Nur neue Findings")} />
        {res.data && <>
          <Facet title="Severity" values={res.data.facets.effective_severity ?? {}} selected={f.severity} onToggle={toggle("severity")} order={SEVERITIES} label={(v) => t(`sev.${v}`, v)} />
          <Facet title={t("fx.category", "Kategorie")} values={res.data.facets.category ?? {}} selected={f.category} onToggle={toggle("category")} />
          <Facet title="Tool" values={res.data.facets.tool ?? {}} selected={f.tool} onToggle={toggle("tool")} />
          <Facet title="Status" values={res.data.facets.status ?? {}} selected={f.status} onToggle={toggle("status")} />
          <Facet title={t("fx.verdict", "Urteil")} values={res.data.facets.verdict ?? {}} selected={f.verdict} onToggle={toggle("verdict")} label={(v) => (v === "none" ? t("fx.noVerdict", "nicht triagiert") : verdictLabel(t, v))} />
        </>}
      </Card>
      <div className="min-w-0 space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-52 flex-1"><Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
            <Input className="pl-8" value={q} onChange={(e) => { setQ(e.target.value); setPage(0); }} placeholder={t("fx.search", "Suchen: Titel, Datei, CVE, Regel …")} aria-label={t("fx.search", "Suchen: Titel, Datei, CVE, Regel …")} /></div>
          <Select className="w-52" value={sort} onChange={(e) => setSort(e.target.value)} aria-label={t("fx.sort", "Sortierung")}>
            <option value="severity">{t("fx.sort.sev", "Nach Schweregrad")}</option><option value="title">{t("fx.sort.title", "Nach Titel")}</option>
            <option value="location">{t("fx.sort.loc", "Nach Fundort")}</option><option value="category">{t("fx.sort.cat", "Nach Kategorie")}</option>
          </Select>
          <Button variant={group ? "secondary" : "outline"} onClick={() => setGroup(!group)} aria-pressed={group}><Layers />{t("fx.group", "Nach Regel gruppieren")}</Button>
        </div>
        {res.error ? <ErrorView error={res.error} retry={() => void res.refetch()} /> : res.isLoading ? <Skeleton className="h-72" /> : rows.length === 0 ? (
          <EmptyState title={active ? t("fx.noMatch", "Keine Findings für diese Filter") : t("fx.none", "Keine Findings")} description={active ? undefined : t("fx.noneDesc", "Diesen Lauf hat nichts gefunden – oder die Scanner sind ausgefallen (siehe Abdeckung).")}
            action={active ? <Button variant="outline" onClick={reset}>{t("fx.reset", "Zurücksetzen")}</Button> : undefined} />
        ) : (
          <Card className={cn(res.isPlaceholderData && "opacity-70")}>
            <Table>
              <thead><tr><Th>Severity</Th><Th>{t("fx.col.finding", "Finding")}</Th><Th className="hidden 2xl:table-cell">{t("fx.col.where", "Fundort")}</Th><Th>{t("fx.col.flags", "Status")}</Th></tr></thead>
              <tbody>
                {groups ? groups.map(([g, items]) => (
                  <>
                    <tr key={`g-${g}`} className="bg-muted/60"><td colSpan={4} className="px-3 py-1.5 text-xs font-semibold">{g} <span className="text-muted-foreground">({items.length})</span></td></tr>
                    {items.map((r) => <Row key={r.fingerprint} r={r} onOpen={setOpen} />)}
                  </>
                )) : rows.map((r) => <Row key={r.fingerprint} r={r} onOpen={setOpen} />)}
              </tbody>
            </Table>
            <div className="flex items-center justify-between gap-2 border-t px-3 py-2 text-sm">
              <span className="text-muted-foreground">{t("fx.range", "{{a}}–{{b}} von {{n}}", { a: page * PAGE + 1, b: Math.min(total, (page + 1) * PAGE), n: total })}</span>
              <div className="flex gap-2"><Button size="sm" variant="outline" disabled={page === 0} onClick={() => setPage(page - 1)}>{t("common.back", "Zurück")}</Button>
                <Button size="sm" variant="outline" disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>{t("common.next", "Weiter")}</Button></div>
            </div>
          </Card>
        )}
      </div>
      <FindingDrawer fp={open} run={run} app={app} onClose={() => setOpen(null)} />
    </div>
  );
}
