import { AlertTriangle, CheckCircle2, CircleDashed, Info, Loader2, OctagonX, XCircle } from "lucide-react";
import * as React from "react";
import { useTranslation } from "react-i18next";
import { ApiError } from "@/lib/api";
import type { JobStatus } from "@/lib/types";
import { cn, SEVERITIES, type Severity } from "@/lib/utils";
import { Badge } from "./ui/badge";
import { Button } from "./ui/button";
import { Card } from "./ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "./ui/dialog";
import { Spinner } from "./ui/misc";

export const SEV_COLOR: Record<Severity, string> = {
  critical: "var(--sev-critical)", high: "var(--sev-high)", medium: "var(--sev-medium)", low: "var(--sev-low)", info: "var(--sev-info)",
};

/** Severity is never conveyed by color alone: the label is always there and the glyph differs per level. */
export function SeverityBadge({ severity, className }: { severity: Severity | string; className?: string }) {
  const { t } = useTranslation();
  const sev = (SEVERITIES as readonly string[]).includes(severity) ? (severity as Severity) : "info";
  const glyph = { critical: "▲▲", high: "▲", medium: "◆", low: "●", info: "○" }[sev];
  return (
    <span className={cn("inline-flex items-center gap-1.5 rounded-md px-2 py-0.5 text-xs font-semibold", className)}
      style={{ color: `color-mix(in srgb, ${SEV_COLOR[sev]} 58%, var(--foreground))`, background: `color-mix(in srgb, ${SEV_COLOR[sev]} 14%, transparent)` }}>
      <span aria-hidden className="text-[9px] leading-none">{glyph}</span>
      {t(`sev.${sev}`, sev)}
    </span>
  );
}

export function SeverityBar({ counts, height = 8, className }: { counts: Partial<Record<Severity, number>>; height?: number; className?: string }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s] ?? 0), 0);
  return (
    <div className={cn("flex w-full overflow-hidden rounded-full bg-muted", className)} style={{ height }} role="img"
      aria-label={SEVERITIES.map((s) => `${s}: ${counts[s] ?? 0}`).join(", ")}>
      {total > 0 && SEVERITIES.map((s) => (counts[s] ?? 0) > 0 && (
        <div key={s} style={{ width: `${((counts[s] ?? 0) / total) * 100}%`, background: SEV_COLOR[s] }} />
      ))}
    </div>
  );
}

export function SeverityCounts({ counts }: { counts: Partial<Record<Severity, number>> }) {
  return (
    <div className="flex flex-wrap gap-x-3 gap-y-1 text-xs">
      {SEVERITIES.map((s) => (
        <span key={s} className="inline-flex items-center gap-1 tabular-nums" style={{ opacity: (counts[s] ?? 0) ? 1 : 0.45 }}>
          <span className="inline-block size-2 rounded-full" style={{ background: SEV_COLOR[s] }} />
          <span className="font-semibold">{counts[s] ?? 0}</span>
        </span>
      ))}
    </div>
  );
}

const JOB_BADGE: Record<string, { variant: React.ComponentProps<typeof Badge>["variant"]; icon: React.ReactNode; key: string; def: string }> = {
  queued: { variant: "default", icon: <CircleDashed className="size-3" />, key: "status.queued", def: "Wartet" },
  running: { variant: "info", icon: <Loader2 className="size-3 animate-spin" />, key: "status.running", def: "Läuft" },
  waiting_confirmation: { variant: "warning", icon: <AlertTriangle className="size-3" />, key: "status.waiting", def: "Wartet auf Bestätigung" },
  succeeded: { variant: "success", icon: <CheckCircle2 className="size-3" />, key: "status.succeeded", def: "Fertig" },
  failed: { variant: "danger", icon: <XCircle className="size-3" />, key: "status.failed", def: "Fehlgeschlagen" },
  cancelled: { variant: "default", icon: <OctagonX className="size-3" />, key: "status.cancelled", def: "Abgebrochen" },
  aborted: { variant: "default", icon: <OctagonX className="size-3" />, key: "status.aborted", def: "Unterbrochen" },
  completed: { variant: "success", icon: <CheckCircle2 className="size-3" />, key: "status.completed", def: "Abgeschlossen" },
};

export function StatusBadge({ status, exitCode }: { status: JobStatus | string; exitCode?: number | null }) {
  const { t } = useTranslation();
  const b = JOB_BADGE[status] ?? JOB_BADGE.queued;
  const gate = status === "succeeded" && exitCode === 1;
  return (
    <Badge variant={gate ? "warning" : b.variant}>
      {gate ? <AlertTriangle className="size-3" /> : b.icon}
      {gate ? t("status.gate", "Gate verletzt") : t(b.key, b.def)}
    </Badge>
  );
}

export function PageHeader({ title, description, actions }: { title: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
        {description && <p className="mt-0.5 text-sm text-muted-foreground">{description}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  );
}

export function EmptyState({ icon, title, description, action }: { icon?: React.ReactNode; title: string; description?: React.ReactNode; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 rounded-xl border border-dashed px-6 py-12 text-center">
      <div className="text-muted-foreground [&_svg]:size-8">{icon ?? <Info />}</div>
      <p className="font-medium">{title}</p>
      {description && <p className="max-w-md text-sm text-muted-foreground">{description}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function ErrorView({ error, retry }: { error: unknown; retry?: () => void }) {
  const { t } = useTranslation();
  const e = error as ApiError;
  return (
    <Card role="alert" className="border-destructive/40 bg-destructive/5 p-4">
      <div className="flex items-start gap-3">
        <XCircle className="mt-0.5 size-5 shrink-0 text-destructive" />
        <div className="min-w-0 flex-1">
          <p className="font-medium">{t("common.error", "Fehler")}{e?.status ? ` (${e.status})` : ""}</p>
          <p className="mt-1 whitespace-pre-wrap break-words text-sm text-muted-foreground">{e?.message ?? String(error)}</p>
          {e?.errors?.length ? (
            <ul className="mt-2 list-disc pl-5 text-sm">{e.errors.map((x, i) => <li key={i}><code className="font-mono text-xs">{x.loc}</code>: {x.msg}</li>)}</ul>
          ) : null}
          {e?.reasons?.length ? <ul className="mt-2 list-disc pl-5 text-sm">{e.reasons.map((x, i) => <li key={i}>{x}</li>)}</ul> : null}
        </div>
        {retry && <Button size="sm" variant="outline" onClick={retry}>{t("common.retry", "Erneut versuchen")}</Button>}
      </div>
    </Card>
  );
}

export function Loading({ label }: { label?: string }) {
  return <div className="flex items-center gap-2 py-8 text-sm text-muted-foreground"><Spinner />{label}</div>;
}

export function QueryBoundary<T>({ q, children, skeleton }: {
  q: { data?: T; error: unknown; isLoading: boolean; refetch: () => unknown };
  children: (data: T) => React.ReactNode; skeleton?: React.ReactNode;
}) {
  if (q.isLoading) return <>{skeleton ?? <Loading />}</>;
  if (q.error) return <ErrorView error={q.error} retry={() => void q.refetch()} />;
  if (q.data === undefined) return null;
  return <>{children(q.data)}</>;
}

export function ConfirmDialog({ open, onOpenChange, title, description, confirmLabel, cancelLabel, onConfirm, destructive, busy, children }: {
  open: boolean; onOpenChange: (o: boolean) => void; title: string; description?: React.ReactNode; confirmLabel: string; cancelLabel: string;
  onConfirm: () => void; destructive?: boolean; busy?: boolean; children?: React.ReactNode;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{title}</DialogTitle>
          {description && <DialogDescription asChild><div>{description}</div></DialogDescription>}
        </DialogHeader>
        {children}
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>{cancelLabel}</Button>
          <Button variant={destructive ? "destructive" : "default"} disabled={busy} onClick={onConfirm}>{busy && <Spinner />}{confirmLabel}</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

export function Stat({ label, value, hint, tone }: { label: string; value: React.ReactNode; hint?: React.ReactNode; tone?: "danger" | "warn" | "ok" }) {
  return (
    <div className="rounded-lg border bg-card px-4 py-3">
      <p className="text-xs font-medium uppercase tracking-wide text-muted-foreground">{label}</p>
      <p className={cn("mt-1 text-2xl font-semibold tabular-nums", tone === "danger" && "text-destructive", tone === "warn" && "text-warn-text", tone === "ok" && "text-ok-text")}>{value}</p>
      {hint && <p className="mt-0.5 text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

export function KV({ k, children, mono }: { k: React.ReactNode; children: React.ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-0.5 border-b py-1.5 text-sm last:border-0">
      <dt className="text-muted-foreground">{k}</dt>
      <dd className={cn("min-w-0 break-words", mono && "font-mono text-xs")}>{children}</dd>
    </div>
  );
}

export function CodeBlock({ children, className, maxHeight = 320 }: { children: string; className?: string; maxHeight?: number }) {
  return (
    <pre className={cn("overflow-auto rounded-md border bg-muted/60 p-3 font-mono text-xs leading-relaxed scroll-thin", className)} style={{ maxHeight }}>
      <code>{children}</code>
    </pre>
  );
}

export function UnifiedDiff({ diff }: { diff: string }) {
  const { t } = useTranslation();
  if (!diff.trim()) return <p className="text-sm text-muted-foreground">{t("common.nochanges", "Keine Änderungen.")}</p>;
  return (
    <pre className="max-h-96 overflow-auto rounded-md border bg-muted/40 py-2 font-mono text-xs scroll-thin">
      {diff.split("\n").map((l, i) => (
        <div key={i} className={cn("px-3 whitespace-pre-wrap break-all",
          l.startsWith("+") && !l.startsWith("+++") && "bg-ok/15 text-ok-text",
          l.startsWith("-") && !l.startsWith("---") && "bg-destructive/15 text-destructive",
          l.startsWith("@@") && "text-info-text")}>{l || " "}</div>
      ))}
    </pre>
  );
}
