import { Link, Outlet, useRouterState } from "@tanstack/react-router";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  Activity, FileCog, History, KeyRound, Languages, LayoutDashboard, Lock, Monitor, Moon, OctagonX, Play, ShieldAlert, ShieldCheck, Sun,
  Target, Wrench, EyeOff,
} from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { api } from "@/lib/api";
import { useInfo, useJobs } from "@/lib/queries";
import { useTheme } from "@/lib/theme";
import { cn } from "@/lib/utils";
import { SetupPage } from "@/features/setup/SetupPage";
import { ConfirmDialog, ErrorView, Loading } from "./common";
import { Button } from "./ui/button";
import { Tip } from "./ui/tooltip";

const NAV = [
  { to: "/", icon: LayoutDashboard, key: "nav.dashboard", def: "Dashboard", exact: true },
  { to: "/scan/new", icon: Play, key: "nav.scan", def: "Neuer Scan" },
  { to: "/jobs", icon: Activity, key: "nav.jobs", def: "Jobs" },
  { to: "/runs", icon: History, key: "nav.runs", def: "Runs" },
  { to: "/findings", icon: ShieldAlert, key: "nav.findings", def: "Findings" },
  { to: "/targets", icon: Target, key: "nav.targets", def: "Targets" },
  { to: "/secrets", icon: KeyRound, key: "nav.secrets", def: "Zugangsdaten" },
  { to: "/suppressions", icon: EyeOff, key: "nav.suppressions", def: "Unterdrückungen" },
  { to: "/settings", icon: FileCog, key: "nav.settings", def: "Konfiguration" },
  { to: "/system", icon: Wrench, key: "nav.system", def: "System" },
] as const;

function ThemeToggle() {
  const { t } = useTranslation();
  const { mode, setMode } = useTheme();
  const next = mode === "light" ? "dark" : mode === "dark" ? "system" : "light";
  const Icon = mode === "light" ? Sun : mode === "dark" ? Moon : Monitor;
  return (
    <Tip content={t("theme.tip", "Farbschema: {{mode}}", { mode })}>
      <Button variant="ghost" size="icon" aria-label={t("theme.tip", "Farbschema: {{mode}}", { mode })} onClick={() => setMode(next)}><Icon /></Button>
    </Tip>
  );
}

function LangToggle() {
  const { i18n, t } = useTranslation();
  const lang = i18n.resolvedLanguage === "en" ? "en" : "de";
  return (
    <Tip content={t("lang.tip", "Sprache wechseln")}>
      <Button variant="ghost" size="sm" aria-label={t("lang.tip", "Sprache wechseln")}
        onClick={() => { void i18n.changeLanguage(lang === "de" ? "en" : "de"); document.documentElement.lang = lang === "de" ? "en" : "de"; }}>
        <Languages />{lang.toUpperCase()}
      </Button>
    </Tip>
  );
}

function EmergencyStop() {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const [open, setOpen] = useState(false);
  const stop = useMutation({
    mutationFn: () => api.post<{ cancelled: string[] }>("/jobs/cancel-all"),
    onSuccess: (r) => { toast.success(t("stop.done", "{{n}} Job(s) abgebrochen", { n: r.cancelled.length })); setOpen(false); void qc.invalidateQueries({ queryKey: ["jobs"] }); },
    onError: (e) => toast.error((e as Error).message),
  });
  return (
    <>
      <Button variant="outline" size="sm" className="border-destructive/50 text-destructive hover:bg-destructive/10" onClick={() => setOpen(true)}>
        <OctagonX />{t("stop.button", "Not-Aus")}
      </Button>
      <ConfirmDialog open={open} onOpenChange={setOpen} destructive busy={stop.isPending}
        title={t("stop.title", "Alle Jobs abbrechen?")}
        description={t("stop.desc", "Bricht alle laufenden und wartenden Jobs ab und beendet alle von secaudit gestarteten Docker-Container (entspricht Strg-C im CLI).")}
        confirmLabel={t("stop.confirm", "Alles abbrechen")} cancelLabel={t("common.cancel", "Abbrechen")} onConfirm={() => stop.mutate()} />
    </>
  );
}

export function Layout() {
  const { t } = useTranslation();
  const info = useInfo();
  const jobs = useJobs(4000);
  const path = useRouterState({ select: (s) => s.location.pathname });
  const active = (jobs.data ?? []).filter((j) => ["running", "waiting_confirmation", "queued"].includes(j.status));
  const waiting = active.some((j) => j.status === "waiting_confirmation");

  if (info.isLoading) return <div className="p-8"><Loading /></div>;
  if (info.error) return <div className="mx-auto max-w-xl p-8"><ErrorView error={info.error} retry={() => void info.refetch()} /></div>;
  if (!info.data?.configured) return <SetupPage info={info.data!} />;

  return (
    <div className="flex h-full">
      <aside className="hidden w-60 shrink-0 flex-col bg-sidebar text-sidebar-foreground md:flex">
        <div className="flex items-center gap-2.5 px-5 py-5">
          <div className="grid size-8 place-items-center rounded-lg bg-primary text-primary-foreground"><ShieldCheck className="size-5" /></div>
          <div className="leading-tight">
            <p className="text-[15px] font-semibold text-white">secaudit</p>
            <p className="text-[11px] opacity-70">v{info.data.version}</p>
          </div>
        </div>
        <nav aria-label={t("nav.label", "Hauptnavigation")} className="flex-1 space-y-0.5 overflow-y-auto px-3">
          {NAV.map((n) => {
            const on = "exact" in n && n.exact ? path === n.to : path === n.to || path.startsWith(n.to + "/");
            return (
              <Link key={n.to} to={n.to} aria-current={on ? "page" : undefined}
                className={cn("flex items-center gap-3 rounded-md px-3 py-2 text-sm hover:bg-sidebar-active hover:text-white", on && "bg-sidebar-active font-medium text-white")}>
                <n.icon className="size-4" />{t(n.key, n.def)}
                {n.to === "/jobs" && active.length > 0 && (
                  <span className={cn("ml-auto rounded-full px-1.5 text-[11px] font-semibold", waiting ? "bg-warn text-black" : "bg-primary text-primary-foreground")}>{active.length}</span>
                )}
              </Link>
            );
          })}
        </nav>
        <div className="px-5 py-4 text-[11px] opacity-60">
          <p className="truncate" title={info.data.workspace ?? ""}>{info.data.workspace}</p>
        </div>
      </aside>
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="flex items-center gap-2 border-b bg-card px-4 py-2">
          <nav aria-label={t("nav.label", "Hauptnavigation")} className="flex gap-1 overflow-x-auto md:hidden scroll-thin">
            {NAV.map((n) => (
              <Link key={n.to} to={n.to} aria-label={t(n.key, n.def)} className="rounded-md p-2 hover:bg-muted [&.active]:bg-accent"><n.icon className="size-4" /></Link>
            ))}
          </nav>
          <div className="ml-auto flex items-center gap-1.5">
            {info.data.settings.read_only && (
              <Tip content={t("readonly.tip", "Konfiguration, Targets, Unterdrückungen und Overrides sind schreibgeschützt.")}>
                <span className="inline-flex items-center gap-1 rounded-md bg-warn/15 px-2 py-1 text-xs font-medium text-warn-text"><Lock className="size-3" />{t("readonly.badge", "Schreibgeschützt")}</span>
              </Tip>
            )}
            {active.length > 0 && <EmergencyStop />}
            <LangToggle />
            <ThemeToggle />
          </div>
        </header>
        <main id="main" className="min-h-0 flex-1 overflow-y-auto">
          <div className="mx-auto max-w-[1400px] px-4 py-6 md:px-8"><Outlet /></div>
        </main>
      </div>
    </div>
  );
}
