import { createRootRoute, createRoute, createRouter, Link } from "@tanstack/react-router";
import { Layout } from "@/components/Layout";
import { EmptyState } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dashboard } from "@/features/dashboard/Dashboard";
import { FindingsPage } from "@/features/findings/FindingsPage";
import { JobPage } from "@/features/jobs/JobPage";
import { JobsPage } from "@/features/jobs/JobsPage";
import { ScanWizard } from "@/features/scan/ScanWizard";
import { ComparePage } from "@/features/runs/ComparePage";
import { RunPage } from "@/features/runs/RunPage";
import { RunsPage } from "@/features/runs/RunsPage";
import { SecretsPage } from "@/features/secrets/SecretsPage";
import { ConfigPage } from "@/features/settings/ConfigPage";
import { SuppressionsPage } from "@/features/suppressions/SuppressionsPage";
import { SystemPage } from "@/features/system/SystemPage";
import { TargetEditPage, TargetNewPage } from "@/features/targets/TargetEditor";
import { TargetsPage } from "@/features/targets/TargetsPage";

const str = (v: unknown): string | undefined => (typeof v === "string" && v ? v : undefined);

const NotFound = () => (
  <EmptyState title="404" description="Diese Seite gibt es nicht." action={<Button asChild><Link to="/">Dashboard</Link></Button>} />
);

const root = createRootRoute({ component: Layout, notFoundComponent: NotFound });

const r0 = <P extends string>(path: P, component: () => React.JSX.Element) =>
  createRoute({ getParentRoute: () => root, path, component });
const r1 = <P extends string, S extends object>(path: P, component: () => React.JSX.Element, validateSearch: (s: Record<string, unknown>) => S) =>
  createRoute({ getParentRoute: () => root, path, component, validateSearch });

const tree = root.addChildren([
  r0("/", Dashboard),
  r1("/scan/new", ScanWizard, (s): { target?: string } => ({ target: str(s.target) })),
  r0("/jobs", JobsPage),
  r0("/jobs/$jobId", JobPage),
  r1("/runs", RunsPage, (s): { app?: string } => ({ app: str(s.app) })),
  r1("/runs/$runId", RunPage, (s): { app?: string; tab?: string } => ({ app: str(s.app), tab: str(s.tab) })),
  r1("/compare", ComparePage, (s): { a?: string; b?: string; app?: string } => ({ a: str(s.a), b: str(s.b), app: str(s.app) })),
  r1("/findings", FindingsPage, (s): { app?: string } => ({ app: str(s.app) })),
  r0("/targets", TargetsPage),
  r0("/targets/new", TargetNewPage),
  r0("/targets/$id", TargetEditPage),
  r0("/secrets", SecretsPage),
  r0("/suppressions", SuppressionsPage),
  r0("/settings", ConfigPage),
  r0("/system", SystemPage),
]);

export const router = createRouter({ routeTree: tree, defaultPreload: "intent" });

declare module "@tanstack/react-router" {
  interface Register { router: typeof router }
}
