import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { render } from "@testing-library/react";
import { TooltipProvider } from "@/components/ui/tooltip";

/** Renders a page component inside a minimal router + query client, like main.tsx does. */
export function renderPage(Component: () => React.JSX.Element, path: string, url = path) {
  const root = createRootRoute();
  const route = createRoute({
    getParentRoute: () => root, path, component: Component,
    validateSearch: (s: Record<string, unknown>) => s as Record<string, string | undefined>,
  });
  const other = ["/", "/scan/new", "/findings", "/runs/$runId", "/jobs/$jobId", "/targets/$id"].filter((p) => p !== path)
    .map((p) => createRoute({ getParentRoute: () => root, path: p, component: () => null }));
  const router = createRouter({ routeTree: root.addChildren([route, ...other]), history: createMemoryHistory({ initialEntries: [url] }) });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 0 } } });
  const utils = render(<QueryClientProvider client={qc}><TooltipProvider><RouterProvider router={router} /></TooltipProvider></QueryClientProvider>);
  return { ...utils, router };
}
