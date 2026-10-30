import { QueryCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { RouterProvider } from "@tanstack/react-router";
import React from "react";
import ReactDOM from "react-dom/client";
import { Toaster } from "sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import "./i18n";
import { ThemeProvider, useTheme } from "@/lib/theme";
import { router } from "./router";
import "./index.css";

const queryClient = new QueryClient({
  defaultOptions: { queries: { staleTime: 5000, retry: (n, e) => n < 1 && !((e as any)?.status >= 400 && (e as any)?.status < 500), refetchOnWindowFocus: true } },
  queryCache: new QueryCache(),
});

function Shell() {
  const { dark } = useTheme();
  return (
    <TooltipProvider>
      <RouterProvider router={router} />
      <Toaster richColors closeButton position="bottom-right" theme={dark ? "dark" : "light"} />
    </TooltipProvider>
  );
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <QueryClientProvider client={queryClient}>
      <ThemeProvider><Shell /></ThemeProvider>
    </QueryClientProvider>
  </React.StrictMode>,
);
