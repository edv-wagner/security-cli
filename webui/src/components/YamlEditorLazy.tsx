import { lazy, Suspense } from "react";
import { Skeleton } from "@/components/ui/misc";

const Impl = lazy(() => import("./YamlEditor"));

/** CodeMirror is large: it is only fetched when a YAML tab is actually opened. */
export function YamlEditor(props: { value: string; onChange?: (v: string) => void; readOnly?: boolean; height?: string; ariaLabel?: string }) {
  return <Suspense fallback={<Skeleton className="w-full" />}><Impl {...props} /></Suspense>;
}
