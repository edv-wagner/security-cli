import { cva, type VariantProps } from "class-variance-authority";
import * as React from "react";
import { cn } from "@/lib/utils";

const badgeVariants = cva("inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-xs font-medium whitespace-nowrap", {
  variants: {
    variant: {
      default: "border-transparent bg-muted text-foreground",
      outline: "bg-transparent text-muted-foreground",
      primary: "border-transparent bg-primary text-primary-foreground",
      success: "border-transparent bg-ok/15 text-ok-text",
      warning: "border-transparent bg-warn/15 text-warn-text",
      danger: "border-transparent bg-destructive/15 text-destructive",
      info: "border-transparent bg-sev-low/15 text-info-text",
    },
  },
  defaultVariants: { variant: "default" },
});

export interface BadgeProps extends React.HTMLAttributes<HTMLSpanElement>, VariantProps<typeof badgeVariants> {}
export function Badge({ className, variant, ...p }: BadgeProps) {
  return <span className={cn(badgeVariants({ variant }), className)} {...p} />;
}
