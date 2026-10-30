import * as React from "react";
import { cn } from "@/lib/utils";

const field = "w-full rounded-md border border-input bg-card px-3 text-sm placeholder:text-muted-foreground/70 disabled:opacity-60 focus-visible:outline-2";

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, ...p }, ref) => <input ref={ref} className={cn(field, "h-9", className)} {...p} />,
);
Input.displayName = "Input";

export const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...p }, ref) => <textarea ref={ref} className={cn(field, "min-h-20 py-2", className)} {...p} />,
);
Textarea.displayName = "Textarea";

export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement>>(
  ({ className, children, ...p }, ref) => (
    <select ref={ref} className={cn(field, "h-9 pr-8", className)} {...p}>{children}</select>
  ),
);
Select.displayName = "Select";

export function Label({ className, ...p }: React.LabelHTMLAttributes<HTMLLabelElement>) {
  return <label className={cn("text-[13px] font-medium leading-none", className)} {...p} />;
}

export function Field({ label, hint, error, children, className, htmlFor }: {
  label: React.ReactNode; hint?: React.ReactNode; error?: string | null; children: React.ReactNode; className?: string; htmlFor?: string;
}) {
  // the label is tied to its control automatically (single element child without its own id)
  const auto = React.useId();
  const only = React.isValidElement(children) ? (children as React.ReactElement<{ id?: string; "aria-describedby"?: string }>) : null;
  const id = htmlFor ?? only?.props.id ?? auto;
  const noteId = `${id}-note`;
  const control = only && !only.props.id && !htmlFor
    ? React.cloneElement(only, { id, ...(error || hint ? { "aria-describedby": noteId } : {}) })
    : children;
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <Label htmlFor={id}>{label}</Label>
      {control}
      {error ? <p id={noteId} role="alert" className="text-xs text-destructive">{error}</p> : hint ? <p id={noteId} className="text-xs text-muted-foreground">{hint}</p> : null}
    </div>
  );
}

export function Checkbox({ checked, onChange, label, disabled, id, hint }: {
  checked: boolean; onChange: (v: boolean) => void; label: React.ReactNode; disabled?: boolean; id?: string; hint?: React.ReactNode;
}) {
  const rid = React.useId();
  const cid = id ?? rid;
  return (
    <div className="flex items-start gap-2.5">
      <input id={cid} type="checkbox" checked={checked} disabled={disabled} onChange={(e) => onChange(e.target.checked)}
        className="mt-0.5 size-4 accent-[var(--primary)] cursor-pointer disabled:cursor-not-allowed" />
      <label htmlFor={cid} className="flex flex-col text-sm leading-snug cursor-pointer">
        <span>{label}</span>
        {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
      </label>
    </div>
  );
}

export function Switch({ checked, onChange, label, disabled }: {
  checked: boolean; onChange: (v: boolean) => void; label: React.ReactNode; disabled?: boolean;
}) {
  return (
    <label className="flex items-center gap-2.5 text-sm cursor-pointer">
      <button type="button" role="switch" aria-checked={checked} disabled={disabled} onClick={() => onChange(!checked)}
        className={cn("relative h-5 w-9 rounded-full transition-colors disabled:opacity-50", checked ? "bg-primary" : "bg-input")}>
        <span className={cn("absolute top-0.5 left-0.5 size-4 rounded-full bg-white shadow transition-transform", checked && "translate-x-4")} />
      </button>
      {label}
    </label>
  );
}
