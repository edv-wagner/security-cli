import { useEffect, useState } from "react";
import { Field, Input, Textarea } from "@/components/ui/form";
import { fromLines, getIn, lines } from "@/lib/yamlDoc";

export type Setter = (path: (string | number)[], v: unknown) => void;

export function TextField({ text, set, path, label, hint, placeholder, type = "text", disabled }: { text: string; set: Setter; path: string[]; label: string; hint?: string; placeholder?: string; type?: string; disabled?: boolean }) {
  const v = getIn(text, path);
  return <Field label={label} hint={hint}><Input type={type} disabled={disabled} placeholder={placeholder} value={v === undefined || v === null ? "" : String(v)}
    onChange={(e) => set(path, type === "number" ? (e.target.value === "" ? undefined : Number(e.target.value)) : e.target.value)} /></Field>;
}

export function ListField({ text, set, path, label, hint, placeholder }: { text: string; set: Setter; path: string[]; label: string; hint?: string; placeholder?: string }) {
  const [local, setLocal] = useState(lines(getIn(text, path)));
  const ext = lines(getIn(text, path));
  useEffect(() => { if (fromLines(local).join("\n") !== ext) setLocal(ext); }, [ext]); // eslint-disable-line react-hooks/exhaustive-deps
  return <Field label={label} hint={hint}><Textarea rows={3} placeholder={placeholder} value={local} onChange={(e) => { setLocal(e.target.value); set(path, fromLines(e.target.value)); }} /></Field>;
}


export function SelectField({ text, set, path, label, options, dflt, hint }: { text: string; set: Setter; path: string[]; label: string; options: [string, string][]; dflt: string; hint?: string }) {
  const v = (getIn(text, path) as string | undefined) ?? dflt;
  return (
    <Field label={label} hint={hint}>
      <select className="h-9 w-full rounded-md border border-input bg-card px-3 text-sm" value={v} onChange={(e) => set(path, e.target.value === dflt ? undefined : e.target.value)}>
        {options.map(([val, l]) => <option key={val} value={val}>{l}</option>)}
      </select>
    </Field>
  );
}
