import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRound } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Field, Input } from "@/components/ui/form";
import { Spinner } from "@/components/ui/misc";
import { api, ApiError } from "@/lib/api";
import type { SecretRow } from "@/lib/types";

const NAME_RE = /^[A-Z][A-Z0-9_]{0,63}$/;

/** Sets or replaces one value. The value lives in this component's state only until the request is sent: it is
 *  never shown again (the server cannot return it), never written to storage, and cleared when the dialog closes. */
export function SecretDialog({ name, row, open, onOpenChange }: {
  name?: string; row?: SecretRow; open: boolean; onOpenChange: (o: boolean) => void;
}) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const fixed = name !== undefined;
  const [typedName, setTypedName] = useState("");
  const [value, setValue] = useState("");
  const target = fixed ? name : typedName;
  const replacing = !!row?.in_vault;

  const close = (o: boolean) => { if (!o) { setValue(""); setTypedName(""); save.reset(); } onOpenChange(o); };
  const save = useMutation({
    mutationFn: () => api.put(`/secrets/${encodeURIComponent(target)}`, { value }),
    onSuccess: () => {
      toast.success(t("sec.saved", "{{name}} gespeichert", { name: target }));
      for (const key of ["secrets", "targets", "target", "target-validate"]) void qc.invalidateQueries({ queryKey: [key] });
      close(false);
    },
  });
  const err = save.error as ApiError | null;
  const nameInvalid = !fixed && typedName !== "" && !NAME_RE.test(typedName);

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent closeLabel={t("common.close", "Schließen")}>
        <form onSubmit={(e) => { e.preventDefault(); if (target && value) save.mutate(); }}>
          <DialogHeader>
            <DialogTitle>{replacing ? t("sec.replaceTitle", "Wert von {{name}} ersetzen", { name: target || "…" }) : t("sec.setTitle", "Wert für {{name}} setzen", { name: target || "…" })}</DialogTitle>
            <DialogDescription>{t("sec.dialogDesc", "Der Wert wird verschlüsselt auf dem Server gespeichert und danach nie wieder angezeigt – auch dir nicht.")}</DialogDescription>
          </DialogHeader>
          <div className="mt-3 space-y-3">
            {!fixed && (
              <Field label={t("sec.name", "Name der Variablen")} hint={t("sec.nameHint", "Großbuchstaben, Ziffern und „_“, z. B. SHOP_TEST_PASS")}
                error={nameInvalid ? t("sec.nameBad", "Ungültiger Name") : null}>
                <Input className="font-mono" value={typedName} autoComplete="off" spellCheck={false} onChange={(e) => setTypedName(e.target.value.toUpperCase())} />
              </Field>
            )}
            <Field label={t("sec.value", "Wert")} error={err ? (err.errors?.[0]?.msg ?? err.message) : null}>
              <Input type="password" className="font-mono" value={value} autoComplete="new-password" autoCapitalize="off" spellCheck={false}
                data-1p-ignore data-lpignore="true" autoFocus={fixed} onChange={(e) => setValue(e.target.value)} />
            </Field>
          </div>
          <DialogFooter className="mt-4">
            <Button type="button" variant="outline" onClick={() => close(false)}>{t("common.cancel", "Abbrechen")}</Button>
            <Button type="submit" disabled={save.isPending || !target || nameInvalid || !value}>
              {save.isPending ? <Spinner /> : <KeyRound />}{t("sec.store", "Verschlüsselt speichern")}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
