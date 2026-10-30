import { useMutation, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";
import { CodeBlock, ErrorView } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Spinner } from "@/components/ui/misc";
import { api } from "@/lib/api";
import type { SystemInfo } from "@/lib/types";

export function SetupPage({ info }: { info: SystemInfo }) {
  const { t } = useTranslation();
  const qc = useQueryClient();
  const broken = !!info.config_error && !info.config_error.startsWith("no config found");
  const init = useMutation({
    mutationFn: () => api.post<{ created: string[]; dest: string }>("/system/init", { force: false }),
    onSuccess: (r) => { toast.success(t("setup.created", "Angelegt: {{files}}", { files: r.created.join(", ") })); void qc.invalidateQueries(); },
  });
  return (
    <div className="mx-auto flex min-h-full max-w-2xl flex-col justify-center gap-4 px-4 py-10">
      <div className="flex items-center gap-3">
        <div className="grid size-11 place-items-center rounded-xl bg-primary text-primary-foreground"><ShieldCheck className="size-6" /></div>
        <div><h1 className="text-2xl font-semibold">secaudit</h1><p className="text-sm text-muted-foreground">{t("setup.sub", "Defensiver Security-Orchestrator")}</p></div>
      </div>
      {broken ? (
        <Card className="border-destructive/40">
          <CardHeader><CardTitle>{t("setup.broken", "Die Konfiguration ist ungültig")}</CardTitle>
            <CardDescription>{t("setup.brokenDesc", "Bitte die Datei auf dem Server korrigieren und diese Seite neu laden.")}</CardDescription></CardHeader>
          <CardContent><CodeBlock>{info.config_error ?? ""}</CodeBlock></CardContent>
        </Card>
      ) : (
        <Card>
          <CardHeader>
            <CardTitle>{t("setup.title", "Erste Einrichtung")}</CardTitle>
            <CardDescription>{t("setup.desc", "Es wurde noch keine secaudit.yaml gefunden. Es werden eine Beispiel-Konfiguration und ein Beispiel-Target angelegt, die du danach hier im Browser anpassen kannst.")}</CardDescription>
          </CardHeader>
          <CardContent className="space-y-3">
            <p className="text-sm">{t("setup.dest", "Zielverzeichnis")}: <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{info.init_dir}</code></p>
            <p className="text-sm text-muted-foreground">{t("setup.scope", "Wichtig: Danach unter „Konfiguration“ die Scope-Allowlist festlegen. Gescannt wird nur, was dort ausdrücklich erlaubt ist.")}</p>
            {init.error && <ErrorView error={init.error} />}
            <Button onClick={() => init.mutate()} disabled={init.isPending}>{init.isPending && <Spinner />}{t("setup.button", "Beispiel-Konfiguration anlegen")}</Button>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
