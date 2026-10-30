import { useQuery } from "@tanstack/react-query";
import { History } from "lucide-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { CodeBlock, ConfirmDialog, Loading } from "@/components/common";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { api } from "@/lib/api";

/** Versions of a config file kept before every change (made by the web UI); restore with one click. */
export function HistoryDialog({ base, open, onOpenChange, onRestore, busy, readOnly }: {
  base: string; open: boolean; onOpenChange: (o: boolean) => void; onRestore: (version: string) => void; busy?: boolean; readOnly?: boolean;
}) {
  const { t } = useTranslation();
  const list = useQuery({ queryKey: ["history", base], enabled: open, queryFn: () => api.get<{ version: string; size: string; deleted: string }[]>(`${base}/history`) });
  const [sel, setSel] = useState<string | null>(null);
  const [confirm, setConfirm] = useState(false);
  const text = useQuery({ queryKey: ["history", base, sel], enabled: !!sel, queryFn: () => api.get<{ text: string }>(`${base}/history/${encodeURIComponent(sel!)}`) });
  const fmt = (v: string) => { const m = /^(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})/.exec(v); return m ? `${m[1]}-${m[2]}-${m[3]} ${m[4]}:${m[5]}:${m[6]} UTC` : v; };
  return (
    <>
      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="max-w-4xl" closeLabel={t("common.close", "Schließen")}>
          <DialogHeader><DialogTitle className="flex items-center gap-2"><History className="size-4" />{t("hist.title", "Versionen")}</DialogTitle>
            <DialogDescription>{t("hist.desc", "Vor jeder Änderung über die Web-Oberfläche wird der vorherige Stand gesichert.")}</DialogDescription></DialogHeader>
          {list.isLoading ? <Loading /> : (list.data?.length ?? 0) === 0 ? <p className="mt-3 text-sm text-muted-foreground">{t("hist.none", "Noch keine früheren Versionen.")}</p> : (
            <div className="mt-3 grid min-h-0 flex-1 gap-3 md:grid-cols-[15rem_1fr]">
              <ul className="max-h-[26rem] space-y-0.5 overflow-auto">{list.data!.map((v) => (
                <li key={v.version}><button onClick={() => setSel(v.version)} className={`w-full rounded px-2 py-1.5 text-left text-sm hover:bg-muted ${sel === v.version ? "bg-accent font-medium" : ""}`}>
                  {fmt(v.version)}{v.deleted === "True" && <span className="ml-1 text-xs text-destructive">({t("hist.deleted", "gelöscht")})</span>}</button></li>
              ))}</ul>
              <div className="min-w-0 space-y-2">
                {sel ? (text.isLoading ? <Loading /> : <CodeBlock maxHeight={380}>{text.data?.text ?? ""}</CodeBlock>) : <p className="text-sm text-muted-foreground">{t("hist.pick", "Version auswählen, um sie anzusehen.")}</p>}
                {sel && <Button disabled={readOnly || busy} onClick={() => setConfirm(true)}>{t("hist.restore", "Diese Version wiederherstellen")}</Button>}
              </div>
            </div>
          )}
        </DialogContent>
      </Dialog>
      <ConfirmDialog open={confirm} onOpenChange={setConfirm} title={t("hist.confirmTitle", "Version wiederherstellen?")} busy={busy}
        description={t("hist.confirmDesc", "Der aktuelle Stand wird dabei selbst als Version gesichert.")}
        confirmLabel={t("hist.restore", "Diese Version wiederherstellen")} cancelLabel={t("common.cancel", "Abbrechen")}
        onConfirm={() => { if (sel) { onRestore(sel); setConfirm(false); onOpenChange(false); } }} />
    </>
  );
}
