import { useEffect, useRef, useState } from "react";
import type { Job, JobEvent } from "./types";
import { api } from "./api";

const MAX_EVENTS = 5000;
const TERMINAL = ["succeeded", "failed", "cancelled", "aborted"];
export const isTerminal = (s?: string) => !!s && TERMINAL.includes(s);

const PIPELINE_LOG = /^(target: |=== \S+ ===)|login \(\S+\): (ok|FAILED)/;
/** Events deriveProgress needs to rebuild the pipeline/scanner view. The bounded console buffer must never decide
 * what the view knows, otherwise a long job loses its stage_start/scanner_done events once enough log lines scrolled by. */
export const isPipelineEvent = (e: JobEvent) =>
  e.type === "audit" ? e.event !== "proxy_allow"
  : e.type === "state" ? true
  : e.type === "log" && typeof e.text === "string" && PIPELINE_LOG.test(e.text);

/** Subscribes to /jobs/{id}/events (SSE). EventSource reconnects with Last-Event-ID by itself, so no event is lost. */
export function useJobStream(jobId: string) {
  const [events, setEvents] = useState<JobEvent[]>([]);          // bounded: console only
  const [progress, setProgress] = useState<JobEvent[]>([]);       // unbounded but small: drives the pipeline/scanner cards
  const [job, setJob] = useState<Job | null>(null);
  const [ended, setEnded] = useState(false);
  const [connected, setConnected] = useState(false);
  const seen = useRef(new Set<number>());

  useEffect(() => {
    setEvents([]); setProgress([]); setJob(null); setEnded(false); seen.current = new Set();
    let closed = false;
    // A fresh connection replays the whole job (tens of thousands of events): collect and render in batches.
    let bufEv: JobEvent[] = [];
    let timer: ReturnType<typeof setTimeout> | null = null;
    let lastProxy: JobEvent | null = null;
    const flush = () => {
      timer = null;
      if (closed || !bufEv.length) return;
      const batch = bufEv; bufEv = [];
      const structural = batch.filter(isPipelineEvent);
      setEvents((prev) => {
        const all = prev.concat(batch);
        return all.length > MAX_EVENTS ? all.slice(all.length - MAX_EVENTS + 500) : all;
      });
      setProgress((prev) => {
        const withoutProxy = lastProxy ? prev.filter((e) => e !== lastProxy) : prev;
        const lp = [...batch].reverse().find((e) => e.type === "proxy") ?? lastProxy;
        lastProxy = lp;
        return lp ? [...withoutProxy, ...structural, lp] : [...withoutProxy, ...structural];
      });
    };
    const refreshJob = () => api.get<Job>(`/jobs/${encodeURIComponent(jobId)}`).then((j) => !closed && setJob(j)).catch(() => {});
    void refreshJob();
    const es = new EventSource(`/api/v1/jobs/${encodeURIComponent(jobId)}/events`);
    const types = ["log", "audit", "state", "confirm", "confirm_result", "proxy"];
    const onEvent = (m: MessageEvent) => {
      const ev = JSON.parse(m.data) as JobEvent;
      if (seen.current.has(ev.id)) return;
      seen.current.add(ev.id);
      bufEv.push(ev);
      timer ??= setTimeout(flush, 50);
      if (ev.type === "state" || ev.type === "confirm" || ev.type === "confirm_result") void refreshJob();
    };
    types.forEach((t) => es.addEventListener(t, onEvent as EventListener));
    es.addEventListener("end", () => { if (timer) clearTimeout(timer); flush(); setEnded(true); es.close(); setConnected(false); void refreshJob(); });
    es.onopen = () => setConnected(true);
    es.onerror = () => setConnected(false);
    return () => { closed = true; if (timer) clearTimeout(timer); es.close(); };
  }, [jobId]);

  return { events, progress, job, ended, connected };
}
