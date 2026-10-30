import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { api } from "./api";
import type {
  Doctor, FindingDetail, FindingList, Job, OverrideRow, PortfolioRow, RunDetail, RunList, SecretsOverview, SuppressionList,
  SystemInfo, TargetDetail, TargetRow,
} from "./types";

export const qk = {
  info: ["info"] as const,
  portfolio: ["portfolio"] as const,
  runs: (p: object) => ["runs", p] as const,
  run: (id: string, app?: string) => ["run", id, app] as const,
  findings: (id: string, p: object) => ["findings", id, p] as const,
  finding: (fp: string, run: string, app?: string) => ["finding", fp, run, app] as const,
  targets: ["targets"] as const,
  target: (id: string) => ["target", id] as const,
  jobs: ["jobs"] as const,
  job: (id: string) => ["job", id] as const,
  suppressions: (scope: string) => ["suppressions", scope] as const,
  suppressionsAll: ["suppressions-all"] as const,
  overrides: ["overrides"] as const,
  config: ["config"] as const,
  doctor: ["doctor"] as const,
  secrets: ["secrets"] as const,
};

export const useInfo = () => useQuery({ queryKey: qk.info, queryFn: () => api.get<SystemInfo>("/system/info"), refetchInterval: 30000 });
export const usePortfolio = () => useQuery({ queryKey: qk.portfolio, queryFn: () => api.get<PortfolioRow[]>("/portfolio") });
export const useRuns = (p: { app?: string; status?: string; limit?: number; offset?: number }) =>
  useQuery({ queryKey: qk.runs(p), queryFn: () => api.get<RunList>("/runs", p), placeholderData: keepPreviousData });
export const useRun = (id: string, app?: string) =>
  useQuery({ queryKey: qk.run(id, app), queryFn: () => api.get<RunDetail>(`/runs/${encodeURIComponent(id)}`, { app }) });
export const useFindings = (id: string, p: Record<string, any>, enabled = true) =>
  useQuery({
    queryKey: qk.findings(id, p), enabled, placeholderData: keepPreviousData,
    queryFn: () => api.get<FindingList>(`/runs/${encodeURIComponent(id)}/findings`, p),
  });
export const useFinding = (fp: string | null, run: string, app?: string) =>
  useQuery({
    queryKey: qk.finding(fp ?? "", run, app), enabled: !!fp,
    queryFn: () => api.get<FindingDetail>(`/findings/${encodeURIComponent(fp!)}`, { run, app }),
  });
export const useTargets = () => useQuery({ queryKey: qk.targets, queryFn: () => api.get<TargetRow[]>("/targets") });
export const useTarget = (id: string) => useQuery({ queryKey: qk.target(id), queryFn: () => api.get<TargetDetail>(`/targets/${encodeURIComponent(id)}`) });
export const useJobs = (refetchMs: number | false = 3000) =>
  useQuery({ queryKey: qk.jobs, queryFn: () => api.get<Job[]>("/jobs", { limit: 100 }), refetchInterval: refetchMs });
export const useJob = (id: string) =>
  useQuery({ queryKey: qk.job(id), queryFn: () => api.get<Job>(`/jobs/${encodeURIComponent(id)}`) });
export const useSuppressions = (scope: string) =>
  useQuery({ queryKey: qk.suppressions(scope), queryFn: () => api.get<SuppressionList>("/suppressions", { scope }) });
export const useSuppressionsAll = () =>
  useQuery({ queryKey: qk.suppressionsAll, queryFn: () => api.get<SuppressionList[]>("/suppressions-overview") });
export const useOverrides = () => useQuery({ queryKey: qk.overrides, queryFn: () => api.get<OverrideRow[]>("/overrides") });
export const useConfig = () => useQuery({ queryKey: qk.config, queryFn: () => api.get<{ path: string; text: string; etag: string; warnings: string[]; history: number }>("/config") });
export const useDoctor = () => useQuery({ queryKey: qk.doctor, queryFn: () => api.get<Doctor>("/system/doctor"), staleTime: 60000 });

export const useSecrets = () => useQuery({ queryKey: qk.secrets, queryFn: () => api.get<SecretsOverview>("/secrets") });
