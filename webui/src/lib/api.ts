// Thin fetch wrapper: JSON in/out, CSRF header on every state-changing request, uniform error type.
export interface FieldError { loc: string; msg: string }

export class ApiError extends Error {
  status: number;
  code: string;
  errors?: FieldError[];
  reasons?: string[];
  constructor(status: number, code: string, message: string, errors?: FieldError[], reasons?: string[]) {
    super(message);
    this.status = status;
    this.code = code;
    this.errors = errors;
    this.reasons = reasons;
  }
}

type Params = Record<string, string | number | boolean | null | undefined | (string | number)[]>;

function qs(params?: Params): string {
  if (!params) return "";
  const u = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v === undefined || v === null || v === "") continue;
    if (Array.isArray(v)) v.forEach((x) => u.append(k, String(x)));
    else u.append(k, String(v));
  }
  const s = u.toString();
  return s ? `?${s}` : "";
}

export async function request<T>(method: string, path: string, body?: unknown, params?: Params): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  const init: RequestInit = { method, headers, credentials: "same-origin" };
  if (method !== "GET" && method !== "HEAD") {
    headers["X-Secaudit-CSRF"] = "1";
    headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(body ?? {});
  }
  let res: Response;
  try {
    res = await fetch(`/api/v1${path}${qs(params)}`, init);
  } catch (e) {
    throw new ApiError(0, "network", (e as Error).message || "network error");
  }
  const text = await res.text();
  let data: any = undefined;
  if (text) {
    try { data = JSON.parse(text); } catch { data = undefined; }
  }
  if (!res.ok) {
    const err = data?.error;
    throw new ApiError(res.status, err?.code ?? "http", err?.message ?? (text.slice(0, 200) || res.statusText),
      err?.errors, err?.reasons);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string, params?: Params) => request<T>("GET", path, undefined, params),
  post: <T>(path: string, body?: unknown, params?: Params) => request<T>("POST", path, body, params),
  put: <T>(path: string, body?: unknown, params?: Params) => request<T>("PUT", path, body, params),
  patch: <T>(path: string, body?: unknown, params?: Params) => request<T>("PATCH", path, body, params),
  del: <T>(path: string, params?: Params) => request<T>("DELETE", path, undefined, params),
};

export const artifactUrl = (runId: string, rel: string, app?: string, download = false) =>
  `/api/v1/runs/${encodeURIComponent(runId)}/artifacts/${rel}${qs({ app, download: download || undefined })}`;
