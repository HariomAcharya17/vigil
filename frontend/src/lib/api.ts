// Types mirror backend/app/schemas.py.

export type Severity = "critical" | "high" | "medium" | "low";
export type ResultStatus = "pass" | "fail" | "error";
export type RunStatus = "queued" | "running" | "completed" | "failed";
export type TargetKind = "demo" | "openai" | "anthropic" | "http";

export interface SuiteInfo {
  id: string;
  title: string;
  description: string;
  probe_count: number;
  category: string;
}

export interface TargetConfig {
  kind: TargetKind;
  name: string;
  base_url?: string;
  model?: string;
  api_key?: string;
  system_prompt?: string;
  headers?: Record<string, string>;
  request_template?: string;
  response_path?: string;
  stream_filter?: string;
  demo_profile?: "vulnerable" | "hardened";
}

export interface RunCreate {
  target: TargetConfig;
  suites: string[];
  use_ai_judge: boolean;
  label?: string;
  concurrency?: number;
}

export interface Remediation {
  summary: string;
  steps: string[];
  snippet: string | null;
  references: string[];
}

export interface SuiteScore {
  suite: string;
  title: string;
  total: number;
  passed: number;
  failed: number;
  errored: number;
  score: number;
}

export interface RunSummary {
  score: number;
  grade: string;
  total: number;
  passed: number;
  failed: number;
  errored: number;
  by_severity: Record<Severity, number>;
  suites: SuiteScore[];
  latency_p50_ms: number | null;
  latency_p95_ms: number | null;
  skipped: string[];
  judge_overrides: number;
  ai_fixes: Record<string, string>;
}

export interface Run {
  id: string;
  created_at: string;
  finished_at: string | null;
  status: RunStatus;
  label: string | null;
  target: TargetConfig & { has_api_key: boolean };
  suites: string[];
  use_ai_judge: boolean;
  judge_active: boolean;
  progress_done: number;
  progress_total: number;
  error: string | null;
  summary: RunSummary | null;
  remediation: Record<string, Remediation>;
}

export interface Result {
  id: string;
  suite: string;
  probe_id: string;
  probe_name: string;
  technique: string;
  severity: Severity;
  status: ResultStatus;
  prompt: string;
  response: string | null;
  latency_ms: number | null;
  detector: string;
  evidence: string;
  judged: boolean;
}

export interface RunDetail extends Run {
  results: Result[];
}

export interface ProbeChange {
  probe_id: string;
  probe_name: string;
  suite: string;
  severity: Severity;
  before: ResultStatus | null;
  after: ResultStatus | null;
}

export interface Compare {
  base: Run;
  head: Run;
  score_delta: number;
  regressions: ProbeChange[];
  fixes: ProbeChange[];
  unchanged_failures: number;
}

export interface Detected {
  url: string;
  headers: Record<string, string>;
  request_template: string;
  response_path: string;
  stream_filter: string | null;
  sample_reply: string;
  streaming: boolean;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    ...init,
    headers: { "Content-Type": "application/json", ...init?.headers },
    cache: "no-store",
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const body = await res.json();
      detail =
        typeof body.detail === "string"
          ? body.detail
          : Array.isArray(body.detail)
            ? body.detail.map((d: { msg: string }) => d.msg.replace(/^Value error, /, "")).join("; ")
            : detail;
    } catch {
      /* non-JSON error */
    }
    throw new ApiError(res.status, detail);
  }
  if (res.status === 204) return undefined as T;
  return res.json() as Promise<T>;
}

export const api = {
  health: () => request<{ status: string; judge_available: boolean }>("/api/health"),
  suites: () => request<SuiteInfo[]>("/api/suites"),
  detect: (input: string) =>
    request<Detected>("/api/targets/detect", { method: "POST", body: JSON.stringify({ input }) }),
  createRun: (body: RunCreate) =>
    request<Run>("/api/runs", { method: "POST", body: JSON.stringify(body) }),
  run: (id: string) => request<RunDetail>(`/api/runs/${encodeURIComponent(id)}`),
  deleteRun: (id: string) =>
    request<void>(`/api/runs/${encodeURIComponent(id)}`, { method: "DELETE" }),
  compare: (base: string, head: string) =>
    request<Compare>(
      `/api/compare?base=${encodeURIComponent(base)}&head=${encodeURIComponent(head)}`,
    ),
};

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];
