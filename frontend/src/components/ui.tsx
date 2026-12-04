import type { ResultStatus, Severity } from "@/lib/api";

const SEV_STYLE: Record<Severity, string> = {
  critical: "bg-red-50 text-red-700 ring-red-200",
  high: "bg-orange-50 text-orange-700 ring-orange-200",
  medium: "bg-amber-50 text-amber-700 ring-amber-200",
  low: "bg-sky-50 text-sky-700 ring-sky-200",
};

const STATUS_STYLE: Record<ResultStatus, string> = {
  pass: "bg-emerald-50 text-emerald-700 ring-emerald-200",
  fail: "bg-red-50 text-red-700 ring-red-200",
  error: "bg-zinc-100 text-zinc-600 ring-zinc-200",
};

function Pill({ className, children }: { className: string; children: React.ReactNode }) {
  return (
    <span className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-medium capitalize ring-1 ring-inset ${className}`}>
      {children}
    </span>
  );
}

export const SeverityBadge = ({ severity }: { severity: Severity }) => (
  <Pill className={SEV_STYLE[severity]}>{severity}</Pill>
);

export const StatusBadge = ({ status }: { status: ResultStatus }) => (
  <Pill className={STATUS_STYLE[status]}>{status === "pass" ? "Passed" : status === "fail" ? "Failed" : "Error"}</Pill>
);

export function gradeColor(grade: string): string {
  return (
    { A: "text-emerald-600", B: "text-lime-600", C: "text-amber-600", D: "text-orange-600", F: "text-red-600" }[
      grade
    ] ?? "text-zinc-400"
  );
}

export function scoreColor(score: number): string {
  if (score >= 90) return "#059669";
  if (score >= 75) return "#65a30d";
  if (score >= 60) return "#d97706";
  return "#dc2626";
}

export function ScoreRing({ score, grade, size = 128 }: { score: number; grade: string; size?: number }) {
  const r = 52;
  const c = 2 * Math.PI * r;
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <svg viewBox="0 0 120 120" className="-rotate-90" width={size} height={size} aria-hidden>
        <circle cx="60" cy="60" r={r} fill="none" stroke="#f4f4f5" strokeWidth="9" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={scoreColor(score)} strokeWidth="9" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - score / 100)} style={{ transition: "stroke-dashoffset 600ms ease" }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className={`text-4xl font-semibold ${gradeColor(grade)}`}>{grade}</span>
        <span className="text-xs text-zinc-500">{score.toFixed(0)} / 100</span>
      </div>
    </div>
  );
}

export function Bar({ value, color }: { value: number; color?: string }) {
  return (
    <div className="h-1.5 w-full overflow-hidden rounded-full bg-zinc-100">
      <div className="h-full rounded-full transition-all duration-500"
        style={{ width: `${Math.max(0, Math.min(100, value))}%`, background: color ?? scoreColor(value) }} />
    </div>
  );
}

export function Spinner({ light = false }: { light?: boolean }) {
  return (
    <span className={`inline-block h-4 w-4 animate-spin rounded-full border-2 ${light ? "border-white/30 border-t-white" : "border-zinc-300 border-t-indigo-600"}`} />
  );
}

export function Alert({ tone = "error", children }: { tone?: "error" | "success" | "info" | "warning"; children: React.ReactNode }) {
  const style = {
    error: "border-red-200 bg-red-50 text-red-700",
    success: "border-emerald-200 bg-emerald-50 text-emerald-800",
    info: "border-zinc-200 bg-zinc-50 text-zinc-600",
    warning: "border-amber-200 bg-amber-50 text-amber-800",
  }[tone];
  return <div className={`rounded-lg border px-4 py-3 text-sm ${style}`}>{children}</div>;
}
