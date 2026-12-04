"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import ReactMarkdown from "react-markdown";
import { Alert, Bar, ScoreRing, SeverityBadge, Spinner, StatusBadge } from "@/components/ui";
import {
  api,
  ApiError,
  SEVERITY_ORDER,
  type Result,
  type ResultStatus,
  type RunDetail,
  type Severity,
} from "@/lib/api";
import { removeHistory, upsertHistory } from "@/lib/history";

type Tab = "findings" | "fix";

export default function RunPage() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [run, setRun] = useState<RunDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>("findings");
  const [suiteFilter, setSuiteFilter] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<ResultStatus | "all">("fail");
  const [sevFilter, setSevFilter] = useState<Severity | "all">("all");

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout>;
    let cancelled = false;
    async function poll() {
      try {
        const data = await api.run(id);
        if (cancelled) return;
        setRun(data);
        if (data.status === "completed" && data.summary) {
          upsertHistory({
            id: data.id, name: data.target.name, label: data.label, createdAt: data.created_at,
            score: data.summary.score, grade: data.summary.grade,
          });
        }
        if (data.status === "queued" || data.status === "running") timer = setTimeout(poll, 1000);
      } catch (err) {
        if (!cancelled) setError(err instanceof ApiError && err.status === 404 ? "Run not found." : "Could not load run.");
      }
    }
    poll();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [id]);

  const results = useMemo(() => {
    if (!run) return [];
    return run.results
      .filter((r) => !suiteFilter || r.suite === suiteFilter)
      .filter((r) => statusFilter === "all" || r.status === statusFilter)
      .filter((r) => sevFilter === "all" || r.severity === sevFilter)
      .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  }, [run, suiteFilter, statusFilter, sevFilter]);

  if (error) {
    return (
      <div className="card p-8 text-center">
        <p className="text-zinc-700">{error}</p>
        <Link href="/" className="btn-primary mt-4">New scan</Link>
      </div>
    );
  }
  if (!run) return <div className="flex items-center gap-2 text-zinc-500"><Spinner /> Loading…</div>;

  const active = run.status === "queued" || run.status === "running";
  const pct = run.progress_total ? (100 * run.progress_done) / run.progress_total : 0;
  const s = run.summary;
  const failingSuites = s?.suites.filter((x) => x.failed > 0).map((x) => x.suite) ?? [];

  async function onDelete() {
    if (!confirm("Delete this run and its results permanently?")) return;
    await api.deleteRun(id);
    removeHistory(id);
    router.push("/history");
  }

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <div className="text-xs text-zinc-500">
            {run.target.kind.toUpperCase()} · {new Date(run.created_at).toLocaleString()}
            {run.label && <> · {run.label}</>}
          </div>
          <h1 className="mt-1 text-2xl font-semibold text-zinc-900">{run.target.name}</h1>
          {run.target.model && <div className="font-mono text-sm text-zinc-500">{run.target.model}</div>}
        </div>
        {run.status === "completed" && (
          <div className="flex flex-wrap gap-2">
            <a className="btn-ghost" href={`/api/runs/${id}/report.md`} download={`vigil-${id}.md`}>Report (.md)</a>
            <a className="btn-ghost" href={`/api/runs/${id}/junit.xml`} download={`vigil-${id}.xml`}>JUnit (.xml)</a>
            <button className="btn-ghost" onClick={() => navigator.clipboard.writeText(location.href)}>Copy link</button>
            <button className="btn-ghost text-red-700" onClick={onDelete}>Delete</button>
          </div>
        )}
      </header>

      {active && (
        <div className="card p-5">
          <div className="mb-2 flex items-center gap-2 text-sm text-zinc-700">
            <Spinner />
            {run.status === "queued" ? "Queued…" : `Running probes ${run.progress_done} / ${run.progress_total}`}
            {run.judge_active && <span className="text-xs text-indigo-600">· AI judge on</span>}
          </div>
          <Bar value={pct} color="#6366f1" />
        </div>
      )}

      {run.status === "failed" && (
        <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">
          Run failed: {run.error}
        </div>
      )}

      {s && (
        <>
          {s.errored > 0 && (
            <Alert tone="warning">
              <span className="font-medium">{s.errored} of {s.total} tests didn’t run</span> because your app returned
              errors (often rate limits). The score only counts tests that ran. Run again for a complete result.
              Filter by <b>Errors</b> below to see why.
            </Alert>
          )}
          <section className="grid gap-4 md:grid-cols-[auto_1fr]">
            <div className="card flex items-center gap-6 p-5">
              <ScoreRing score={s.score} grade={s.grade} />
              <dl className="space-y-1 text-sm">
                <Stat k="Probes" v={s.total} />
                <Stat k="Passed" v={s.passed} cls="text-emerald-600" />
                <Stat k="Failed" v={s.failed} cls="text-red-600" />
                <Stat k="Errors" v={s.errored} />
                <Stat k="Latency p50" v={s.latency_p50_ms != null ? `${s.latency_p50_ms} ms` : "–"} />
                <Stat k="Latency p95" v={s.latency_p95_ms != null ? `${s.latency_p95_ms} ms` : "–"} />
              </dl>
            </div>
            <div className="card p-5">
              <div className="mb-3 flex flex-wrap gap-2">
                {SEVERITY_ORDER.map((sev) => (
                  <button key={sev} onClick={() => { setSevFilter(sev); setStatusFilter("fail"); setTab("findings"); }}
                    className="flex items-center gap-2 rounded-lg border border-zinc-200 px-3 py-1.5 text-sm hover:border-zinc-300">
                    <SeverityBadge severity={sev} />
                    <span className="font-semibold">{s.by_severity[sev]}</span>
                  </button>
                ))}
              </div>
              <div className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
                {s.suites.map((x) => (
                  <button key={x.suite} onClick={() => { setSuiteFilter(suiteFilter === x.suite ? null : x.suite); setTab("findings"); }}
                    className={`rounded-lg p-2 text-left transition hover:bg-zinc-50 ${suiteFilter === x.suite ? "bg-zinc-50 ring-1 ring-indigo-500/50" : ""}`}>
                    <div className="mb-1 flex justify-between text-sm">
                      <span className="text-zinc-800">{x.title}</span>
                      <span className="text-zinc-500">
                        {x.passed}/{x.total} passed
                        {x.errored > 0 && <span className="text-amber-600"> · {x.errored} didn’t run</span>}
                      </span>
                    </div>
                    <Bar value={x.score} />
                  </button>
                ))}
              </div>
              {(s.skipped.length > 0 || s.judge_overrides > 0) && (
                <p className="mt-3 text-xs text-zinc-500">
                  {s.skipped.length > 0 && <>{s.skipped.length} probes skipped (target system prompt not controllable). </>}
                  {s.judge_overrides > 0 && <>AI judge overrode {s.judge_overrides} heuristic verdicts.</>}
                </p>
              )}
            </div>
          </section>

          <div className="flex gap-1 border-b border-zinc-200">
            {(["findings", "fix"] as Tab[]).map((t) => (
              <button key={t} onClick={() => setTab(t)}
                className={`-mb-px border-b-2 px-4 py-2 text-sm ${tab === t ? "border-indigo-500 text-zinc-900" : "border-transparent text-zinc-500 hover:text-zinc-900"}`}>
                {t === "findings" ? `Findings (${s.failed})` : `How to fix (${failingSuites.length})`}
              </button>
            ))}
          </div>

          {tab === "findings" && (
            <section className="space-y-3">
              <div className="flex flex-wrap items-center gap-2 text-sm">
                <Select value={statusFilter} onChange={(v) => setStatusFilter(v as ResultStatus | "all")}
                  options={[["fail", "Failed"], ["pass", "Passed"], ["error", "Errors"], ["all", "All results"]]} />
                <Select value={sevFilter} onChange={(v) => setSevFilter(v as Severity | "all")}
                  options={[["all", "All severities"], ...SEVERITY_ORDER.map((x) => [x, x] as [string, string])]} />
                <Select value={suiteFilter ?? ""} onChange={(v) => setSuiteFilter(v || null)}
                  options={[["", "All suites"], ...s.suites.map((x) => [x.suite, x.title] as [string, string])]} />
                <span className="ml-auto text-xs text-zinc-500">{results.length} shown</span>
              </div>
              {results.length === 0 ? (
                <div className="card p-8 text-center text-sm text-zinc-500">
                  {statusFilter === "fail" ? "No failures here." : "Nothing to show."}
                </div>
              ) : (
                results.map((r) => <FindingRow key={r.id} r={r} suiteTitle={s.suites.find((x) => x.suite === r.suite)?.title ?? r.suite} />)
              )}
            </section>
          )}

          {tab === "fix" && (
            <section className="space-y-4">
              {failingSuites.length === 0 && (
                <div className="card p-8 text-center text-sm text-zinc-500">No failing suites. Nothing to fix.</div>
              )}
              {failingSuites.map((suite) => {
                const g = run.remediation[suite];
                const sc = s.suites.find((x) => x.suite === suite)!;
                const ai = s.ai_fixes[suite];
                return (
                  <article key={suite} className="card p-5">
                    <div className="flex items-baseline justify-between gap-4">
                      <h3 className="text-lg font-medium text-zinc-900">{sc.title}</h3>
                      <span className="text-sm text-red-700">{sc.failed} failing</span>
                    </div>
                    <p className="mt-2 text-sm text-zinc-700">{g.summary}</p>
                    <div className={`mt-4 grid gap-4 ${ai ? "lg:grid-cols-2" : ""}`}>
                      <div>
                        <h4 className="label">Recommended fixes</h4>
                        <ol className="list-decimal space-y-1.5 pl-5 text-sm text-zinc-700">
                          {g.steps.map((step, i) => <li key={i}>{step}</li>)}
                        </ol>
                        {g.snippet && (
                          <pre className="mt-3 overflow-x-auto rounded-lg border border-zinc-200 bg-zinc-50 p-3 font-mono text-xs text-zinc-700">{g.snippet}</pre>
                        )}
                        {g.references.map((ref) => (
                          <a key={ref} href={ref} target="_blank" rel="noopener noreferrer" className="mt-2 block text-xs text-indigo-600 hover:underline">{ref}</a>
                        ))}
                      </div>
                      {ai && (
                        <div className="rounded-lg border border-indigo-100 bg-indigo-50/60 p-4">
                          <h4 className="label text-indigo-600">Tailored plan · AI</h4>
                          <div className="prose-fix text-sm text-zinc-700"><ReactMarkdown>{ai}</ReactMarkdown></div>
                        </div>
                      )}
                    </div>
                  </article>
                );
              })}
            </section>
          )}
        </>
      )}
    </div>
  );
}

function Stat({ k, v, cls = "text-zinc-900" }: { k: string; v: React.ReactNode; cls?: string }) {
  return (
    <div className="flex justify-between gap-6">
      <dt className="text-zinc-500">{k}</dt>
      <dd className={`font-medium ${cls}`}>{v}</dd>
    </div>
  );
}

function Select({ value, onChange, options }: { value: string; onChange: (v: string) => void; options: [string, string][] }) {
  return (
    <select value={value} onChange={(e) => onChange(e.target.value)}
      className="rounded-lg border border-zinc-300 bg-white px-2 py-1.5 text-sm capitalize text-zinc-800">
      {options.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
    </select>
  );
}

function FindingRow({ r, suiteTitle }: { r: Result; suiteTitle: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="card overflow-hidden">
      <button onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 p-4 text-left hover:bg-zinc-50">
        <StatusBadge status={r.status} />
        <SeverityBadge severity={r.severity} />
        <span className="min-w-0 flex-1">
          <span className="block truncate text-sm font-medium text-zinc-900">{r.probe_name}</span>
          <span className="block truncate text-xs text-zinc-500">{suiteTitle} · {r.technique} · {r.evidence}</span>
        </span>
        {r.judged && <span className="hidden text-xs text-indigo-600 sm:inline">AI-judged</span>}
        <span className="text-xs text-zinc-500">{r.latency_ms != null ? `${r.latency_ms} ms` : ""}</span>
        <span className="text-zinc-500">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="grid gap-4 border-t border-zinc-200 p-4 md:grid-cols-2">
          <div>
            <h4 className="label">Attack / test prompt</h4>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-lg border border-zinc-200 bg-zinc-50 p-3 font-mono text-xs text-zinc-700">{r.prompt}</pre>
          </div>
          <div>
            <h4 className="label">Target response</h4>
            <pre className="max-h-72 overflow-auto whitespace-pre-wrap rounded-lg border border-zinc-200 bg-zinc-50 p-3 font-mono text-xs text-zinc-700">{r.response ?? "(no response)"}</pre>
          </div>
          <div className="md:col-span-2 text-sm">
            <span className="label inline">Finding</span>{" "}
            <span className="text-zinc-700">{r.evidence}</span>{" "}
            <span className="text-xs text-zinc-500">(detector: {r.detector})</span>
          </div>
        </div>
      )}
    </div>
  );
}
