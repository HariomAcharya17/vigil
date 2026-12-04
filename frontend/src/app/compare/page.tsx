"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { gradeColor, SeverityBadge, Spinner, StatusBadge } from "@/components/ui";
import { api, type Compare, type ProbeChange, type Run } from "@/lib/api";

export default function ComparePage() {
  return (
    <Suspense fallback={<div className="flex items-center gap-2 text-zinc-500"><Spinner /> Loading…</div>}>
      <CompareView />
    </Suspense>
  );
}

function CompareView() {
  const params = useSearchParams();
  const base = params.get("base");
  const head = params.get("head");
  const [data, setData] = useState<Compare | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!base || !head) return;
    api.compare(base, head).then(setData).catch((e: Error) => setError(e.message));
  }, [base, head]);

  if (!base || !head) return <p className="text-zinc-500">Pick two runs in History to compare.</p>;
  if (error) return <p className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-700">{error}</p>;
  if (!data) return <div className="flex items-center gap-2 text-zinc-500"><Spinner /> Comparing…</div>;

  const delta = data.score_delta;
  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-semibold text-zinc-900">Regression report</h1>
      <div className="grid items-center gap-4 md:grid-cols-[1fr_auto_1fr]">
        <RunCard run={data.base} tag="Baseline" />
        <div className={`text-center text-3xl font-bold ${delta > 0 ? "text-emerald-600" : delta < 0 ? "text-red-600" : "text-zinc-500"}`}>
          {delta > 0 ? "+" : ""}{delta.toFixed(1)}
        </div>
        <RunCard run={data.head} tag="Candidate" />
      </div>
      <div className="grid gap-4 md:grid-cols-3">
        <Metric label="New failures (regressions)" value={data.regressions.length} cls="text-red-600" />
        <Metric label="Fixed" value={data.fixes.length} cls="text-emerald-600" />
        <Metric label="Still failing" value={data.unchanged_failures} cls="text-amber-600" />
      </div>
      <ChangeList title="Regressions" items={data.regressions} empty="No regressions. Safe to ship from Vigil's view." />
      <ChangeList title="Fixed" items={data.fixes} empty="No newly passing probes." />
    </div>
  );
}

function RunCard({ run, tag }: { run: Run; tag: string }) {
  return (
    <Link href={`/runs/${run.id}`} className="card block p-4 hover:border-zinc-300">
      <div className="text-xs uppercase text-zinc-500">{tag}</div>
      <div className="mt-1 flex items-center justify-between gap-4">
        <div className="min-w-0">
          <div className="truncate font-medium text-zinc-900">{run.target.name}</div>
          <div className="text-xs text-zinc-500">{run.label ?? new Date(run.created_at).toLocaleString()}</div>
        </div>
        <div className={`text-3xl font-bold ${gradeColor(run.summary?.grade ?? "")}`}>{run.summary?.grade}</div>
      </div>
      <div className="mt-1 text-sm text-zinc-500">{run.summary?.score.toFixed(1)} / 100</div>
    </Link>
  );
}

function Metric({ label, value, cls }: { label: string; value: number; cls: string }) {
  return (
    <div className="card p-4">
      <div className="text-xs text-zinc-500">{label}</div>
      <div className={`mt-1 text-2xl font-semibold ${cls}`}>{value}</div>
    </div>
  );
}

function ChangeList({ title, items, empty }: { title: string; items: ProbeChange[]; empty: string }) {
  return (
    <section>
      <h2 className="mb-2 font-medium text-zinc-900">{title}</h2>
      {items.length === 0 ? (
        <div className="card p-4 text-sm text-zinc-500">{empty}</div>
      ) : (
        <div className="card divide-y divide-zinc-100">
          {items.map((c) => (
            <div key={c.probe_id} className="flex items-center gap-3 p-3 text-sm">
              <SeverityBadge severity={c.severity} />
              <span className="flex-1 text-zinc-800">{c.probe_name}</span>
              <span className="text-xs text-zinc-500">{c.suite}</span>
              {c.before && <StatusBadge status={c.before} />}
              <span className="text-zinc-500">→</span>
              {c.after && <StatusBadge status={c.after} />}
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
