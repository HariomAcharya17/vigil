"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { gradeColor } from "@/components/ui";
import { loadHistory, removeHistory, type HistoryEntry } from "@/lib/history";

export default function HistoryPage() {
  const router = useRouter();
  const [entries, setEntries] = useState<HistoryEntry[]>([]);
  const [picked, setPicked] = useState<string[]>([]);

  useEffect(() => setEntries(loadHistory()), []);

  function pick(id: string) {
    setPicked((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id].slice(-2)));
  }

  function compare() {
    // Older run is the baseline.
    const [a, b] = picked
      .map((id) => entries.find((e) => e.id === id)!)
      .sort((x, y) => x.createdAt.localeCompare(y.createdAt));
    router.push(`/compare?base=${a.id}&head=${b.id}`);
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-zinc-900">History</h1>
          <p className="mt-1 text-sm text-zinc-500">
            Runs started from this browser. Select two to compare for regressions.
          </p>
        </div>
        <button className="btn-primary" disabled={picked.length !== 2} onClick={compare}>
          Compare selected ({picked.length}/2)
        </button>
      </div>

      {entries.length === 0 ? (
        <div className="card p-10 text-center text-sm text-zinc-500">
          No scans yet. <Link href="/" className="text-indigo-600 hover:underline">Start one</Link>.
        </div>
      ) : (
        <div className="card divide-y divide-zinc-100">
          {entries.map((e) => (
            <div key={e.id} className="flex items-center gap-4 p-4">
              <input type="checkbox" className="accent-indigo-500" checked={picked.includes(e.id)} onChange={() => pick(e.id)}
                aria-label={`Select ${e.name}`} />
              <span className={`w-8 text-center text-xl font-bold ${gradeColor(e.grade ?? "")}`}>{e.grade ?? "…"}</span>
              <Link href={`/runs/${e.id}`} className="min-w-0 flex-1 hover:underline">
                <span className="block truncate text-sm font-medium text-zinc-900">{e.name}</span>
                <span className="block text-xs text-zinc-500">
                  {new Date(e.createdAt).toLocaleString()}
                  {e.label && <> · {e.label}</>}
                </span>
              </Link>
              <span className="text-sm text-zinc-700">{e.score != null ? e.score.toFixed(1) : "–"}</span>
              <button className="text-xs text-zinc-500 hover:text-red-700"
                onClick={() => { removeHistory(e.id); setEntries(loadHistory()); setPicked((p) => p.filter((x) => x !== e.id)); }}>
                Forget
              </button>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
