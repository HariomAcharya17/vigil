// No accounts: run IDs are unguessable capabilities kept in this browser only.

export interface HistoryEntry {
  id: string;
  name: string;
  label: string | null;
  createdAt: string;
  score?: number;
  grade?: string;
}

const KEY = "vigil.history.v1";
const MAX = 100;

export function loadHistory(): HistoryEntry[] {
  if (typeof window === "undefined") return [];
  try {
    const parsed = JSON.parse(localStorage.getItem(KEY) ?? "[]");
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function save(entries: HistoryEntry[]) {
  localStorage.setItem(KEY, JSON.stringify(entries.slice(0, MAX)));
}

export function upsertHistory(entry: HistoryEntry) {
  const rest = loadHistory().filter((e) => e.id !== entry.id);
  const prev = loadHistory().find((e) => e.id === entry.id);
  save([{ ...prev, ...entry }, ...rest].sort((a, b) => b.createdAt.localeCompare(a.createdAt)));
}

export function removeHistory(id: string) {
  save(loadHistory().filter((e) => e.id !== id));
}
