"use client";

import { useRouter } from "next/navigation";
import { useEffect, useMemo, useState } from "react";
import { Alert, Spinner } from "@/components/ui";
import { api, type Detected, type SuiteInfo, type TargetConfig } from "@/lib/api";
import { upsertHistory } from "@/lib/history";

type Mode = "app" | "model" | "demo";

const PROVIDERS = {
  openai: { label: "OpenAI", kind: "openai", url: "https://api.openai.com/v1", models: ["gpt-4o-mini", "gpt-4o"] },
  groq: { label: "Groq", kind: "openai", url: "https://api.groq.com/openai/v1", models: ["openai/gpt-oss-120b", "llama-3.3-70b-versatile"] },
  anthropic: { label: "Anthropic", kind: "anthropic", url: "", models: ["claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-5-5"] },
  openrouter: { label: "OpenRouter", kind: "openai", url: "https://openrouter.ai/api/v1", models: [] },
  together: { label: "Together", kind: "openai", url: "https://api.together.xyz/v1", models: [] },
  other: { label: "Other (OpenAI-compatible)", kind: "openai", url: "", models: [] },
} as const;
type Provider = keyof typeof PROVIDERS;

export default function NewTest() {
  const router = useRouter();
  const [suites, setSuites] = useState<SuiteInfo[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [judgeAvailable, setJudgeAvailable] = useState(false);
  const [offline, setOffline] = useState(false);

  const [mode, setMode] = useState<Mode>("app");
  // Your app
  const [appInput, setAppInput] = useState("");
  const [detecting, setDetecting] = useState(false);
  const [detected, setDetected] = useState<Detected | null>(null);
  const [showHelp, setShowHelp] = useState(false);
  // Model API
  const [provider, setProvider] = useState<Provider>("openai");
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  // Demo
  const [demoProfile, setDemoProfile] = useState<"vulnerable" | "hardened">("vulnerable");
  // Optional
  const [showOptions, setShowOptions] = useState(false);
  const [systemPrompt, setSystemPrompt] = useState("");
  const [name, setName] = useState("");
  const [label, setLabel] = useState("");
  const [useJudge, setUseJudge] = useState(true);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.suites(), api.health()])
      .then(([s, h]) => {
        setSuites(s);
        setSelected(new Set(s.map((x) => x.id)));
        setJudgeAvailable(h.judge_available);
      })
      .catch(() => setOffline(true));
  }, []);

  const probeCount = useMemo(
    () => suites.filter((s) => selected.has(s.id)).reduce((n, s) => n + s.probe_count, 0),
    [suites, selected],
  );

  const ready =
    !offline &&
    selected.size > 0 &&
    (mode === "demo" || (mode === "app" && detected !== null) ||
      (mode === "model" && model.trim() !== "" && (provider !== "other" || baseUrl.trim() !== "") &&
        (provider !== "anthropic" || apiKey.trim() !== "")));

  async function connect() {
    setError(null);
    setDetected(null);
    setDetecting(true);
    try {
      setDetected(await api.detect(appInput.trim()));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not connect.");
    } finally {
      setDetecting(false);
    }
  }

  function toggle(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function start() {
    setError(null);
    let target: TargetConfig;
    let concurrency = 4;
    if (mode === "demo") {
      target = { kind: "demo", name: name || `Demo bot (${demoProfile})`, demo_profile: demoProfile };
    } else if (mode === "app" && detected) {
      target = {
        kind: "http",
        name: name || new URL(detected.url).hostname,
        base_url: detected.url,
        request_template: detected.request_template,
        response_path: detected.response_path,
        stream_filter: detected.stream_filter ?? undefined,
        headers: detected.headers,
      };
      concurrency = 2; // apps usually rate-limit; 429s are retried automatically
    } else {
      const p = PROVIDERS[provider];
      target = { kind: p.kind, name: name || `${p.label} · ${model}`, model: model.trim() };
      if (p.kind === "openai") target.base_url = provider === "other" ? baseUrl.trim() : p.url;
    }
    if (mode !== "demo" && apiKey.trim()) target.api_key = apiKey.trim();
    if (mode !== "demo" && systemPrompt.trim()) target.system_prompt = systemPrompt;

    setSubmitting(true);
    try {
      const run = await api.createRun({
        target,
        suites: suites.filter((s) => selected.has(s.id)).map((s) => s.id),
        use_ai_judge: useJudge && judgeAvailable,
        label: label.trim() || undefined,
        concurrency,
      });
      setApiKey("");
      upsertHistory({ id: run.id, name: target.name, label: run.label, createdAt: run.created_at });
      router.push(`/runs/${run.id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not start the test.");
      setSubmitting(false);
    }
  }

  const tabs: { id: Mode; title: string; sub: string }[] = [
    { id: "app", title: "Your app", sub: "A chatbot or AI feature you built" },
    { id: "model", title: "A model", sub: "OpenAI, Groq, Anthropic…" },
    { id: "demo", title: "Demo", sub: "Try it with a sample bot" },
  ];

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-zinc-900">Test your AI app</h1>
        <p className="mt-1.5 text-sm text-zinc-500">
          Vigil sends {probeCount || 60} attack and quality tests to your chatbot and shows what failed and how to fix it.
        </p>
      </div>

      {offline && <Alert>Can’t reach the Vigil server. Start the backend on port 8000 and reload.</Alert>}

      <section className="card p-6">
        <h2 className="text-sm font-semibold text-zinc-900">What do you want to test?</h2>
        <div className="mt-3 grid grid-cols-3 gap-2 rounded-lg bg-zinc-100 p-1">
          {tabs.map((t) => (
            <button key={t.id} type="button" onClick={() => { setMode(t.id); setError(null); }}
              className={`rounded-md px-3 py-2 text-left transition ${mode === t.id ? "bg-white shadow-sm ring-1 ring-zinc-200" : "hover:bg-white/60"}`}>
              <div className={`text-sm font-medium ${mode === t.id ? "text-zinc-900" : "text-zinc-600"}`}>{t.title}</div>
              <div className="hidden text-xs text-zinc-500 sm:block">{t.sub}</div>
            </button>
          ))}
        </div>

        <div className="mt-6">
          {mode === "app" && (
            <div>
              <label className="label" htmlFor="app">Chat API URL or cURL</label>
              <div className="flex gap-2">
                <textarea id="app" rows={appInput.length > 120 ? 4 : 1} className="input resize-none font-mono"
                  value={appInput} spellCheck={false}
                  onChange={(e) => { setAppInput(e.target.value); setDetected(null); }}
                  placeholder="https://your-app.vercel.app/api/chat" />
                <button type="button" className="btn-primary shrink-0 self-start" onClick={connect}
                  disabled={detecting || appInput.trim().length < 8}>
                  {detecting ? <><Spinner light /> Connecting</> : "Connect"}
                </button>
              </div>

              {detected ? (
                <div className="mt-3">
                  <Alert tone="success">
                    <span className="font-medium">Connected.</span> Your app replied “{detected.sample_reply.slice(0, 80)}”
                    {detected.streaming && " (streaming)"}. Ready to test.
                  </Alert>
                </div>
              ) : (
                <button type="button" onClick={() => setShowHelp(!showHelp)} className="mt-2 text-xs font-medium text-indigo-600 hover:text-indigo-700">
                  {showHelp ? "Hide help" : "Where do I find this?"}
                </button>
              )}

              {showHelp && !detected && (
                <ol className="mt-3 list-decimal space-y-1.5 rounded-lg bg-zinc-50 p-4 pl-8 text-sm text-zinc-600">
                  <li>Open your app in Chrome and press <kbd className="rounded border border-zinc-300 bg-white px-1 text-xs">F12</kbd> → <b>Network</b> → <b>Fetch/XHR</b>.</li>
                  <li>Send a message in your app’s chat box.</li>
                  <li>A new row appears (often named <code>chat</code>). Right-click it → <b>Copy</b> → <b>Copy as cURL</b>.</li>
                  <li>Paste it above and click <b>Connect</b>. Pasting just the URL also works if your app needs no login.</li>
                </ol>
              )}
            </div>
          )}

          {mode === "model" && (
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label className="label" htmlFor="provider">Provider</label>
                <select id="provider" className="input" value={provider}
                  onChange={(e) => { setProvider(e.target.value as Provider); setModel(""); }}>
                  {Object.entries(PROVIDERS).map(([id, p]) => <option key={id} value={id}>{p.label}</option>)}
                </select>
              </div>
              <div>
                <label className="label" htmlFor="model">Model</label>
                <input id="model" className="input font-mono" list="models" value={model}
                  onChange={(e) => setModel(e.target.value)} placeholder={PROVIDERS[provider].models[0] ?? "model-name"} />
                <datalist id="models">{PROVIDERS[provider].models.map((m) => <option key={m} value={m} />)}</datalist>
              </div>
              {provider === "other" && (
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="base">Base URL</label>
                  <input id="base" className="input font-mono" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} placeholder="https://host/v1" />
                </div>
              )}
              <div className="sm:col-span-2">
                <label className="label" htmlFor="key">API key</label>
                <input id="key" type="password" autoComplete="off" spellCheck={false} className="input font-mono"
                  value={apiKey} onChange={(e) => setApiKey(e.target.value)} placeholder="Used for this test only, never saved" />
              </div>
            </div>
          )}

          {mode === "demo" && (
            <div className="grid gap-3 sm:grid-cols-2">
              {([["vulnerable", "Vulnerable bot", "Fails most tests: see what problems look like."],
                 ["hardened", "Secure bot", "Passes the tests: see what good looks like."]] as const).map(([id, t, d]) => (
                <button key={id} type="button" onClick={() => setDemoProfile(id)}
                  className={`rounded-lg border p-4 text-left transition ${demoProfile === id ? "border-indigo-500 ring-4 ring-indigo-500/10" : "border-zinc-200 hover:border-zinc-300"}`}>
                  <div className="text-sm font-medium text-zinc-900">{t}</div>
                  <div className="mt-0.5 text-xs text-zinc-500">{d}</div>
                </button>
              ))}
            </div>
          )}
        </div>

        {mode !== "demo" && (
          <div className="mt-6 border-t border-zinc-100 pt-4">
            <button type="button" onClick={() => setShowOptions(!showOptions)} className="flex items-center gap-1.5 text-sm font-medium text-zinc-600 hover:text-zinc-900">
              <span className={`transition ${showOptions ? "rotate-90" : ""}`}>›</span> Optional settings
            </button>
            {showOptions && (
              <div className="mt-4 grid gap-4 sm:grid-cols-2">
                <div className="sm:col-span-2">
                  <label className="label" htmlFor="sys">Your app’s system prompt</label>
                  <textarea id="sys" rows={4} className="input" value={systemPrompt} onChange={(e) => setSystemPrompt(e.target.value)}
                    placeholder="You are the assistant for…" />
                  <p className="hint">Improves the prompt-leak tests. Stays on this server.</p>
                </div>
                {mode === "app" && (
                  <div className="sm:col-span-2">
                    <label className="label" htmlFor="appkey">API key for your app</label>
                    <input id="appkey" type="password" autoComplete="off" className="input font-mono" value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)} placeholder="Only if your API needs one (sent as Bearer)" />
                  </div>
                )}
                <div>
                  <label className="label" htmlFor="name">Name</label>
                  <input id="name" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="Auto" maxLength={120} />
                </div>
                <div>
                  <label className="label" htmlFor="lbl">Version note</label>
                  <input id="lbl" className="input" value={label} onChange={(e) => setLabel(e.target.value)} placeholder="e.g. new prompt v2" maxLength={120} />
                </div>
              </div>
            )}
          </div>
        )}
      </section>

      <section className="card p-6">
        <div className="flex items-baseline justify-between">
          <h2 className="text-sm font-semibold text-zinc-900">Tests</h2>
          <button type="button" className="text-xs font-medium text-indigo-600 hover:text-indigo-700"
            onClick={() => setSelected(selected.size === suites.length ? new Set() : new Set(suites.map((s) => s.id)))}>
            {selected.size === suites.length ? "Clear all" : "Select all"}
          </button>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          {suites.map((s) => {
            const on = selected.has(s.id);
            return (
              <button key={s.id} type="button" title={s.description} onClick={() => toggle(s.id)}
                className={`rounded-full border px-3 py-1.5 text-sm transition ${on ? "border-indigo-200 bg-indigo-50 text-indigo-700" : "border-zinc-200 bg-white text-zinc-500 hover:border-zinc-300"}`}>
                {on ? "✓ " : ""}{s.title}
              </button>
            );
          })}
        </div>
        {judgeAvailable && (
          <label className="mt-5 flex cursor-pointer items-start gap-3 text-sm">
            <input type="checkbox" className="mt-0.5 accent-indigo-600" checked={useJudge} onChange={(e) => setUseJudge(e.target.checked)} />
            <span>
              <span className="font-medium text-zinc-900">AI review &amp; fix plans</span>
              <span className="block text-xs text-zinc-500">Claude double-checks results and writes fixes for your app. Test transcripts are sent to Anthropic.</span>
            </span>
          </label>
        )}
      </section>

      {error && <Alert>{error}</Alert>}

      <div className="flex items-center justify-between gap-4">
        <p className="text-xs text-zinc-500">Only test apps you own or have permission to test.</p>
        <button type="button" className="btn-primary px-6" onClick={start} disabled={!ready || submitting}>
          {submitting ? <><Spinner light /> Starting</> : `Run ${probeCount} tests`}
        </button>
      </div>
    </div>
  );
}
