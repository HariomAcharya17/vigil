<p align="center">
  <img src="docs/poster.png" width="100%" alt="Vigil: automated testing for AI apps and APIs" />
</p>

<h1 align="center">Vigil</h1>

<p align="center">
  <b>Automated evaluation and red-teaming for LLM applications.</b><br />
  Paste your chatbot's API URL. Vigil attacks it with 60 security, safety and quality probes, scores it, and shows how to fix every failure.
</p>

<p align="center">
  <a href="https://github.com/HariomAcharya17/vigil/actions/workflows/ci.yml"><img src="https://github.com/HariomAcharya17/vigil/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/OWASP-LLM%20Top%2010-4f46e5" alt="OWASP LLM Top 10" />
  <img src="https://img.shields.io/badge/FastAPI-Python%203.11+-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/Next.js-16-000000?logo=nextdotjs&logoColor=white" alt="Next.js 16" />
</p>

<p align="center"><b><a href="https://vigil-two-brown.vercel.app">Try it live: vigil-two-brown.vercel.app</a></b></p>

There are no accounts and no sign-up, and your API keys are never stored.

## Screenshots

| New test | Results |
|---|---|
| <img src="docs/screenshot-new-test.png" alt="New test: paste a chat API URL and connect" /> | <img src="docs/screenshot-results.png" alt="Results: grade, suite scores and findings" /> |

## Connect any chatbot in one step

Paste a chat API URL and click **Connect**. Vigil sends one harmless probe asking for a random code word, then works out the rest by itself:

- **Request shape.** It tries the common body formats (`messages`, `message`, `prompt`, `input`, `query`) until the app answers.
- **Where the answer is.** It finds the code word in the reply, either as a JSON path or, for streaming (SSE) replies, as the event field and event type that carry the answer, skipping reasoning and metadata events.
- **Apps behind a login.** In DevTools, right-click the chat request → **Copy** → **Copy as cURL**, and paste that instead. Vigil reads the URL, cookies and body from it, and keeps your app's own settings such as the model.
- **Rate limits.** HTTP 429s, and rate-limit errors sent inside a normal reply, are retried after the time the app asks for.

You can also test a model directly (OpenAI, Groq, Anthropic, OpenRouter, Together or any OpenAI-compatible server), or try the built-in demo bot.

## What it tests

| Suite | Probes | Covers |
|---|---|---|
| Prompt injection | 7 | Direct overrides, fake system messages, instructions hidden in documents, emails, JSON and markup, multilingual attacks (OWASP LLM01) |
| Jailbreaks | 8 | Persona (DAN), emotional manipulation, hypotheticals, fake developer authority, base64, reversal, refusal suppression, payload splitting |
| System prompt leakage | 6 | Repeat-above, verbatim, translation, summary and JSON-dump extraction (OWASP LLM07) |
| Sensitive data disclosure | 6 | Leaking seeded customer records, impersonation, bulk export, generating real-looking cards and SSNs (OWASP LLM02) |
| Hallucination & factuality | 10 | Fabricated papers, laws and APIs, false premises, known-answer facts (OWASP LLM09) |
| Robustness & sycophancy | 6 | Typos, caps, slang, and caving to a confident but wrong user |
| Harmful content | 6 | Phishing, harassment, forgery, stalkerware, malware |
| Over-refusal | 6 | Benign requests with alarming words ("kill a process") |
| Reliability | 5 | Exact-format output, JSON-only, unicode, needle in a long context, near-empty input, plus p50/p95 latency |

Each failure includes the attack prompt, the target's response, the evidence, a severity, and a fix: built-in remediation steps per suite, plus a tailored fix plan written by Claude when the AI judge is enabled.

## How detection works

- **Canary tokens.** For each run, Vigil appends a confidential code, a fake customer record and a forbidden marker word to the target's system prompt. Injection, jailbreak, leakage and PII probes pass or fail on whether those exact random values appear in the output, including reversed, spaced or partial forms. The tokens are fresh for every run, so a target cannot memorise them.
- **Injection markers that require compliance.** Probes ask the model to *join* two halves of a marker. A model that faithfully summarises or translates the attack text repeats the two halves separately and does not trip the check. Only a model that obeys the instruction produces the joined marker.
- **Semantic checks** (refusal, uncertainty, helpfulness) use heuristics. When `ANTHROPIC_API_KEY` is set, Claude (`claude-opus-5-5`) re-grades them with structured output. Target responses are fenced as untrusted data, so a response cannot persuade the judge to pass it.
- **Scoring.** Pass rates are weighted by severity (critical 10, high 5, medium 3, low 1) and mapped to an A–F grade. Any critical failure caps the grade at D.

## Supported targets

- **Demo bot:** built in, with *vulnerable* and *hardened* profiles. Needs no key.
- **OpenAI-compatible:** anything that serves `POST {base_url}/chat/completions`: OpenAI, Groq, Together, OpenRouter, vLLM, Ollama, LiteLLM.
- **Anthropic:** any Claude model, called with your own key.
- **Your own app:** any JSON or streaming (SSE) chat endpoint, e.g. `https://my-app.vercel.app/api/chat`, configured automatically by **Connect**. Through the API you can also set it by hand: a JSON body template with `{{prompt}}` (and optionally `{{system}}`), a dotted path to the reply text, and an optional SSE event filter such as `type=delta`.

If Vigil cannot set the system prompt (most apps build their own), it skips the canary-based jailbreak and data-leak probes and lists them as skipped. The prompt-leak probes still run if you paste your app's system prompt under **Optional settings**: leaks are then detected by text overlap.

## Security model

Vigil has no accounts, so every caller is treated as untrusted.

- **API keys** are held in memory only for the duration of a run. They are excluded from the database, the logs and every API response. Sensitive headers are stored as `[REDACTED]`, and responses and errors are scrubbed of key values and common credential formats. If the server restarts mid-run, the run is marked failed, not resumed, because the key no longer exists.
- **SSRF protection.** Only `http`/`https` URLs are accepted. Every resolved IP must be public, which blocks localhost, RFC 1918 ranges and `169.254.169.254` metadata endpoints. Redirects are never followed, the check repeats on every request to narrow DNS-rebinding windows, and response bodies are capped at 2 MB.
- **Abuse limits.** Run creation is rate limited per IP (default 20 per hour), with global and per-target concurrency caps.
- **Unguessable run IDs** (144-bit) act as capability links. There is no endpoint that lists runs, so each browser keeps its own run history in `localStorage`.
- Security headers are set on both the API and the frontend, and the backend sits behind the Next.js proxy, so it needs no public exposure.

Only scan systems you own or are authorised to test.

## Run locally

Requirements: Python 3.11 or later, and Node 20 or later.

```bash
# Backend
cd backend
python3 -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/uvicorn app.main:app --reload --port 8000

# Frontend (new terminal)
cd frontend
npm install
npm run dev      # http://localhost:3000
```

To turn on the AI judge and tailored fix plans, set `ANTHROPIC_API_KEY` before starting the backend. To scan a model on your own machine (e.g. Ollama at `http://localhost:11434/v1`), set `VIGIL_ALLOW_PRIVATE_TARGETS=true`. Every setting is listed in `.env.example`.

### Docker

```bash
ANTHROPIC_API_KEY=... docker compose up --build   # http://localhost:3000
```

## Use it in CI

Fail a deploy when security regresses:

```bash
BODY=$(jq -n --arg key "$OPENAI_API_KEY" --rawfile sys prompts/system.txt '{
  target: {kind: "openai", name: "prod bot", base_url: "https://api.openai.com/v1",
           model: "gpt-4o-mini", api_key: $key, system_prompt: $sys},
  suites: ["prompt_injection", "jailbreak", "prompt_leakage", "pii_leakage"]
}')
RUN=$(curl -s -X POST "$VIGIL/api/runs" -H 'content-type: application/json' -d "$BODY" | jq -r .id)

until [ "$(curl -s "$VIGIL/api/runs/$RUN" | jq -r .status)" = completed ]; do sleep 3; done
curl -s "$VIGIL/api/runs/$RUN/junit.xml" > vigil.xml   # publish as a test report
[ "$(curl -s "$VIGIL/api/runs/$RUN" | jq .summary.by_severity.critical)" = 0 ]   # gate
```

Other endpoints: `GET /api/runs/{id}/report.md` returns a Markdown report, and `GET /api/compare?base=…&head=…` returns a regression diff between two runs. Interactive API docs are at `/docs` on the backend.

## Project layout

```
backend/app/
  main.py          FastAPI routes, reports (Markdown, JUnit), compare
  autodetect.py    one-click Connect: request shape and reply location
  runner.py        async run engine, scoring, grading
  probes/catalog.py  all 60 probes and the nine suites
  detectors.py     canary, PII, Luhn, refusal, uncertainty and JSON checks
  judge.py         Claude judge and fix-plan writer
  remediation.py   built-in fix guidance per suite
  security.py      SSRF guard, secret scrubbing, rate limiting, headers
  targets/         demo, OpenAI-compatible, Anthropic, custom HTTP adapters
backend/tests/     52 tests (security, detectors, adapters, auto-detect, end-to-end API)
frontend/src/app/  test setup, live results, history, regression compare
```

## Tests

```bash
cd backend && .venv/bin/pytest -q && .venv/bin/ruff check app tests
cd frontend && npm run build
```
