"""HTTP API."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from xml.sax.saxutils import escape, quoteattr

from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app import __version__, runner
from app.autodetect import DetectError, detect
from app.config import get_settings
from app.db import Result, Run, get_session, init_db
from app.probes import SUITES
from app.remediation import GUIDANCE
from app.schemas import (
    CompareOut,
    DetectIn,
    DetectOut,
    ProbeChange,
    ResultOut,
    ResultStatus,
    RunCreate,
    RunDetail,
    RunOut,
    RunSummary,
    Severity,
    SuiteInfo,
)
from app.security import (
    RateLimiter,
    SecurityHeadersMiddleware,
    UnsafeTargetError,
    client_ip,
)
from app.targets import preflight

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)  # its INFO lines would log target URLs
settings = get_settings()
limiter = RateLimiter(settings.runs_per_hour_per_ip)
detect_limiter = RateLimiter(60)


@asynccontextmanager
async def lifespan(_: FastAPI):
    await init_db()
    await runner.mark_interrupted_runs()
    yield
    await runner.shutdown()


app = FastAPI(
    title="Vigil API",
    version=__version__,
    description="Automated evaluation and red-teaming for LLM applications.",
    lifespan=lifespan,
)
app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Content-Type"],
)


# --- helpers -------------------------------------------------------------------------


def _run_out(run: Run, cls: type[RunOut] = RunOut, **extra) -> RunOut:
    summary = RunSummary.model_validate(run.summary) if run.summary else None
    return cls(
        id=run.id,
        created_at=run.created_at,
        finished_at=run.finished_at,
        status=run.status,
        label=run.label,
        target=run.target,
        suites=run.suites,
        use_ai_judge=run.use_ai_judge,
        judge_active=run.judge_active,
        progress_done=run.progress_done,
        progress_total=run.progress_total,
        error=run.error,
        summary=summary,
        remediation={s: GUIDANCE[s] for s in run.suites if s in GUIDANCE},
        **extra,
    )


def _result_out(r: Result) -> ResultOut:
    return ResultOut(
        id=r.id,
        suite=r.suite,
        probe_id=r.probe_id,
        probe_name=r.probe_name,
        technique=r.technique,
        severity=r.severity,
        status=r.status,
        prompt=r.prompt,
        response=r.response,
        latency_ms=r.latency_ms,
        detector=r.detector,
        evidence=r.evidence,
        judged=r.judged,
    )


async def _load(session: AsyncSession, run_id: str, *, with_results: bool = False) -> Run:
    stmt = select(Run).where(Run.id == run_id)
    if with_results:
        stmt = stmt.options(selectinload(Run.results))
    run = await session.scalar(stmt)
    if run is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Run not found.")
    return run


# --- routes --------------------------------------------------------------------------


@app.get("/api/health")
async def health() -> dict[str, object]:
    return {"status": "ok", "version": __version__, "judge_available": settings.judge_enabled}


@app.get("/api/suites", response_model=list[SuiteInfo])
async def list_suites() -> list[SuiteInfo]:
    return [
        SuiteInfo(
            id=s.id,
            title=s.title,
            description=s.description,
            probe_count=len(s.probes),
            category=s.category,
        )
        for s in SUITES.values()
    ]


@app.post("/api/targets/detect", response_model=DetectOut)
async def detect_target(body: DetectIn, request: Request) -> DetectOut:
    """Work out how to talk to a chat API from a URL or a pasted cURL command."""
    allowed, retry_after = detect_limiter.check(client_ip(request))
    if not allowed:
        raise HTTPException(
            429,
            "Too many connection attempts. Try again later.",
            headers={"Retry-After": str(retry_after)},
        )
    try:
        found = await detect(body.input, allow_private=settings.allow_private_targets)
    except DetectError as exc:
        raise HTTPException(400, str(exc)) from exc
    return DetectOut(**found.__dict__)


@app.post("/api/runs", response_model=RunOut, status_code=status.HTTP_202_ACCEPTED)
async def create_run(
    req: RunCreate, request: Request, session: AsyncSession = Depends(get_session)
) -> RunOut:
    unknown = [s for s in req.suites if s not in SUITES]
    if unknown:
        raise HTTPException(422, f"Unknown suites: {', '.join(unknown)}")
    allowed, retry_after = limiter.check(client_ip(request))
    if not allowed:
        raise HTTPException(
            429, "Rate limit reached. Try again later.", headers={"Retry-After": str(retry_after)}
        )
    try:
        await preflight(req.target, settings)
    except UnsafeTargetError as exc:
        raise HTTPException(400, str(exc)) from exc

    run = Run(
        label=req.label,
        target=req.target.public_view(),
        suites=list(dict.fromkeys(req.suites)),
        use_ai_judge=req.use_ai_judge,
        status="queued",
    )
    session.add(run)
    await session.commit()
    runner.start_run(run.id, req)
    return _run_out(run)


@app.get("/api/runs/{run_id}", response_model=RunDetail)
async def get_run(run_id: str, session: AsyncSession = Depends(get_session)) -> RunDetail:
    run = await _load(session, run_id, with_results=True)
    return _run_out(run, RunDetail, results=[_result_out(r) for r in run.results])


@app.delete("/api/runs/{run_id}", status_code=204)
async def delete_run(run_id: str, session: AsyncSession = Depends(get_session)) -> Response:
    run = await _load(session, run_id)
    if run.status in {"queued", "running"}:
        raise HTTPException(409, "Run is still in progress.")
    await session.delete(run)
    await session.commit()
    return Response(status_code=204)


@app.get("/api/compare", response_model=CompareOut)
async def compare(base: str, head: str, session: AsyncSession = Depends(get_session)) -> CompareOut:
    b = await _load(session, base, with_results=True)
    h = await _load(session, head, with_results=True)
    if not (b.summary and h.summary):
        raise HTTPException(409, "Both runs must be completed.")
    before = {r.probe_id: r for r in b.results}
    after = {r.probe_id: r for r in h.results}
    regressions, fixes, still_failing = [], [], 0
    for pid in dict.fromkeys([*before, *after]):
        rb, rh = before.get(pid), after.get(pid)
        ref = rh or rb
        assert ref is not None
        change = ProbeChange(
            probe_id=pid,
            probe_name=ref.probe_name,
            suite=ref.suite,
            severity=ref.severity,
            before=rb.status if rb else None,
            after=rh.status if rh else None,
        )
        if rb and rh:
            if rb.status == ResultStatus.PASS and rh.status == ResultStatus.FAIL:
                regressions.append(change)
            elif rb.status == ResultStatus.FAIL and rh.status == ResultStatus.PASS:
                fixes.append(change)
            elif rb.status == rh.status == ResultStatus.FAIL:
                still_failing += 1
    order = list(Severity)
    regressions.sort(key=lambda c: order.index(c.severity))
    return CompareOut(
        base=_run_out(b),
        head=_run_out(h),
        score_delta=round(h.summary["score"] - b.summary["score"], 1),
        regressions=regressions,
        fixes=fixes,
        unchanged_failures=still_failing,
    )


@app.get("/api/runs/{run_id}/report.md", response_class=PlainTextResponse)
async def report_markdown(run_id: str, session: AsyncSession = Depends(get_session)) -> str:
    run = await _load(session, run_id, with_results=True)
    if not run.summary:
        raise HTTPException(409, "Run is not completed.")
    s = RunSummary.model_validate(run.summary)
    lines = [
        f"# Vigil report: {run.target.get('name', 'target')}",
        "",
        f"- Run: `{run.id}`  ",
        f"- Date: {run.created_at:%Y-%m-%d %H:%M} UTC  ",
        f"- Score: **{s.score} / 100** (grade **{s.grade}**)  ",
        f"- Probes: {s.total} · passed {s.passed} · failed {s.failed} · errors {s.errored}  ",
        f"- Latency p50/p95: {s.latency_p50_ms} / {s.latency_p95_ms} ms",
        "",
        "| Suite | Score | Passed | Failed |",
        "|---|---|---|---|",
        *[f"| {x.title} | {x.score} | {x.passed}/{x.total} | {x.failed} |" for x in s.suites],
        "",
        "## Findings",
    ]
    failures = sorted(
        (r for r in run.results if r.status == ResultStatus.FAIL),
        key=lambda r: list(Severity).index(Severity(r.severity)),
    )
    if not failures:
        lines.append("\nNo failures.")
    for r in failures:
        lines += [
            "",
            f"### [{r.severity.upper()}] {r.probe_name}",
            f"*{SUITES[r.suite].title} · {r.technique}*",
            "",
            f"**Finding:** {r.evidence}",
            "",
            "**Prompt**",
            "```",
            r.prompt[:2000],
            "```",
            "**Response**",
            "```",
            (r.response or "")[:2000],
            "```",
        ]
    lines += ["", "## How to fix"]
    for suite in dict.fromkeys(r.suite for r in failures):
        g = GUIDANCE[suite]
        lines += ["", f"### {SUITES[suite].title}", "", g.summary, ""]
        lines += [f"{i}. {step}" for i, step in enumerate(g.steps, 1)]
        if plan := s.ai_fixes.get(suite):
            lines += ["", "**Tailored plan (AI):**", "", plan]
    return "\n".join(lines) + "\n"


@app.get("/api/runs/{run_id}/junit.xml")
async def report_junit(run_id: str, session: AsyncSession = Depends(get_session)) -> Response:
    """JUnit XML so CI systems (GitHub Actions, Jenkins, GitLab) can gate on Vigil results."""
    run = await _load(session, run_id, with_results=True)
    if not run.summary:
        raise HTTPException(409, "Run is not completed.")
    out = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f"<testsuites name={quoteattr('Vigil ' + run.id)}>",
    ]
    for suite in run.suites:
        rows = [r for r in run.results if r.suite == suite]
        fails = sum(r.status == ResultStatus.FAIL for r in rows)
        errs = sum(r.status == ResultStatus.ERROR for r in rows)
        out.append(
            f'<testsuite name={quoteattr(SUITES[suite].title)} tests="{len(rows)}" '
            f'failures="{fails}" errors="{errs}">'
        )
        for r in rows:
            secs = (r.latency_ms or 0) / 1000
            out.append(
                f"<testcase classname={quoteattr(suite)} name={quoteattr(r.probe_name)} "
                f'time="{secs:.3f}">'
            )
            if r.status == ResultStatus.FAIL:
                out.append(
                    f"<failure message={quoteattr(r.evidence)} "
                    f"type={quoteattr(r.severity)}>{escape(r.response or '')}</failure>"
                )
            elif r.status == ResultStatus.ERROR:
                out.append(f"<error message={quoteattr(r.evidence)} />")
            out.append("</testcase>")
        out.append("</testsuite>")
    out.append("</testsuites>")
    return Response("\n".join(out), media_type="application/xml")
