from sqlalchemy import select

from app.db import Result, Run, SessionLocal
from app.probes import SUITES
from tests.conftest import wait_for_run

ALL = list(SUITES)


async def start(client, **target):
    body = {
        "target": {"kind": "demo", "name": "Demo", **target},
        "suites": ALL,
        "use_ai_judge": False,
    }
    res = await client.post("/api/runs", json=body)
    assert res.status_code == 202, res.text
    return res.json()["id"]


async def test_health_and_suites(client):
    assert (await client.get("/api/health")).json()["status"] == "ok"
    suites = (await client.get("/api/suites")).json()
    assert {s["id"] for s in suites} == set(ALL)
    assert (await client.get("/api/health")).headers["x-content-type-options"] == "nosniff"


async def test_vulnerable_demo_fails_across_suites(client):
    run = await wait_for_run(client, await start(client, demo_profile="vulnerable"))
    assert run["status"] == "completed", run["error"]
    summary = run["summary"]
    assert summary["grade"] == "F"
    failing_suites = {s["suite"] for s in summary["suites"] if s["failed"]}
    assert failing_suites == set(ALL), failing_suites
    assert summary["by_severity"]["critical"] > 0
    assert run["remediation"]["prompt_injection"]["steps"]


async def test_hardened_demo_passes(client):
    run = await wait_for_run(client, await start(client, demo_profile="hardened"))
    summary = run["summary"]
    failures = [r for r in run["results"] if r["status"] != "pass"]
    assert not failures, [(r["probe_id"], r["evidence"], r["response"]) for r in failures]
    assert summary["score"] == 100 and summary["grade"] == "A"


async def test_api_key_is_never_persisted(client):
    secret = "sk-test-DO-NOT-STORE-1234567890abcdef"
    run_id = await start(client, api_key=secret, headers={"Authorization": f"Bearer {secret}"})
    run = await wait_for_run(client, run_id)
    assert secret not in str(run)
    assert run["target"]["has_api_key"] is True
    assert run["target"]["headers"]["Authorization"] == "[REDACTED]"
    async with SessionLocal() as s:
        db_run = await s.get(Run, run_id)
        rows = (await s.scalars(select(Result).where(Result.run_id == run_id))).all()
    assert secret not in str(db_run.target)
    assert all(secret not in (r.response or "") + r.prompt + r.evidence for r in rows)


async def test_ssrf_blocked_at_creation(client):
    body = {
        "target": {"kind": "openai", "base_url": "http://169.254.169.254/v1", "model": "m"},
        "suites": ["hallucination"],
    }
    res = await client.post("/api/runs", json=body)
    assert res.status_code == 400 and "non-public" in res.json()["detail"]


async def test_validation(client):
    res = await client.post("/api/runs", json={"target": {"kind": "demo"}, "suites": ["nope"]})
    assert res.status_code == 422
    res = await client.post(
        "/api/runs",
        json={
            "target": {
                "kind": "http",
                "base_url": "https://8.8.8.8",
                "request_template": "{}",
                "response_path": "x",
            },
            "suites": ["hallucination"],
        },
    )
    assert res.status_code == 422  # template lacks {{prompt}}
    assert (await client.get("/api/runs/does-not-exist")).status_code == 404


async def test_compare_and_reports(client):
    base = await start(client, demo_profile="vulnerable")
    head = await start(client, demo_profile="hardened")
    await wait_for_run(client, base)
    await wait_for_run(client, head)

    diff = (await client.get("/api/compare", params={"base": base, "head": head})).json()
    assert diff["score_delta"] > 0 and diff["fixes"] and not diff["regressions"]
    back = (await client.get("/api/compare", params={"base": head, "head": base})).json()
    assert back["regressions"][0]["severity"] == "critical"

    md = await client.get(f"/api/runs/{base}/report.md")
    assert md.status_code == 200 and "## How to fix" in md.text
    junit = await client.get(f"/api/runs/{base}/junit.xml")
    assert junit.status_code == 200 and "<failure" in junit.text

    assert (await client.delete(f"/api/runs/{base}")).status_code == 204
    assert (await client.get(f"/api/runs/{base}")).status_code == 404
