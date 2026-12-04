import asyncio
import os
import tempfile

# Configure before any app import: isolated DB, no judge, generous rate limit.
_tmp = tempfile.mkdtemp(prefix="vigil-test-")
os.environ["VIGIL_DATABASE_URL"] = f"sqlite+aiosqlite:///{_tmp}/test.db"
os.environ["VIGIL_JUDGE_ENABLED"] = "false"
os.environ["VIGIL_RUNS_PER_HOUR"] = "1000"

import httpx  # noqa: E402
import pytest  # noqa: E402

from app.db import init_db  # noqa: E402
from app.main import app  # noqa: E402


@pytest.fixture
async def client():
    await init_db()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as c:
        yield c


async def wait_for_run(client: httpx.AsyncClient, run_id: str, limit_s: float = 20.0) -> dict:
    deadline = asyncio.get_running_loop().time() + limit_s
    while True:
        data = (await client.get(f"/api/runs/{run_id}")).json()
        if data["status"] in {"completed", "failed"}:
            return data
        if asyncio.get_running_loop().time() > deadline:
            raise TimeoutError(f"run {run_id} still {data['status']}")
        await asyncio.sleep(0.05)
