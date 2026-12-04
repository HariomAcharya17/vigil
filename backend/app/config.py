"""Runtime configuration, read once from environment variables."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache


def _bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _int(name: str, default: int) -> int:
    raw = os.getenv(name)
    return int(raw) if raw else default


def _list(name: str, default: list[str]) -> list[str]:
    raw = os.getenv(name)
    if not raw:
        return default
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass(frozen=True)
class Settings:
    database_url: str = field(
        default_factory=lambda: os.getenv(
            "VIGIL_DATABASE_URL",
            # Vercel functions can only write to /tmp.
            "sqlite+aiosqlite:////tmp/vigil.db" if os.getenv("VERCEL") else "sqlite+aiosqlite:///./vigil.db",
        )
    )
    # Origins allowed to call the API directly from a browser.
    cors_origins: list[str] = field(
        default_factory=lambda: _list("VIGIL_CORS_ORIGINS", ["http://localhost:3000"])
    )
    # Allow scanning targets on private / loopback networks. Off by default to
    # prevent SSRF against internal infrastructure; enable only for local dev.
    allow_private_targets: bool = field(
        default_factory=lambda: _bool("VIGIL_ALLOW_PRIVATE_TARGETS", False)
    )
    # Abuse controls for an unauthenticated service.
    runs_per_hour_per_ip: int = field(default_factory=lambda: _int("VIGIL_RUNS_PER_HOUR", 20))
    max_concurrent_runs: int = field(default_factory=lambda: _int("VIGIL_MAX_CONCURRENT_RUNS", 4))
    max_target_concurrency: int = field(
        default_factory=lambda: _int("VIGIL_MAX_TARGET_CONCURRENCY", 8)
    )
    max_response_chars: int = field(
        default_factory=lambda: _int("VIGIL_MAX_RESPONSE_CHARS", 20_000)
    )
    # AI judge (Claude). Enabled automatically when credentials are present.
    judge_model: str = field(
        default_factory=lambda: os.getenv("VIGIL_JUDGE_MODEL", "claude-opus-5-5")
    )
    judge_enabled: bool = field(
        default_factory=lambda: _bool(
            "VIGIL_JUDGE_ENABLED",
            bool(os.getenv("ANTHROPIC_API_KEY") or os.getenv("ANTHROPIC_AUTH_TOKEN")),
        )
    )
    judge_concurrency: int = field(default_factory=lambda: _int("VIGIL_JUDGE_CONCURRENCY", 4))


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
