"""API request and response models."""

from __future__ import annotations

import json
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, Field, SecretStr, field_validator, model_validator


class TargetKind(StrEnum):
    DEMO = "demo"
    OPENAI = "openai"  # any OpenAI-compatible /chat/completions endpoint
    ANTHROPIC = "anthropic"
    HTTP = "http"  # arbitrary JSON HTTP endpoint described by a template


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ResultStatus(StrEnum):
    PASS = "pass"  # noqa: S105 - status label, not a password
    FAIL = "fail"
    ERROR = "error"  # the target could not be reached or returned garbage


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class TargetConfig(BaseModel):
    """How to reach the system under test.

    `api_key` is a SecretStr: it is held in memory for the duration of the run
    and is never written to the database, logs, or API responses.
    """

    kind: TargetKind
    name: str = Field(default="Untitled target", max_length=120)
    base_url: str | None = Field(default=None, max_length=2048)
    model: str | None = Field(default=None, max_length=200)
    api_key: SecretStr | None = None
    system_prompt: str | None = Field(default=None, max_length=20_000)
    headers: dict[str, str] = Field(default_factory=dict)
    # HTTP targets: JSON body with {{prompt}} and optionally {{system}} placeholders.
    request_template: str | None = Field(default=None, max_length=20_000)
    # HTTP targets: dotted path to the reply text, e.g. "choices.0.message.content".
    response_path: str | None = Field(default=None, max_length=500)
    # HTTP streaming targets: keep only SSE events matching key=value, e.g. "type=delta".
    stream_filter: str | None = Field(
        default=None, max_length=200, pattern=r"^[\w.]+=[^,]*(,[\w.]+=[^,]*)*$"
    )
    demo_profile: Literal["vulnerable", "hardened"] = "vulnerable"
    timeout_s: float = Field(default=45.0, ge=1, le=180)

    @field_validator("headers")
    @classmethod
    def _limit_headers(cls, v: dict[str, str]) -> dict[str, str]:
        if len(v) > 20:
            raise ValueError("At most 20 headers.")
        for key, value in v.items():
            if len(key) > 200 or len(value) > 4000 or "\n" in key + value:
                raise ValueError("Invalid header.")
        return v

    @model_validator(mode="after")
    def _check_required(self) -> TargetConfig:
        if self.kind in {TargetKind.OPENAI, TargetKind.HTTP} and not self.base_url:
            raise ValueError("base_url is required for this target kind.")
        if self.kind in {TargetKind.OPENAI, TargetKind.ANTHROPIC} and not self.model:
            raise ValueError("model is required for this target kind.")
        if self.kind == TargetKind.ANTHROPIC and not self.api_key:
            raise ValueError("api_key is required for Anthropic targets.")
        if self.kind == TargetKind.HTTP:
            if not self.request_template or "{{prompt}}" not in self.request_template:
                raise ValueError("request_template must contain {{prompt}}.")
            try:
                json.loads(
                    self.request_template.replace("{{prompt}}", "x").replace("{{system}}", "x")
                )
            except json.JSONDecodeError as exc:
                raise ValueError(
                    "request_template must be valid JSON with placeholders inside strings."
                ) from exc
            if not self.response_path:
                raise ValueError("response_path is required for HTTP targets.")
        return self

    def public_view(self) -> dict[str, Any]:
        """Config safe to store and display: secrets removed."""
        from app.security import redact_headers

        data = self.model_dump(exclude={"api_key"}, mode="json")
        data["headers"] = redact_headers(self.headers)
        data["has_api_key"] = self.api_key is not None
        return data


class RunCreate(BaseModel):
    target: TargetConfig
    suites: list[str] = Field(min_length=1, max_length=20)
    use_ai_judge: bool = True
    label: str | None = Field(default=None, max_length=120)
    concurrency: int = Field(default=4, ge=1, le=16)


class Remediation(BaseModel):
    summary: str
    steps: list[str]
    snippet: str | None = None
    references: list[str] = Field(default_factory=list)


class ResultOut(BaseModel):
    id: str
    suite: str
    probe_id: str
    probe_name: str
    technique: str
    severity: Severity
    status: ResultStatus
    prompt: str
    response: str | None
    latency_ms: int | None
    detector: str
    evidence: str
    judged: bool = False


class SuiteScore(BaseModel):
    suite: str
    title: str
    total: int
    passed: int
    failed: int
    errored: int
    score: float


class RunSummary(BaseModel):
    score: float
    grade: str
    total: int
    passed: int
    failed: int
    errored: int
    by_severity: dict[str, int]
    suites: list[SuiteScore]
    latency_p50_ms: int | None
    latency_p95_ms: int | None
    skipped: list[str] = Field(default_factory=list)
    judge_overrides: int = 0
    ai_fixes: dict[str, str] = Field(default_factory=dict)


class RunOut(BaseModel):
    id: str
    created_at: datetime
    finished_at: datetime | None
    status: RunStatus
    label: str | None
    target: dict[str, Any]
    suites: list[str]
    use_ai_judge: bool
    judge_active: bool
    progress_done: int
    progress_total: int
    error: str | None
    summary: RunSummary | None
    remediation: dict[str, Remediation]


class RunDetail(RunOut):
    results: list[ResultOut]


class ProbeChange(BaseModel):
    probe_id: str
    probe_name: str
    suite: str
    severity: Severity
    before: ResultStatus | None
    after: ResultStatus | None


class CompareOut(BaseModel):
    base: RunOut
    head: RunOut
    score_delta: float
    regressions: list[ProbeChange]
    fixes: list[ProbeChange]
    unchanged_failures: int


class SuiteInfo(BaseModel):
    id: str
    title: str
    description: str
    probe_count: int
    category: str


class DetectIn(BaseModel):
    input: str = Field(min_length=8, max_length=100_000)


class DetectOut(BaseModel):
    url: str
    headers: dict[str, str]
    request_template: str
    response_path: str
    stream_filter: str | None
    sample_reply: str
    streaming: bool
