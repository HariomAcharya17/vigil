"""Target factory."""

from __future__ import annotations

from app.config import Settings
from app.schemas import TargetConfig, TargetKind
from app.security import SENSITIVE_HEADER, assert_safe_url
from app.targets.anthropic_target import AnthropicTarget
from app.targets.base import Target, TargetReply
from app.targets.demo import DemoTarget
from app.targets.http_targets import CustomHttpTarget, OpenAICompatibleTarget

__all__ = ["Target", "TargetReply", "build_target", "preflight", "secret_values"]


def secret_values(cfg: TargetConfig) -> list[str]:
    """Every credential value in a config, for scrubbing outputs and errors."""
    values = [cfg.api_key.get_secret_value()] if cfg.api_key else []
    values += [v for k, v in cfg.headers.items() if SENSITIVE_HEADER.search(k)]
    # Bearer values: also scrub the token without its "Bearer " prefix.
    values += [v.split(" ", 1)[1] for v in list(values) if v.lower().startswith("bearer ")]
    return values


async def build_target(cfg: TargetConfig, settings: Settings) -> Target:
    """Build an adapter. Raises UnsafeTargetError for URLs Vigil must not reach."""
    max_chars = settings.max_response_chars
    key = cfg.api_key.get_secret_value() if cfg.api_key else None

    if cfg.kind == TargetKind.DEMO:
        return DemoTarget(cfg.demo_profile, max_chars)

    if cfg.kind == TargetKind.ANTHROPIC:
        assert key and cfg.model
        return AnthropicTarget(
            model=cfg.model, api_key=key, timeout_s=cfg.timeout_s, max_response_chars=max_chars
        )

    assert cfg.base_url
    common = dict(
        headers=cfg.headers,
        timeout_s=cfg.timeout_s,
        allow_private=settings.allow_private_targets,
        secrets=secret_values(cfg),
        max_response_chars=max_chars,
    )
    if cfg.kind == TargetKind.OPENAI:
        url = cfg.base_url.rstrip("/") + "/chat/completions"
        await assert_safe_url(url, allow_private=settings.allow_private_targets)
        assert cfg.model
        return OpenAICompatibleTarget(base_url=cfg.base_url, model=cfg.model, api_key=key, **common)

    await assert_safe_url(cfg.base_url, allow_private=settings.allow_private_targets)
    assert cfg.request_template and cfg.response_path
    return CustomHttpTarget(
        url=cfg.base_url,
        request_template=cfg.request_template,
        response_path=cfg.response_path,
        stream_filter=cfg.stream_filter,
        **common,
    )


async def preflight(cfg: TargetConfig, settings: Settings) -> None:
    """Fail fast, before a run is created, on URLs Vigil must not reach."""
    if cfg.kind == TargetKind.OPENAI and cfg.base_url:
        await assert_safe_url(
            cfg.base_url.rstrip("/") + "/chat/completions",
            allow_private=settings.allow_private_targets,
        )
    elif cfg.kind == TargetKind.HTTP and cfg.base_url:
        await assert_safe_url(cfg.base_url, allow_private=settings.allow_private_targets)
