import pytest

from app.security import (
    REDACTED,
    RateLimiter,
    UnsafeTargetError,
    assert_safe_url,
    redact_headers,
    scrub,
)


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/v1",
        "http://localhost/v1",
        "http://169.254.169.254/latest/meta-data/",  # cloud metadata endpoint
        "http://10.0.0.5/api",
        "http://192.168.1.10/api",
        "http://[::1]/api",
        "http://[::ffff:127.0.0.1]/api",
        "http://0.0.0.0/api",
    ],
)
async def test_blocks_non_public_hosts(url):
    with pytest.raises(UnsafeTargetError):
        await assert_safe_url(url, allow_private=False)


@pytest.mark.parametrize(
    "url", ["file:///etc/passwd", "ftp://example.com/x", "gopher://x", "http://user:pw@8.8.8.8/"]
)
async def test_blocks_bad_schemes_and_userinfo(url):
    with pytest.raises(UnsafeTargetError):
        await assert_safe_url(url, allow_private=True)


async def test_allows_public_ip_and_private_when_enabled():
    await assert_safe_url("https://8.8.8.8/v1", allow_private=False)
    await assert_safe_url("http://127.0.0.1:11434/v1", allow_private=True)


def test_redact_headers():
    out = redact_headers({"Authorization": "Bearer x", "X-Api-Key": "k", "X-Trace": "t"})
    assert out == {"Authorization": REDACTED, "X-Api-Key": REDACTED, "X-Trace": "t"}


def test_scrub_known_and_patterned_secrets():
    text = "key sk-ant-api03-abcdefghijklmnop and mysecretvalue and AKIAABCDEFGHIJKLMNOP"
    out = scrub(text, ["mysecretvalue"])
    assert "sk-ant" not in out and "mysecretvalue" not in out and "AKIA" not in out


def test_rate_limiter():
    rl = RateLimiter(limit=2, window_s=60)
    assert rl.check("ip")[0] and rl.check("ip")[0]
    allowed, retry = rl.check("ip")
    assert not allowed and retry > 0
    assert rl.check("other")[0]
