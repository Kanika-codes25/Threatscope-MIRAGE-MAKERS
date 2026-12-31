
import socket

import pytest

from app.services.scanner import (
    make_finding,
    normalize_url,
    validate_public_host,
    assess_cookies,
)


# ----------------------------------
# 1. URL validation tests
# ----------------------------------

def test_normalize_valid_https_url():
    url = "https://example.com/"
    assert normalize_url(url) == url


def test_normalize_valid_http_url():
    url = "http://example.com"
    assert normalize_url(url) == url


def test_reject_unsupported_scheme():
    with pytest.raises(ValueError):
        normalize_url("ftp://example.com")


def test_reject_url_with_credentials():
    with pytest.raises(ValueError):
        normalize_url("https://user:password@example.com")


def test_reject_nonstandard_port():
    with pytest.raises(ValueError):
        normalize_url("https://example.com:8080")


# ----------------------------------
# 2. Public host validation tests
# ----------------------------------

def test_validate_public_host(monkeypatch):
    def mock_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "",
             ("8.8.8.8", 0))
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        mock_getaddrinfo
    )

    assert validate_public_host("example.com") is True


def test_reject_private_host(monkeypatch):
    def mock_getaddrinfo(host, port):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "",
             ("192.168.1.1", 0))
        ]

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        mock_getaddrinfo
    )

    assert validate_public_host("internal.example") is False


def test_reject_unresolvable_host(monkeypatch):
    def mock_getaddrinfo(host, port):
        raise socket.gaierror("Host not found")

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        mock_getaddrinfo
    )

    assert validate_public_host("invalid.example") is False


# ----------------------------------
# 3. Cookie assessment tests
# ----------------------------------

def test_cookie_with_all_security_attributes():
    cookies = [
        "session=abc; Secure; HttpOnly; SameSite=Lax"
    ]

    result = assess_cookies(cookies)

    assert len(result) == 1
    assert result[0]["secure"] is True
    assert result[0]["httponly"] is True
    assert result[0]["samesite"] == "Lax"
    assert result[0]["review_flags"] == []


def test_cookie_missing_security_attributes():
    cookies = ["session=abc"]

    result = assess_cookies(cookies)

    assert result[0]["secure"] is False
    assert result[0]["httponly"] is False
    assert result[0]["samesite"] is None

    assert set(result[0]["review_flags"]) == {
        "Secure",
        "HttpOnly",
        "SameSite",
    }


def test_cookie_attribute_case_insensitive():
    cookies = [
        "session=abc; secure; httponly; samesite=Strict"
    ]

    result = assess_cookies(cookies)

    assert result[0]["secure"] is True
    assert result[0]["httponly"] is True
    assert result[0]["samesite"] == "Strict"
    assert result[0]["review_flags"] == []


def test_empty_cookie_list():
    assert assess_cookies([]) == []


# ----------------------------------
# 4. Finding generation tests
# ----------------------------------

def test_make_finding_structure():
    finding = make_finding(
        rule_id="TS-001",
        check_name="https_availability",
        status="pass",
        severity="high",
        message="HTTPS is enabled.",
    )

    assert finding["rule_id"] == "TS-001"
    assert finding["status"] == "pass"
    assert finding["confidence"] == "high"
    assert finding["points"] == 0
    assert finding["evidence"] == {}
    assert finding["owasp_references"] == []


def test_make_finding_custom_confidence():
    finding = make_finding(
        rule_id="TS-009",
        check_name="url_reputation",
        status="unavailable",
        severity="info",
        message="Lookup unavailable.",
        confidence="medium",
    )

    assert finding["confidence"] == "medium"

from unittest.mock import AsyncMock, patch

import httpx

from app.services.scanner import scan_website


def make_response(url, status=200, headers=None):
    request = httpx.Request("GET", url)
    return httpx.Response(
        status_code=status,
        headers=headers or {},
        request=request,
    )


@pytest.mark.asyncio
async def test_scan_website_https_success(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    response = make_response(
        "https://example.com/",
        headers={
            "strict-transport-security": "max-age=31536000",
            "content-security-policy": "default-src 'self'",
            "x-content-type-options": "nosniff",
            "x-frame-options": "DENY",
        },
    )

    mock_get = AsyncMock(return_value=response)

    async def fake_reputation(url):
        return {"status": "no_match", "message": "No match found."}

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        fake_reputation
    )

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = mock_get

        result = await scan_website("https://example.com/")

    assert result["scan_status"] == "completed"
    assert result["url"] == "https://example.com/"
    assert result["final_url"] == "https://example.com/"

    rule_ids = [f["rule_id"] for f in result["findings"]]

    assert "TS-001" in rule_ids
    assert "TS-003" in rule_ids
    assert "TS-004" in rule_ids
    assert "TS-005" in rule_ids
    assert "TS-006" in rule_ids
    assert "TS-007" in rule_ids
    assert "TS-008" in rule_ids
    assert "TS-009" in rule_ids
    assert "TS-010" in rule_ids


@pytest.mark.asyncio
async def test_scan_website_missing_headers(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    response = make_response("https://example.com/")

    async def fake_reputation(url):
        return {"status": "no_match", "message": "No match found."}

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        fake_reputation
    )

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=response
        )

        result = await scan_website("https://example.com/")

    findings = {f["rule_id"]: f for f in result["findings"]}

    assert findings["TS-003"]["status"] == "warning"
    assert findings["TS-004"]["status"] == "warning"
    assert findings["TS-005"]["status"] == "warning"
    assert findings["TS-006"]["status"] == "warning"


@pytest.mark.asyncio
async def test_scan_website_rejects_private_host(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: False
    )

    with pytest.raises(ValueError):
        await scan_website("https://example.com/")


@pytest.mark.asyncio
async def test_scan_website_reputation_timeout(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    async def slow_reputation(url):
        import asyncio
        await asyncio.sleep(4)

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        slow_reputation
    )

    response = make_response("https://example.com/")

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=response
        )

        result = await scan_website("https://example.com/")

    reputation = next(
        f for f in result["findings"]
        if f["rule_id"] == "TS-009"
    )

    assert reputation["status"] == "unavailable"
    assert "timed out" in reputation["message"].lower()

# ----------------------------------
# 5. Additional cookie edge cases
# ----------------------------------

def test_cookie_samesite_none_without_secure():
    result = assess_cookies([
        "session=abc; HttpOnly; SameSite=None"
    ])

    assert "Secure (required for SameSite=None)" in result[0]["review_flags"]


def test_cookie_invalid_samesite():
    result = assess_cookies([
        "session=abc; Secure; HttpOnly; SameSite=Invalid"
    ])

    assert "SameSite" in result[0]["review_flags"]


# ----------------------------------
# 6. URLhaus reputation outcomes
# ----------------------------------

@pytest.mark.asyncio
async def test_urlhaus_known_malicious():
    from app.services.scanner import get_url_reputation

    async def fake_reputation(url):
        return {
            "status": "known_malicious",
            "message": "Known malicious URL."
        }

    with patch(
        "app.services.scanner.check_reputation",
        fake_reputation
    ):
        result = await get_url_reputation("https://example.com")

    assert result["status"] == "known_malicious"


@pytest.mark.asyncio
async def test_urlhaus_unexpected_error():
    from app.services.scanner import get_url_reputation

    async def fake_reputation(url):
        raise RuntimeError("Provider unavailable")

    with patch(
        "app.services.scanner.check_reputation",
        fake_reputation
    ):
        result = await get_url_reputation("https://example.com")

    assert result["status"] == "unavailable"


# ----------------------------------
# 7. HTTP request failure
# ----------------------------------

@pytest.mark.asyncio
async def test_scan_http_request_failure(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    async def fake_reputation(url):
        return {"status": "no_match", "message": "No match."}

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        fake_reputation
    )

    async def failed_get(*args, **kwargs):
        raise httpx.ConnectError(
            "Connection failed",
            request=httpx.Request("GET", "https://example.com")
        )

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = failed_get

        result = await scan_website("https://example.com")

    assert result["scan_status"] == "partial"

    unavailable = [
        f for f in result["findings"]
        if f["status"] == "unavailable"
    ]

    assert len(unavailable) > 0


# ----------------------------------
# 8. Redirect handling
# ----------------------------------

@pytest.mark.asyncio
async def test_scan_redirect_loop(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        AsyncMock(return_value={
            "status": "no_match",
            "message": "No match."
        })
    )

    response = make_response(
        "https://example.com",
        status=302,
        headers={"location": "https://example.com"}
    )

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            return_value=response
        )

        result = await scan_website("https://example.com")

    redirect = next(
        f for f in result["findings"]
        if f["rule_id"] == "TS-008"
    )

    assert redirect["status"] == "warning"
    assert redirect["evidence"]["loop_detected"] is True


@pytest.mark.asyncio
async def test_scan_redirect_limit(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        AsyncMock(return_value={
            "status": "no_match",
            "message": "No match."
        })
    )

    responses = [
        make_response(
            f"https://example.com/{i}",
            status=302,
            headers={"location": f"https://example.com/{i + 1}"}
        )
        for i in range(4)
    ]

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            side_effect=responses
        )

        result = await scan_website("https://example.com/0")

    redirect = next(
        f for f in result["findings"]
        if f["rule_id"] == "TS-008"
    )

    assert redirect["status"] == "warning"
    assert redirect["evidence"]["limit_reached"] is True


@pytest.mark.asyncio
async def test_scan_https_downgrade(monkeypatch):
    monkeypatch.setattr(
        "app.services.scanner.validate_public_host",
        lambda host: True
    )

    monkeypatch.setattr(
        "app.services.scanner.check_reputation",
        AsyncMock(return_value={
            "status": "no_match",
            "message": "No match."
        })
    )

    redirect_response = make_response(
        "https://example.com",
        status=302,
        headers={"location": "http://example.com"}
    )

    final_response = make_response("http://example.com")

    with patch("app.services.scanner.httpx.AsyncClient") as client:
        client.return_value.__aenter__.return_value.get = AsyncMock(
            side_effect=[redirect_response, final_response]
        )

        result = await scan_website("https://example.com")

    https_finding = next(
        f for f in result["findings"]
        if f["rule_id"] == "TS-001"
    )

    assert https_finding["status"] == "warning"
    assert https_finding["evidence"]["https_downgrade"] is True


# ----------------------------------
# 9. Explicit finding outcome
# ----------------------------------

def test_make_finding_fail_status():
    finding = make_finding(
        rule_id="TS-TEST",
        check_name="test_failure",
        status="fail",
        severity="high",
        message="Test failure outcome."
    )

    assert finding["status"] == "fail"
    assert finding["severity"] == "high"
