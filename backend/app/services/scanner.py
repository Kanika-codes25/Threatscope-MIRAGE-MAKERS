
import asyncio
import socket
import ipaddress
from urllib.parse import urlparse, urljoin

import httpx

from app.services.reputation import check_reputation


# ----------------------------------
# 1. Finding generation
# ----------------------------------

def make_finding(
    rule_id,
    check_name,
    status,
    severity,
    message,
    evidence=None,
    recommendation=None,
    references=None,
    confidence=None,
):
    confidence_map = {
        "pass": "high",
        "warning": "medium",
        "fail": "high",
        "observed": "high",
        "not_observed": "medium",
        "unavailable": "low",
        "known_malicious": "medium",
        "no_match": "medium",
        "inconclusive": "low",
    }

    return {
        "rule_id": rule_id,
        "check_name": check_name,
        "status": status,
        "severity": severity,
        "confidence": confidence or confidence_map.get(status, "low"),
        "points": 0,
        "message": message,
        "evidence": evidence or {},
        "recommendation": recommendation,
        "owasp_references": references or [],
    }


# ----------------------------------
# 2. URL validation
# ----------------------------------

def normalize_url(url):
    if not isinstance(url, str) or not url.strip():
        raise ValueError("A valid URL is required.")

    url = url.strip()

    try:
        parsed = urlparse(url)
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid URL or port.")

    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS URLs are supported.")

    if not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Invalid URL.")

    expected_port = 80 if parsed.scheme.lower() == "http" else 443

    if port is not None and port != expected_port:
        raise ValueError("Only standard HTTP/HTTPS ports are supported.")

    return url


def validate_public_host(host):
    try:
        addresses = socket.getaddrinfo(host, None)

        if not addresses:
            return False

        return all(
            ipaddress.ip_address(item[4][0]).is_global
            for item in addresses
        )

    except (OSError, ValueError):
        return False


# ----------------------------------
# 3. Cookie security assessment
# ----------------------------------

def assess_cookies(cookies):
    results = []

    for cookie in cookies:
        parts = [part.strip() for part in cookie.split(";")]

        cookie_name = (
            parts[0].split("=", 1)[0].strip()
            if parts and "=" in parts[0]
            else "unknown"
        )

        attributes = {
            part.split("=", 1)[0].strip().lower()
            for part in parts[1:]
            if part
        }

        same_site = next(
            (
                part.split("=", 1)[1].strip()
                for part in parts[1:]
                if "=" in part
                and part.split("=", 1)[0].strip().lower() == "samesite"
            ),
            None,
        )

        review_flags = []

        secure = "secure" in attributes
        httponly = "httponly" in attributes

        if not secure:
            review_flags.append("Secure")

        if not httponly:
            review_flags.append("HttpOnly")

        if same_site is None:
            review_flags.append("SameSite")

        elif same_site.lower() not in ("strict", "lax", "none"):
            review_flags.append("SameSite")

        elif same_site.lower() == "none" and not secure:
            review_flags.append("Secure (required for SameSite=None)")

        results.append({
            "name": cookie_name,
            "secure": secure,
            "httponly": httponly,
            "samesite": same_site,
            "review_flags": review_flags,
        })

    return results


# ----------------------------------
# 4. URLhaus reputation assessment
# ----------------------------------

async def get_url_reputation(url):
    try:
        reputation = await asyncio.wait_for(
            check_reputation(url),
            timeout=3,
        )

        if not isinstance(reputation, dict):
            raise ValueError("Invalid reputation response.")

        status = reputation.get("status")

        if status not in (
            "known_malicious",
            "no_match",
            "unavailable",
            "inconclusive",
        ):
            return {
                "status": "unavailable",
                "message": "Unexpected URLhaus response.",
            }

        return {
            "status": status,
            "message": reputation.get(
                "message",
                "Reputation result unavailable.",
            ),
        }

    except asyncio.TimeoutError:
        return {
            "status": "unavailable",
            "message": "URLhaus lookup timed out.",
        }

    except Exception:
        return {
            "status": "unavailable",
            "message": "URLhaus lookup failed.",
        }


# ----------------------------------
# 5. Unavailable HTTP findings
# ----------------------------------

def make_unavailable_http_findings():
    findings = []

    checks = [
        (
            "TS-001",
            "https_availability",
            "HTTPS assessment unavailable.",
            "WSTG-CRYP-01",
        ),
        (
            "TS-003",
            "strict_transport_security",
            "HSTS assessment unavailable.",
            "WSTG-CONF-06",
        ),
        (
            "TS-004",
            "content_security_policy",
            "CSP assessment unavailable.",
            "WSTG-CONF-12",
        ),
        (
            "TS-005",
            "content_type_options",
            "X-Content-Type-Options assessment unavailable.",
            "WSTG-CONF-12",
        ),
        (
            "TS-006",
            "frame_protection",
            "Frame protection assessment unavailable.",
            "WSTG-CLNT-08",
        ),
        (
            "TS-007",
            "cookie_security",
            "Cookie assessment unavailable.",
            "WSTG-SESS-02",
        ),
        (
            "TS-008",
            "redirect_behaviour",
            "Redirect assessment unavailable.",
            None,
        ),
        (
            "TS-010",
            "http_response",
            "No HTTP response could be obtained.",
            None,
        ),
    ]

    for rule_id, name, message, reference in checks:
        findings.append(make_finding(
            rule_id,
            name,
            "unavailable",
            "info",
            message,
            references=[reference] if reference else [],
        ))

    return findings


# ----------------------------------
# 6. Website scanner
# ----------------------------------

async def scan_website(url: str) -> dict:

    url = normalize_url(url)
    parsed = urlparse(url)

    if not validate_public_host(parsed.hostname):
        raise ValueError("Target host is not publicly routable.")

    findings = []

    # ----------------------------------
    # URLhaus threat intelligence
    # ----------------------------------

    reputation = await get_url_reputation(url)

    reputation_status = reputation["status"]

    findings.append(make_finding(
        "TS-009",
        "url_reputation",
        reputation_status,
        "high" if reputation_status == "known_malicious" else "info",
        reputation["message"],
        {"provider": "URLhaus"},
        "Investigate this URL using trusted security processes."
        if reputation_status == "known_malicious" else None,
        [],
        confidence={
            "known_malicious": "medium",
            "no_match": "medium",
            "unavailable": "low",
            "inconclusive": "low",
        }.get(reputation_status, "low"),
    ))

    # ----------------------------------
    # HTTP request and redirect handling
    # ----------------------------------

    timeout = httpx.Timeout(10.0, connect=5.0)

    current_url = url
    redirect_count = 0
    redirect_limit_reached = False
    redirect_loop_detected = False
    redirect_chain = [url]

    try:
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            verify=True,
            trust_env=False,
        ) as client:

            visited_urls = {current_url}

            for attempt in range(4):

                current = urlparse(current_url)

                if current.scheme not in ("http", "https"):
                    raise ValueError("Unsupported redirect scheme.")

                try:
                    port = current.port
                except ValueError:
                    raise ValueError("Invalid redirect port.")

                expected_port = (
                    80 if current.scheme == "http" else 443
                )

                if (
                    not current.hostname
                    or current.username
                    or current.password
                    or (port is not None and port != expected_port)
                    or not validate_public_host(current.hostname)
                ):
                    raise ValueError(
                        "Redirect target is not publicly routable."
                    )

                response = await client.get(current_url)

                if response.status_code not in (
                    301, 302, 303, 307, 308
                ):
                    break

                location = response.headers.get("location")

                if not location:
                    break

                next_url = urljoin(current_url, location)

                try:
                    next_url = normalize_url(next_url)
                except ValueError:
                    raise ValueError("Invalid redirect destination.")

                if next_url in visited_urls:
                    redirect_loop_detected = True
                    break

                if attempt == 3:
                    redirect_limit_reached = True
                    break

                visited_urls.add(next_url)
                redirect_chain.append(next_url)

                current_url = next_url
                redirect_count += 1

    except httpx.RequestError:
        findings.extend(make_unavailable_http_findings())

        return {
            "url": url,
            "final_url": current_url,
            "scan_status": "partial",
            "findings": findings,
        }

    except ValueError:
        raise

    # ----------------------------------
    # HTTPS assessment
    # ----------------------------------

    final_scheme = urlparse(current_url).scheme
    initial_scheme = urlparse(url).scheme

    https_downgrade = (
        initial_scheme == "https" and final_scheme == "http"
    )

    if https_downgrade:
        https_status = "warning"
        https_message = "HTTPS was downgraded to HTTP during redirects."
    elif final_scheme == "https":
        https_status = "pass"
        https_message = "Final response uses HTTPS."
    else:
        https_status = "warning"
        https_message = "Final response uses HTTP."

    findings.append(make_finding(
        "TS-001",
        "https_availability",
        https_status,
        "high",
        https_message,
        {
            "initial_url": url,
            "final_url": current_url,
            "https_downgrade": https_downgrade,
        },
        "Use HTTPS for all website traffic and prevent HTTPS downgrades."
        if https_status == "warning" else None,
        ["WSTG-CRYP-01"],
    ))

    headers = response.headers

    # ----------------------------------
    # Security headers
    # ----------------------------------

    # HSTS
    hsts = headers.get("strict-transport-security")

    hsts_present = (
        hsts is not None and final_scheme == "https"
    )

    findings.append(make_finding(
        "TS-003",
        "strict_transport_security",
        "pass" if hsts_present else "warning",
        "medium",
        "HSTS header was observed."
        if hsts_present
        else "HSTS header was not observed on the HTTPS response.",
        {
            "header": "Strict-Transport-Security",
            "observed": hsts is not None,
            "applicable": final_scheme == "https",
            "value": hsts,
        },
        None if hsts_present
        else "Review HSTS configuration and enable it on HTTPS responses.",
        ["WSTG-CONF-06", "ASVS-V3.4.1"],
    ))

    # Content Security Policy
    csp = headers.get("content-security-policy")
    csp_report_only = headers.get(
        "content-security-policy-report-only"
    )

    csp_present = bool(csp and csp.strip())

    findings.append(make_finding(
        "TS-004",
        "content_security_policy",
        "pass" if csp_present else "warning",
        "medium",
        "Enforced Content-Security-Policy header was observed."
        if csp_present
        else "Enforced Content-Security-Policy header was not observed.",
        {
            "header": "Content-Security-Policy",
            "observed": csp_present,
            "value": csp,
            "report_only_observed": bool(csp_report_only),
            "report_only_value": csp_report_only,
        },
        None if csp_present
        else "Configure an enforced Content-Security-Policy.",
        ["WSTG-CONF-12", "ASVS-V3.4.3"],
    ))

    # X-Content-Type-Options
    content_type_options = headers.get("x-content-type-options")

    valid_content_type_options = (
        content_type_options is not None
        and content_type_options.strip().lower() == "nosniff"
    )

    findings.append(make_finding(
        "TS-005",
        "content_type_options",
        "pass" if valid_content_type_options else "warning",
        "low",
        "X-Content-Type-Options is correctly set to nosniff."
        if valid_content_type_options
        else "X-Content-Type-Options is missing or incorrectly configured.",
        {
            "header": "X-Content-Type-Options",
            "observed": content_type_options is not None,
            "value": content_type_options,
        },
        None if valid_content_type_options
        else "Set X-Content-Type-Options: nosniff.",
        ["WSTG-CONF-12", "ASVS-V3.4.4"],
    ))

    # ----------------------------------
    # Frame protection
    # ----------------------------------

    x_frame_options = headers.get("x-frame-options")

    valid_x_frame_options = (
        x_frame_options is not None
        and x_frame_options.strip().lower()
        in ("deny", "sameorigin")
    )

    frame_ancestors = None

    if csp:
        for directive in csp.split(";"):
            directive = directive.strip()

            parts = directive.split()

            if (
                parts
                and parts[0].lower() == "frame-ancestors"
                and len(parts) > 1
            ):
                frame_ancestors = directive
                break

    frame_protection_observed = (
        valid_x_frame_options or frame_ancestors is not None
    )

    findings.append(make_finding(
        "TS-006",
        "frame_protection",
        "pass" if frame_protection_observed else "warning",
        "medium",
        "A frame-protection policy was observed."
        if frame_protection_observed
        else "No valid X-Frame-Options or CSP frame-ancestors directive was observed.",
        {
            "x_frame_options": x_frame_options,
            "valid_x_frame_options": valid_x_frame_options,
            "csp_frame_ancestors": frame_ancestors,
            "protection_observed": frame_protection_observed,
        },
        None if frame_protection_observed
        else "Review clickjacking protection using CSP frame-ancestors or X-Frame-Options.",
        [
            "WSTG-CLNT-08",
            "WSTG-CONF-12",
            "ASVS-V3.4.6",
        ],
    ))

    # ----------------------------------
    # Cookie security assessment
    # ----------------------------------

    cookies = headers.get_list("set-cookie")
    cookie_results = assess_cookies(cookies)

    if not cookies:
        cookie_status = "not_observed"
        cookie_message = "No Set-Cookie headers were observed."
        cookie_recommendation = None

    else:
        cookies_with_flags = [
            cookie for cookie in cookie_results
            if cookie["review_flags"]
        ]

        if cookies_with_flags:
            cookie_status = "warning"
            cookie_message = (
                "One or more observed cookies are missing "
                "recommended security attributes or have "
                "insecure attribute combinations."
            )
            cookie_recommendation = (
                "Review Secure, HttpOnly and SameSite attributes "
                "for each cookie according to its purpose."
            )

        else:
            cookie_status = "pass"
            cookie_message = (
                "All observed cookies include Secure, "
                "HttpOnly and valid SameSite attributes."
            )
            cookie_recommendation = None

    findings.append(make_finding(
        "TS-007",
        "cookie_security",
        cookie_status,
        "medium" if cookie_status == "warning" else "info",
        cookie_message,
        {
            "cookie_count": len(cookies),
            "cookies": cookie_results,
        },
        cookie_recommendation,
        [
            "WSTG-SESS-02",
            "ASVS-V3.3.1",
            "ASVS-V3.3.2",
            "ASVS-V3.3.4",
        ],
    ))

    # ----------------------------------
    # Redirect behaviour
    # ----------------------------------

    redirect_problem = (
        redirect_limit_reached or redirect_loop_detected
    )

    if redirect_loop_detected:
        redirect_message = "A redirect loop was detected."

    elif redirect_limit_reached:
        redirect_message = "Redirect limit reached."

    else:
        redirect_message = "Redirect handling completed."

    findings.append(make_finding(
        "TS-008",
        "redirect_behaviour",
        "warning" if redirect_problem else "observed",
        "medium" if redirect_problem else "info",
        redirect_message,
        {
            "redirect_count": redirect_count,
            "redirect_chain": redirect_chain,
            "final_url": current_url,
            "limit_reached": redirect_limit_reached,
            "loop_detected": redirect_loop_detected,
        },
        "Review the redirect chain and ensure it terminates correctly."
        if redirect_problem else None,
        [],
    ))

    # ----------------------------------
    # HTTP response observation
    # ----------------------------------

    findings.append(make_finding(
        "TS-010",
        "http_response",
        "observed",
        "info",
        "HTTP response received.",
        {
            "status_code": response.status_code,
            "final_url": current_url,
        },
        None,
        [],
    ))

    # ----------------------------------
    # Final scan result
    # ----------------------------------

    return {
        "url": url,
        "final_url": current_url,
        "scan_status": "completed",
        "findings": findings,
    }
