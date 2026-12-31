
from app.services.ai_explainer import generate_explanation


def test_no_actionable_findings():
    findings = [
        {
            "rule_id": "TS-001",
            "check_name": "https",
            "status": "pass",
            "severity": "info",
            "message": "HTTPS is available."
        }
    ]

    result = generate_explanation(findings, 0)

    assert "No actionable security warnings" in result["summary"]
    assert result["reasons"] == []
    assert result["recommendations"] == []


def test_warning_is_included():
    findings = [
        {
            "rule_id": "TS-004",
            "check_name": "content_security_policy",
            "status": "warning",
            "severity": "medium",
            "message": "CSP was not observed.",
            "evidence": {"observed": False},
            "recommendation": "Review CSP configuration.",
            "owasp_references": ["WSTG-CONF-12"]
        }
    ]

    result = generate_explanation(findings, 10)

    assert len(result["reasons"]) == 1
    assert result["reasons"][0]["rule_id"] == "TS-004"
    assert "Review CSP configuration." in result["recommendations"]


def test_unavailable_check_is_limitation():
    findings = [
        {
            "rule_id": "TS-009",
            "check_name": "reputation",
            "status": "unavailable",
            "severity": "info",
            "message": "Lookup unavailable."
        }
    ]

    result = generate_explanation(findings, 0)

    assert result["reasons"] == []
    assert any(
        "reputation" in item
        for item in result["limitations"]
    )


def test_duplicate_recommendations_removed():
    findings = [
        {
            "rule_id": "TS-003",
            "check_name": "hsts",
            "status": "warning",
            "severity": "medium",
            "message": "HSTS missing.",
            "recommendation": "Review HSTS."
        },
        {
            "rule_id": "TS-004",
            "check_name": "csp",
            "status": "warning",
            "severity": "medium",
            "message": "CSP missing.",
            "recommendation": "Review HSTS."
        }
    ]

    result = generate_explanation(findings, 20)

    assert result["recommendations"] == ["Review HSTS."]
