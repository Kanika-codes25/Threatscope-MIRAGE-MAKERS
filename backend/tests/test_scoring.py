
from app.services.scoring import calculate_risk_score


def test_empty_findings():
    result = calculate_risk_score([])

    assert result["risk_score"] == 0
    assert result["security_score"] == 100
    assert result["risk_level"] == "Low"
    assert result["assessment_coverage"] == 0


def test_warning_scoring():
    findings = [
        {
            "rule_id": "TS-003",
            "check_name": "hsts",
            "status": "warning",
            "severity": "medium"
        }
    ]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 10
    assert result["security_score"] == 90
    assert result["risk_level"] == "Low"


def test_unavailable_check():
    findings = [
        {
            "rule_id": "TS-009",
            "check_name": "reputation",
            "status": "unavailable",
            "severity": "info"
        }
    ]

    result = calculate_risk_score(findings)

    assert result["unavailable_checks"] == 1
    assert result["assessment_coverage"] == 0


def test_malicious_match():
    findings = [
        {
            "rule_id": "TS-009",
            "check_name": "reputation",
            "status": "known_malicious",
            "severity": "high"
        }
    ]

    result = calculate_risk_score(findings)

    assert result["risk_level"] == "High"
    assert result["risk_score"] == 70
    assert result["security_score"] == 30


def test_header_group_cap():
    findings = [
        {
            "rule_id": rule,
            "status": "warning",
            "severity": "medium",
        }
        for rule in ["TS-003", "TS-004", "TS-005", "TS-006"]
    ]

    result = calculate_risk_score(findings)

    assert result["risk_score"] == 20
    assert result["security_score"] == 80
    assert sum(
        item["points"]
        for item in result["scored_findings"]
    ) == 20


def test_inconclusive_reduces_coverage():
    findings = [
        {"rule_id": "TS-001", "status": "pass"},
        {"rule_id": "TS-002", "status": "inconclusive"},
        {"rule_id": "TS-003", "status": "unavailable"},
    ]

    result = calculate_risk_score(findings)

    assert result["available_checks"] == 1
    assert result["inconclusive_checks"] == 1
    assert result["unavailable_checks"] == 1
    assert result["assessment_coverage"] == 33.33


def test_risk_level_boundaries():
    low = calculate_risk_score([
        {"status": "warning", "severity": "low"}
        for _ in range(4)
    ])

    medium = calculate_risk_score([
        {"status": "warning", "severity": "medium"},
        {"status": "warning", "severity": "medium"},
        {"status": "warning", "severity": "low"},
    ])

    high = calculate_risk_score([
        {"status": "warning", "severity": "high"},
        {"status": "warning", "severity": "high"},
    ])

    assert low["risk_score"] == 12
    assert low["security_score"] == 88
    assert low["risk_level"] == "Low"

    assert medium["risk_score"] == 23
    assert medium["security_score"] == 77
    assert medium["risk_level"] == "Medium"

    assert high["risk_score"] == 50
    assert high["security_score"] == 50
    assert high["risk_level"] == "High"


def test_known_malicious_is_high_risk():
    result = calculate_risk_score([
        {
            "rule_id": "TS-009",
            "status": "known_malicious",
            "severity": "high",
        }
    ])

    assert result["risk_score"] == 70
    assert result["security_score"] == 30
    assert result["risk_level"] == "High"


def test_scoring_does_not_modify_original_findings():
    findings = [
        {
            "rule_id": "TS-001",
            "status": "warning",
            "severity": "medium",
        }
    ]

    result = calculate_risk_score(findings)

    assert "points" not in findings[0]
    assert result["scored_findings"][0]["points"] == 10
