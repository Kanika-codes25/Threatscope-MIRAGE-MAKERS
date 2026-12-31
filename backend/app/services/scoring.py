
SEVERITY_WEIGHTS = {
    "critical": 40,
    "high": 25,
    "medium": 10,
    "low": 3,
    "info": 0,
}

SCORING_VERSION = "1.3"

HEADER_RULE_IDS = {"TS-003", "TS-004", "TS-005", "TS-006"}
HEADER_GROUP_CAP = 20


def calculate_risk_score(findings: list[dict]) -> dict:
    total_checks = len(findings)
    unavailable_checks = 0
    inconclusive_checks = 0

    raw_points = []
    header_indices = []

    for index, finding in enumerate(findings):
        status = str(finding.get("status", "unavailable")).lower()
        severity = str(finding.get("severity", "info")).lower()

        if status == "unavailable":
            unavailable_checks += 1
        elif status == "inconclusive":
            inconclusive_checks += 1

        points = 0

        if status == "known_malicious":
            points = 70
        elif status in ("fail", "warning"):
            points = SEVERITY_WEIGHTS.get(severity, 0)

        raw_points.append(points)

        if finding.get("rule_id") in HEADER_RULE_IDS:
            header_indices.append(index)

    # Limit cumulative header-related penalties
    header_total = sum(raw_points[i] for i in header_indices)

    if header_total > HEADER_GROUP_CAP:
        exact = {
            i: raw_points[i] * HEADER_GROUP_CAP / header_total
            for i in header_indices
        }

        allocated = {
            i: int(exact[i])
            for i in header_indices
        }

        remaining = HEADER_GROUP_CAP - sum(allocated.values())

        order = sorted(
            header_indices,
            key=lambda i: exact[i] - allocated[i],
            reverse=True,
        )

        for i in order[:remaining]:
            allocated[i] += 1

        for i in header_indices:
            raw_points[i] = allocated[i]

    # Calculate risk and security scores separately
    risk_points = min(sum(raw_points), 100)
    security_score = 100 - risk_points

    scored_findings = []

    for finding, points in zip(findings, raw_points):
        scored_findings.append({
            "rule_id": finding.get("rule_id"),
            "check_name": finding.get("check_name"),
            "status": finding.get("status"),
            "severity": finding.get("severity"),
            "confidence": finding.get("confidence", "low"),
            "points": points,
        })

    malicious_match = any(
        str(finding.get("status", "")).lower() == "known_malicious"
        for finding in findings
    )

    # Risk classification uses risk points, not security score
    if malicious_match or risk_points >= 40:
        risk_level = "High"
    elif risk_points >= 15:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    available_checks = (
        total_checks - unavailable_checks - inconclusive_checks
    )

    coverage = (
        round(available_checks / total_checks * 100, 2)
        if total_checks else 0
    )

    return {
        "risk_score": risk_points,
        "security_score": security_score,
        "risk_level": risk_level,
        "scored_findings": scored_findings,
        "total_checks": total_checks,
        "available_checks": available_checks,
        "unavailable_checks": unavailable_checks,
        "inconclusive_checks": inconclusive_checks,
        "assessment_coverage": coverage,
        "scoring_version": SCORING_VERSION,
    }
