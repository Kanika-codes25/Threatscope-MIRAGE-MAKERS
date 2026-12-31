
def generate_explanation(findings: list, risk_score: int) -> dict:
    actionable_statuses = {
        "warning",
        "fail",
        "known_malicious",
    }

    reasons = []
    recommendations = []
    unavailable_checks = []

    passed_checks = 0
    observed_checks = 0

    for finding in findings:
        status = finding.get("status", "unavailable")

        if status == "pass":
            passed_checks += 1

        if status not in {"unavailable", "not_observed"}:
            observed_checks += 1

        if status in actionable_statuses:
            reasons.append({
                "rule_id": finding.get("rule_id"),
                "check_name": finding.get("check_name"),
                "message": finding.get("message"),
                "severity": finding.get("severity"),
                "evidence": finding.get("evidence", {}),
                "owasp_references": finding.get(
                    "owasp_references", []
                ),
            })

        recommendation = finding.get("recommendation")

        if recommendation and status in actionable_statuses:
            recommendations.append(recommendation)

        if status == "unavailable":
            unavailable_checks.append(
                finding.get("check_name", "unknown")
            )

    recommendations = list(dict.fromkeys(recommendations))

    if not reasons:
        summary = (
            "No actionable security warnings were identified "
            "by the available checks. This does not guarantee "
            "that the website is secure."
        )
    else:
        summary = (
            f"The assessment identified {len(reasons)} "
            f"actionable security observation(s). "
            f"ThreatScope risk score: {risk_score}/100."
        )

    limitations = [
        "This is a preliminary automated security assessment.",
        "The scanner does not detect every possible vulnerability.",
        "A reputation lookup with no match is not proof of safety.",
        "Risk scores are based on ThreatScope's provisional scoring model.",
    ]

    if unavailable_checks:
        limitations.append(
            "Some checks were unavailable: "
            + ", ".join(dict.fromkeys(unavailable_checks))
        )

    return {
        "assistant_name": "RAKSHA",
        "assistant_type": "Automated Security Intelligence Assistant",
        "summary": summary,
        "risk_score": risk_score,
        "passed_checks": passed_checks,
        "observed_checks": observed_checks,
        "reasons": reasons,
        "recommendations": recommendations,
        "limitations": limitations,
    }
