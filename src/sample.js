const scan = {
  id: 1, url: "https://example.com/", security_score: 20, risk_level: "Medium",
  scan_status: "completed", created_at: "2026-12-29T10:00:00",
};

export const sampleHistory = { scans: [scan] };

export const sampleReport = {
  scan,
  findings: [
    { rule_id: "TS-004", check_name: "content_security_policy", status: "warning", severity: "medium",
      confidence: "high", message: "CSP header was not observed.", recommendation: "Add a Content-Security-Policy header.", evidence: { observed: false } },
    { rule_id: "TS-001", check_name: "https", status: "pass", severity: "info",
      confidence: "high", message: "HTTPS is available.", evidence: {} },
  ],
  explanation: {
    summary: "Sample report: 1 observation needs review.",
    recommendations: ["Add a Content-Security-Policy header."],
    limitations: ["This is sample data."],
  },
};
