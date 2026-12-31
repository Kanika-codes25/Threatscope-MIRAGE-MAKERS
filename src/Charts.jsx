const groups = [
  ["Passed", "bg-low", (f) => f.status === "pass" || f.status === "no_match"],
  ["Warnings", "bg-medium", (f) => f.status === "warning"],
  ["Failed", "bg-high", (f) => f.status === "fail" || f.status === "known_malicious"],
  ["Not checked", "bg-muted", (f) => f.status === "unavailable" || f.status === "inconclusive"],
];

export function StatusBars({ findings }) {
  return (
    <div className="space-y-2">
      {groups.map(([name, color, match]) => {
        const count = findings.filter(match).length;
        return (
          <div key={name} className="grid grid-cols-[7rem_1fr_2rem] items-center gap-3 text-sm">
            <span>{name}</span>
            <span className={`h-4 ${color}`} style={{ width: `${(count / (findings.length || 1)) * 100}%` }} />
            <b>{count}</b>
          </div>
        );
      })}
    </div>
  );
}

export function Trend({ scans }) {
  // API sends newest first
  const recent = scans.slice(0, 12).reverse();
  if (recent.length < 2) return null;
  const points = recent.map((s, i) => [20 + (i * 560) / (recent.length - 1), 130 - s.security_score * 1.2]);

  return (
    <figure className="mt-6">
      <figcaption className="font-bold">Risk score, last {recent.length} scans (all sites)</figcaption>
      <svg viewBox="0 0 600 145" className="mt-2 w-full">
        {[0, 50, 100].map((v) => (
          <g key={v}>
            <line x1="20" x2="580" y1={130 - v * 1.2} y2={130 - v * 1.2} className="stroke-line" />
            <text x="0" y={134 - v * 1.2} fontSize="10">{v}</text>
          </g>
        ))}
        <polyline points={points.join(" ")} fill="none" strokeWidth="2.5" className="stroke-action" />
        {points.map(([x, y], i) => <circle key={recent[i].id} cx={x} cy={y} r="4" className="fill-ink" />)}
      </svg>
    </figure>
  );
}
