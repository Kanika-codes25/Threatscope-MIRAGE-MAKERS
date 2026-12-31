import { useState } from "react";
import { useParams, useNavigate } from "react-router-dom";
import { getScan, createScan } from "./api";
import Raksha from "./Raksha";
import { StatusBars } from "./Charts";
import useFetch from "./useFetch";
import { tone, label, when } from "./utils";

function RiskScale({ score }) {
  return (
    <div className="mt-4" aria-hidden="true">
      <div className="relative flex h-3">
        <span className="w-[15%] bg-low" /><span className="w-[25%] bg-medium" /><span className="w-[60%] bg-high" />
        <span className="absolute -top-1 h-5 w-1 -translate-x-1/2 bg-ink ring-2 ring-white" style={{ left: `${score}%` }} />
      </div>
      <div className="mt-1 flex text-sm text-muted">
        <span className="w-[15%]">Low</span><span className="w-[25%]">Medium</span><span>High</span>
      </div>
    </div>
  );
}

function Finding({ item }) {
  const passed = item.status === "pass" || item.status === "no_match";
  const color = passed ? "text-low" : tone[item.severity] || "text-muted";
  return (
    <details className="border-b border-line py-4">
      <summary className="cursor-pointer">
        <span className="font-semibold">{label(item.check_name)}</span>
        <span className={`ml-3 text-sm font-semibold ${color}`}>
          {passed ? "Passed" : `${label(item.status)}, ${item.severity} severity`}
        </span>
        <span className="mt-1 block text-muted">{item.message}</span>
      </summary>
      <div className="mt-3 space-y-2 text-sm">
        {item.recommendation && <p><b>Fix:</b> {item.recommendation}</p>}
        <p>Rule {item.rule_id}. Confidence: {item.confidence || "not given"}.</p>
        <pre className="overflow-x-auto rounded bg-white p-3">{JSON.stringify(item.evidence, null, 2)}</pre>
      </div>
    </details>
  );
}

const List = ({ title, items = [] }) =>
  items.length > 0 && (
    <>
      <h3 className="mt-5 font-semibold">{title}</h3>
      <ul className="mt-2 list-disc space-y-1 pl-5">{items.map((t) => <li key={t}>{t}</li>)}</ul>
    </>
  );

const HEADER_RULES = ["TS-003", "TS-004", "TS-005", "TS-006"];

export default function Report() {
  const { id } = useParams();
  const navigate = useNavigate();
  const [tab, setTab] = useState("Findings");
  const [rescanning, setRescanning] = useState(false);
  const [rescanError, setRescanError] = useState("");
  const { data, error } = useFetch(() => getScan(id), id);
  if (error) return <p role="alert" className="text-high">{error}</p>;
  if (!data) return <p>Loading report…</p>;

  const { scan, findings, explanation } = data;
  const shown = tab === "Headers" ? findings.filter((f) => HEADER_RULES.includes(f.rule_id)) : findings;

  async function rescan() {
    setRescanning(true);
    setRescanError("");
    try {
      const { scan_id } = await createScan(scan.url);
      navigate(`/scans/${scan_id}`);
    } catch (err) {
      setRescanError(err.message);
    }
    setRescanning(false);
  }

  return (
    <div className="flex flex-col gap-8 xl:flex-row xl:items-start">
      <div className="min-w-0 flex-1">
        <h1 className="text-2xl font-extrabold break-all">{scan.url}</h1>
        <p className="text-sm text-muted">Scan {scan.id}, {when(scan.created_at)}, {scan.scan_status}</p>
        <div className="no-print mt-3 flex gap-3">
          <button onClick={() => window.print()} className="border border-ink px-4 py-2 font-bold">Save as PDF</button>
          <button onClick={rescan} disabled={rescanning} className="bg-action px-4 py-2 font-bold text-white">
            {rescanning ? "Scanning…" : "Scan again"}
          </button>
        </div>
        {rescanError && <p role="alert" className="mt-2 text-high">{rescanError}</p>}

        <p className={`mt-8 text-6xl font-extrabold ${tone[scan.risk_level.toLowerCase()]}`}>
          {scan.security_score}<span className="text-xl"> / 100, {scan.risk_level} risk</span>
        </p>
        <RiskScale score={scan.security_score} />
        <div className="mt-8"><StatusBars findings={findings} /></div>

        <List title="Recommended fixes" items={explanation.recommendations} />

        <div className="no-print mt-8 flex gap-5 border-b-2 border-ink">
          {["Findings", "Headers", "Raw results"].map((t) => (
            <button key={t} onClick={() => setTab(t)} aria-pressed={tab === t}
              className={`pb-2 ${tab === t ? "font-extrabold text-action" : ""}`}>{t}</button>
          ))}
        </div>
        {tab === "Raw results"
          ? <pre className="mt-3 overflow-x-auto bg-white p-3 text-xs">{JSON.stringify(data, null, 2)}</pre>
          : shown.map((f, i) => <Finding key={f.rule_id || i} item={f} />)}
        <List title="Limits of this scan" items={explanation.limitations} />
      </div>
      <Raksha key={id} explanation={explanation} />
    </div>
  );
}
