import { Link } from "react-router-dom";
import { getHistory } from "./api";
import useFetch from "./useFetch";
import { tone, when } from "./utils";
import { Trend } from "./Charts";

export default function History() {
  const { data, error } = useFetch(getHistory, "history");
  if (error) return <p role="alert" className="text-high">{error}</p>;
  if (!data) return <p>Loading history…</p>;

  return (
    <>
      <h1 className="text-3xl font-extrabold">Scan history</h1>
      <Trend scans={data.scans} />
      {data.scans.length === 0 && <p className="mt-4">No scans yet. <Link to="/" className="text-action underline">Scan a website</Link></p>}
      <ul className="mt-6 divide-y divide-line">
        {data.scans.map((s) => (
          <li key={s.id}>
            <Link to={`/scans/${s.id}`} className="flex justify-between gap-4 py-4 hover:bg-white">
              <span className="min-w-0">
                <span className="block font-semibold break-all">{s.url}</span>
                <span className="text-sm text-muted">{when(s.created_at)}</span>
              </span>
              <span className={`shrink-0 font-semibold ${tone[s.risk_level.toLowerCase()]}`}>{s.risk_level}, {s.security_score}</span>
            </Link>
          </li>
        ))}
      </ul>
    </>
  );
}
