import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { createScan } from "./api";

export default function Home() {
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState(false);
  const [seconds, setSeconds] = useState(0);
  const [error, setError] = useState("");
  const navigate = useNavigate();

  useEffect(() => {
    if (!busy) return;
    const timer = setInterval(() => setSeconds((s) => s + 1), 1000);
    return () => clearInterval(timer);
  }, [busy]);

  async function handleSubmit(e) {
    e.preventDefault();
    const address = url.trim();
    if (!address) return setError("Enter a website address.");
    setError("");
    setSeconds(0);
    setBusy(true);
    try {
      const full = /^https?:\/\//i.test(address) ? address : `https://${address}`;
      const { scan_id } = await createScan(full);
      navigate(`/scans/${scan_id}`);
    } catch (err) {
      setError(err.message);
      setBusy(false);
    }
  }

  if (busy) {
    return (
      <div role="status">
        <h1 className="text-3xl font-extrabold break-all">Scanning {url}</h1>
        <progress className="mt-6 w-full" />
        <p className="mt-2 text-muted">{seconds}s elapsed. Keep this page open.</p>
      </div>
    );
  }

  return (
    <>
      <h1 className="max-w-2xl text-4xl font-extrabold leading-tight sm:text-5xl">Check how well your website protects its visitors</h1>
      <p className="mt-4 max-w-xl text-muted">ThreatScope looks at HTTPS, security headers, cookies and URL reputation, then tells you what to fix.</p>
      <form onSubmit={handleSubmit} className="mt-8 flex flex-col gap-3 sm:flex-row">
        <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="example.com" aria-label="Website address"
          className="flex-1 rounded-md border border-line bg-white px-4 py-3" />
        <button className="rounded-md bg-action px-6 py-3 font-semibold text-white">Scan website</button>
      </form>
      {error && <p role="alert" className="mt-3 text-high">{error}</p>}
      <p className="mt-3 text-sm text-muted">Only scan websites you own or have permission to test.</p>
    </>
  );
}
