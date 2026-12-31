import { sampleReport, sampleHistory } from "./sample";

const BASE = `${import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"}/api/v1/scans`;
const USE_SAMPLE = import.meta.env.VITE_USE_SAMPLE === "true";

async function request(url, options) {
  let res;
  try {
    res = await fetch(url, options);
  } catch {
    throw new Error("Can’t reach the server. Check that the backend is running.");
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(typeof data.detail === "string" ? data.detail : "Enter a valid website address.");
  }
  return data;
}

export async function createScan(url) {
  if (USE_SAMPLE) return { scan_id: 1 };
  return request(`${BASE}/`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
}

export const getHistory = async () => (USE_SAMPLE ? sampleHistory : request(`${BASE}/`));
export const getScan = async (id) => (USE_SAMPLE ? sampleReport : request(`${BASE}/${id}`));

export async function askRaksha(scanId, question) {
  if (USE_SAMPLE) return { answer: "Connect the backend to ask about a real scan." };
  return request(BASE.replace("/scans", "/assistant"), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ scan_id: Number(scanId), question }),
  });
}
