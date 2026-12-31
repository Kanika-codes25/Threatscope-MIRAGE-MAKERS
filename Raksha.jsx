import { useState } from "react";
import { askRaksha } from "./api";
import Mascot from "./Mascot";

const suggestions = ["What should I fix first?", "Why is CSP important?", "How do I fix these issues?"];

export default function Raksha({ scanId, summary }) {
  const [chat, setChat] = useState([]);
  const [text, setText] = useState("");
  const [waiting, setWaiting] = useState(false);
  const [talking, setTalking] = useState(false);

  async function ask(question) {
    if (!question.trim() || waiting) return;
    setChat((c) => [...c, { from: "You", text: question }]);
    setText("");
    setWaiting(true);
    let reply;
    try {
      reply = (await askRaksha(scanId, question)).answer;
    } catch (err) {
      reply = err.message;
    }
    setChat((c) => [...c, { from: "Raksha", text: reply }]);
    setWaiting(false);
    setTalking(true);
    setTimeout(() => setTalking(false), 3000);
  }

  return (
    <section className="no-print border-2 border-ink bg-white p-4 xl:w-80">
      <Mascot mood={waiting ? "thinking" : talking ? "talking" : "idle"} />
      <h2 className="text-xl font-extrabold">Ask Raksha</h2>
      <p className="mt-2 text-sm">{summary}</p>
      <div className="mt-4 max-h-80 space-y-3 overflow-y-auto" aria-live="polite">
        {chat.map((m, i) => (
          <p key={i} className="whitespace-pre-line text-sm"><b>{m.from}: </b>{m.text}</p>
        ))}
        {waiting && <p className="text-sm text-muted">Raksha is replying…</p>}
      </div>
      <div className="mt-4 flex flex-wrap gap-2">
        {suggestions.map((s) => (
          <button key={s} onClick={() => ask(s)} className="border border-line px-2 py-1 text-xs">{s}</button>
        ))}
      </div>
      <form className="mt-3 flex gap-2" onSubmit={(e) => { e.preventDefault(); ask(text); }}>
        <input value={text} onChange={(e) => setText(e.target.value)} maxLength={300} aria-label="Your question"
          placeholder="Ask about this scan" className="min-w-0 flex-1 border border-ink px-2 py-2 text-sm" />
        <button className="bg-ink px-4 text-sm font-bold text-white">Ask</button>
      </form>
    </section>
  );
}
