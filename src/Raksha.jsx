
import { useState } from "react";
import { askRaksha } from "./api";

const suggestions = [
  "What should I fix first?",
  "Why is CSP important?",
  "How do I fix these issues?"
];

export default function Raksha({ scanId, summary }) {
  const [chat, setChat] = useState([]);
  const [text, setText] = useState("");
  const [waiting, setWaiting] = useState(false);
  const [open, setOpen] = useState(true);

  async function ask(question) {
    if (!question.trim() || waiting) return;

    setChat((c) => [...c, { from: "You", text: question }]);
    setText("");
    setWaiting(true);

    try {
      const response = await askRaksha(scanId, question);
      setChat((c) => [
        ...c,
        { from: "Raksha", text: response.answer }
      ]);
    } catch (err) {
      setChat((c) => [
        ...c,
        { from: "Raksha", text: err.message }
      ]);
    } finally {
      setWaiting(false);
    }
  }

  return (
    <div className="no-print fixed right-0 top-0 z-50 h-screen">

      {open ? (
        <section className="flex h-full w-[340px] max-w-[90vw] flex-col border-l border-slate-200 bg-white shadow-2xl">

          {/* Header */}
          <div className="flex items-center justify-between bg-slate-950 p-5 text-white">
            <div className="flex items-center gap-3">
              <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-sky-400/40 bg-sky-500/15 text-4xl">
                🛡️
              </div>

              <div>
                <h2 className="text-3xl font-black tracking-wider">
                  RAKSHA
                </h2>
                <p className="text-xs font-semibold tracking-widest text-sky-300">
                  AI SECURITY ASSISTANT
                </p>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setOpen(false)}
              aria-label="Close Raksha"
              className="rounded-lg px-3 py-2 text-2xl text-slate-300 hover:bg-slate-800 hover:text-white"
            >
              ×
            </button>
          </div>

          {/* Assistant introduction */}
          <div className="border-b border-slate-200 bg-sky-50 p-4">
            <p className="text-sm font-bold text-slate-900">
              Hello! I'm Raksha.
            </p>
            <p className="mt-1 text-sm text-slate-600">
              Your AI security companion. Ask me anything about this website's
              security scan, findings and recommended fixes.
            </p>
          </div>

          {/* Scan summary */}
          {summary && (
            <div className="border-b border-slate-200 p-3">
              <p className="mb-1 text-xs font-bold uppercase tracking-wider text-sky-700">
                Scan overview
              </p>
              <p className="text-xs leading-relaxed text-slate-600">
                {summary}
              </p>
            </div>
          )}

          {/* Chat messages */}
          <div
            className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto bg-slate-50 p-4"
            aria-live="polite"
          >
            {chat.map((m, i) => (
              <div
                key={i}
                className={`max-w-[95%] whitespace-pre-line rounded-xl p-3 text-sm ${
                  m.from === "You"
                    ? "self-end bg-slate-900 text-white"
                    : "self-start border border-slate-100 bg-white text-slate-800 shadow-sm"
                }`}
              >
                <b>
                  {m.from === "You" ? "You" : "🛡️ RAKSHA"}
                </b>
                <p className="mt-1">{m.text}</p>
              </div>
            ))}

            {waiting && (
              <div className="self-start rounded-xl bg-white p-3 text-sm text-slate-500 shadow-sm">
                🛡️ Raksha is thinking...
              </div>
            )}
          </div>

          {/* Suggested questions */}
          <div className="border-t border-slate-200 bg-white p-3">
            <p className="mb-2 text-xs font-bold uppercase tracking-wider text-slate-500">
              Suggested questions
            </p>

            <div className="flex flex-col gap-2">
              {suggestions.map((s) => (
                <button
                  key={s}
                  type="button"
                  disabled={waiting}
                  onClick={() => ask(s)}
                  className="rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-left text-xs font-medium text-sky-900 transition hover:bg-sky-100 disabled:opacity-50"
                >
                  {s}
                </button>
              ))}
            </div>
          </div>

          {/* Input */}
          <form
            className="flex gap-2 border-t border-slate-200 bg-white p-3"
            onSubmit={(e) => {
              e.preventDefault();
              ask(text);
            }}
          >
            <input
              value={text}
              onChange={(e) => setText(e.target.value)}
              maxLength={300}
              aria-label="Your question"
              placeholder="Ask RAKSHA..."
              className="min-w-0 flex-1 rounded-lg border border-slate-300 px-3 py-2 text-sm outline-none focus:border-sky-500"
            />

            <button
              type="submit"
              disabled={waiting || !text.trim()}
              className="rounded-lg bg-slate-950 px-4 py-2 text-sm font-bold text-white transition hover:bg-sky-700 disabled:opacity-50"
            >
              Send
            </button>
          </form>
        </section>
      ) : (
        <button
          type="button"
          onClick={() => setOpen(true)}
          aria-label="Reopen Raksha"
          className="mt-6 flex h-16 w-16 items-center justify-center rounded-l-2xl border border-slate-200 bg-slate-950 text-4xl text-white shadow-xl transition hover:bg-sky-700"
        >
          🛡️
        </button>
      )}
    </div>
  );
}
