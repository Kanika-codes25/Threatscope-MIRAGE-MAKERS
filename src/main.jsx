import { createRoot } from "react-dom/client";
import { BrowserRouter, Routes, Route, NavLink } from "react-router-dom";
import Home from "./Home";
import History from "./History";
import Report from "./Report";
import "./index.css";

const linkClass = "px-3 py-2 border-l-4 border-transparent aria-[current=page]:border-action aria-[current=page]:font-bold";

createRoot(document.getElementById("root")).render(
  <BrowserRouter>
    <div className="md:flex md:min-h-screen">
      <aside className="border-b border-ink p-5 md:w-52 md:border-r md:border-b-0">
        <p className="text-2xl font-extrabold">ThreatScope</p>
        <nav className="mt-4 flex gap-1 md:mt-10 md:flex-col">
          <NavLink to="/" className={linkClass}>New scan</NavLink>
          <NavLink to="/history" className={linkClass}>Scan history</NavLink>
        </nav>
      </aside>
      <main className="min-w-0 flex-1 p-5 md:p-10">
        <Routes>
          <Route path="/" element={<Home />} />
          <Route path="/history" element={<History />} />
          <Route path="/scans/:id" element={<Report />} />
          <Route path="*" element={<p>Page not found.</p>} />
        </Routes>
      </main>
    </div>
  </BrowserRouter>
);
