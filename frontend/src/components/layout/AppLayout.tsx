import { useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import Sidebar from "./Sidebar";
import TopBar from "./TopBar";
import StatsPanel from "./StatsPanel";
import LegalBanner from "../shared/LegalBanner";

export default function AppLayout() {
  const location = useLocation();
  const [statsOpen, setStatsOpen] = useState(false);

  return (
    <div className="min-h-screen flex" style={{ background: "var(--color-bg)" }}>
      <Sidebar />
      <StatsPanel isOpen={statsOpen} onToggle={() => setStatsOpen((v) => !v)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopBar />
        <main className="flex-1 p-6 overflow-auto">
          <div key={location.pathname} className="animate-fade-in">
            <Outlet />
          </div>
          <LegalBanner />
        </main>
      </div>
    </div>
  );
}
