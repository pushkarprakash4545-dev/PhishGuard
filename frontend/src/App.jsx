import { useCallback, useEffect, useState } from "react";
import { ShieldAlert, CheckCircle2, AlertTriangle, Activity } from "lucide-react";
import { Header } from "./components/Header";
import { EmailScanner } from "./components/EmailScanner";
import { UrlScanner } from "./components/UrlScanner";
import { ReportHistory } from "./components/ReportHistory";
import { getHealth, listReports } from "./api/client";

export default function App() {
  const [activeTab, setActiveTab] = useState("email");
  const [theme, setTheme] = useState(() => {
    return localStorage.getItem("phishguard-theme") || "dark";
  });
  const [apiStatus, setApiStatus] = useState("offline");
  const [reports, setReports] = useState([]);
  const [reportsLoading, setReportsLoading] = useState(false);
  const [toasts, setToasts] = useState([]);

  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    localStorage.setItem("phishguard-theme", theme);
  }, [theme]);

  const notify = useCallback((message, type = "info") => {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`;
    setToasts((prev) => [...prev, { id, message, type }]);
    setTimeout(() => {
      setToasts((prev) => prev.filter((item) => item.id !== id));
    }, 3200);
  }, []);

  const refreshReports = useCallback(async () => {
    setReportsLoading(true);
    try {
      const [health, reportList] = await Promise.all([
        getHealth(),
        listReports(),
      ]);
      setApiStatus(health?.status === "ok" ? "online" : "offline");
      setReports(reportList);
    } catch {
      setApiStatus("offline");
    } finally {
      setReportsLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshReports();
  }, [refreshReports]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  };

  const highCount = reports.filter((r) =>
    r.classification?.toUpperCase().includes("HIGH")
  ).length;
  const avgScore = reports.length
    ? Math.round(reports.reduce((acc, r) => acc + (r.score || 0), 0) / reports.length)
    : 0;

  return (
    <div className="app-shell">
      <Header
        activeTab={activeTab}
        onTabChange={setActiveTab}
        theme={theme}
        onToggleTheme={toggleTheme}
        apiStatus={apiStatus}
        reportsCount={reports.length}
      />

      <div className="telemetry-bar">
        <div className="telemetry-inner">
          <div className="telemetry-items">
            <span className="telemetry-item">
              <Activity size={13} color="var(--accent)" />
              <span>Saved Scans:</span>
              <span className="telemetry-value mono tabular">{reports.length}</span>
            </span>
            <span className="telemetry-item">
              <ShieldAlert size={13} color="var(--risk-high)" />
              <span>High Priority:</span>
              <span className="telemetry-value mono tabular">{highCount}</span>
            </span>
            <span className="telemetry-item">
              <span>Mean Risk:</span>
              <span className="telemetry-value mono tabular">{avgScore}/100</span>
            </span>
          </div>
          <div className="mono" style={{ fontSize: "0.73rem" }}>
            Engine: Header-Isolated Parser + Phishunt Passive Intel
          </div>
        </div>
      </div>

      <main className="main-content">
        {activeTab === "email" && (
          <EmailScanner onReportSaved={refreshReports} onNotify={notify} />
        )}
        {activeTab === "url" && <UrlScanner onNotify={notify} />}
        {activeTab === "reports" && (
          <ReportHistory
            reports={reports}
            loading={reportsLoading}
            onRefresh={refreshReports}
            onNotify={notify}
          />
        )}
      </main>

      {toasts.length > 0 && (
        <div className="toast-container no-print" aria-live="polite">
          {toasts.map((toast) => (
            <div key={toast.id} className={`toast ${toast.type}`}>
              {toast.type === "error" ? (
                <AlertTriangle size={16} color="var(--risk-high)" />
              ) : (
                <CheckCircle2 size={16} color="var(--risk-low)" />
              )}
              <span>{toast.message}</span>
            </div>
          ))}
        </div>
      )}

      <footer className="footer">
        PhishGuard — Defensive Email &amp; URL Security Scanner · Automated
        risk scores assist triage and do not replace manual investigation.
      </footer>
    </div>
  );
}
