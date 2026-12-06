import { useCallback, useEffect, useState } from "react";
import { ShieldAlert, CheckCircle2, AlertTriangle, Activity, Database } from "lucide-react";
import { Header } from "./components/Header";
import { AuthGate } from "./components/AuthGate";
import { EmailScanner } from "./components/EmailScanner";
import { UrlScanner } from "./components/UrlScanner";
import { ReportHistory } from "./components/ReportHistory";
import { IocExplorer } from "./components/IocExplorer";
import { AuditLogView } from "./components/AuditLogView";
import {
  getHealth,
  getMe,
  getStoredToken,
  listReports,
  setStoredToken,
  setUnauthorizedHandler,
} from "./api/client";

export default function App() {
  const [activeTab, setActiveTab] = useState("email");
  const [theme, setTheme] = useState(() => {
    return localStorage.getItem("phishguard-theme") || "dark";
  });
  const [user, setUser] = useState(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [apiStatus, setApiStatus] = useState("offline");
  const [iocsCount, setIocsCount] = useState(0);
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

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      notify("Session expired. Please sign in again.", "error");
    });
  }, [notify]);

  useEffect(() => {
    const token = getStoredToken();
    if (!token) {
      setAuthChecked(true);
      return;
    }
    getMe()
      .then((profile) => setUser(profile))
      .catch(() => setStoredToken(""))
      .finally(() => setAuthChecked(true));
  }, []);

  const refreshReports = useCallback(async () => {
    if (!user) return;
    setReportsLoading(true);
    try {
      const [health, reportList] = await Promise.all([
        getHealth(),
        listReports(),
      ]);
      setApiStatus(health?.status === "ok" ? "online" : "offline");
      setIocsCount(health?.iocs_count || 0);
      setReports(reportList);
    } catch {
      setApiStatus("offline");
    } finally {
      setReportsLoading(false);
    }
  }, [user]);

  useEffect(() => {
    if (user) {
      refreshReports();
    }
  }, [user, refreshReports]);

  const toggleTheme = () => {
    setTheme((prev) => (prev === "dark" ? "light" : "dark"));
  };

  const handleLogout = () => {
    setStoredToken("");
    setUser(null);
    setReports([]);
    setActiveTab("email");
  };

  if (!authChecked) {
    return (
      <div style={{ minHeight: "100vh", display: "grid", placeItems: "center" }}>
        <div className="mono" style={{ color: "var(--text-secondary)" }}>
          Initializing PhishGuard SOC...
        </div>
      </div>
    );
  }

  if (!user) {
    return (
      <AuthGate
        onAuthenticated={(profile) => {
          setUser(profile);
          notify(`Signed in as ${profile.username} (${profile.role})`, "success");
        }}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    );
  }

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
        user={user}
        onLogout={handleLogout}
      />

      <div className="telemetry-bar">
        <div className="telemetry-inner">
          <div className="telemetry-items">
            <span className="telemetry-item">
              <Activity size={13} color="var(--accent)" />
              <span>Scans:</span>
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
            <span className="telemetry-item">
              <Database size={13} color="var(--accent)" />
              <span>Indexed IOCs:</span>
              <span className="telemetry-value mono tabular">{iocsCount}</span>
            </span>
          </div>
          <div className="mono" style={{ fontSize: "0.73rem" }}>
            SQLite + JWT RBAC + MIME Forensics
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
            user={user}
          />
        )}
        {activeTab === "iocs" && <IocExplorer onNotify={notify} />}
        {activeTab === "audit" && user.role === "admin" && (
          <AuditLogView onNotify={notify} />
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
