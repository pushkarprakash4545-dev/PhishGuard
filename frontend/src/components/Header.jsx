import {
  ShieldAlert,
  MailSearch,
  Globe,
  FolderClock,
  Crosshair,
  ScrollText,
  Sun,
  Moon,
  ExternalLink,
  LogOut,
} from "lucide-react";

export function Header({
  activeTab,
  onTabChange,
  theme,
  onToggleTheme,
  apiStatus,
  reportsCount,
  user,
  onLogout,
}) {
  return (
    <header className="topbar">
      <div className="topbar-inner">
        <div className="brand">
          <div className="brand-icon" aria-hidden="true">
            <ShieldAlert size={22} />
          </div>
          <div>
            <div className="brand-title">
              <span>PhishGuard</span>
              <span className="brand-version">SOC v3.3</span>
            </div>
            <div className="brand-subtitle">
              MIME Forensics · Threat Intel · RBAC
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Primary Navigation">
          <button
            type="button"
            className={`nav-tab ${activeTab === "email" ? "active" : ""}`}
            onClick={() => onTabChange("email")}
          >
            <MailSearch size={15} />
            <span>Email Scanner</span>
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "url" ? "active" : ""}`}
            onClick={() => onTabChange("url")}
          >
            <Globe size={15} />
            <span>URL Intel</span>
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "reports" ? "active" : ""}`}
            onClick={() => onTabChange("reports")}
          >
            <FolderClock size={15} />
            <span>History</span>
            <span className="tab-count">{reportsCount}</span>
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "iocs" ? "active" : ""}`}
            onClick={() => onTabChange("iocs")}
          >
            <Crosshair size={15} />
            <span>IOC Index</span>
          </button>
          {user?.role === "admin" && (
            <button
              type="button"
              className={`nav-tab ${activeTab === "audit" ? "active" : ""}`}
              onClick={() => onTabChange("audit")}
            >
              <ScrollText size={15} />
              <span>Audit Log</span>
            </button>
          )}
        </nav>

        <div className="topbar-actions">
          <div
            className="status-pill"
            title={
              apiStatus === "online"
                ? "FastAPI + SQLite connected"
                : "Backend API unreachable"
            }
          >
            <span
              className={`status-dot ${
                apiStatus === "online" ? "online" : "offline"
              }`}
            />
            <span>{apiStatus === "online" ? "Online" : "Offline"}</span>
          </div>

          {user && (
            <div className="status-pill" title={`Signed in as ${user.username}`}>
              <span className="mono">{user.username}</span>
              <span
                className={`badge ${user.role === "admin" ? "high" : "info"}`}
                style={{ fontSize: "0.64rem", padding: "1px 6px" }}
              >
                {user.role}
              </span>
            </div>
          )}

          <a
            href="/docs"
            target="_blank"
            rel="noreferrer"
            className="icon-btn"
            title="Open FastAPI Swagger Documentation"
          >
            <span>API Docs</span>
            <ExternalLink size={13} />
          </a>

          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-label="Toggle color theme"
            title={`Switch to ${theme === "dark" ? "light" : "dark"} mode`}
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>

          {user && (
            <button
              type="button"
              className="icon-btn"
              onClick={onLogout}
              title="Sign out"
            >
              <LogOut size={14} />
            </button>
          )}
        </div>
      </div>
    </header>
  );
}
