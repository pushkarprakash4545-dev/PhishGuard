import {
  ShieldAlert,
  MailSearch,
  Globe,
  FolderClock,
  Sun,
  Moon,
  ExternalLink,
} from "lucide-react";

export function Header({
  activeTab,
  onTabChange,
  theme,
  onToggleTheme,
  apiStatus,
  reportsCount,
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
              <span className="brand-version">SOC v3.2</span>
            </div>
            <div className="brand-subtitle">
              Email Forensics &amp; URL Threat Intelligence
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Primary Navigation">
          <button
            type="button"
            className={`nav-tab ${activeTab === "email" ? "active" : ""}`}
            onClick={() => onTabChange("email")}
          >
            <MailSearch size={16} />
            <span>Email Scanner</span>
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "url" ? "active" : ""}`}
            onClick={() => onTabChange("url")}
          >
            <Globe size={16} />
            <span>URL Threat Intel</span>
          </button>
          <button
            type="button"
            className={`nav-tab ${activeTab === "reports" ? "active" : ""}`}
            onClick={() => onTabChange("reports")}
          >
            <FolderClock size={16} />
            <span>Report History</span>
            <span className="tab-count">{reportsCount}</span>
          </button>
        </nav>

        <div className="topbar-actions">
          <div
            className="status-pill"
            title={
              apiStatus === "online"
                ? "FastAPI backend connected"
                : "Backend API unreachable"
            }
          >
            <span
              className={`status-dot ${
                apiStatus === "online" ? "online" : "offline"
              }`}
            />
            <span>API {apiStatus === "online" ? "Online" : "Offline"}</span>
          </div>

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
            <span>{theme === "dark" ? "Light" : "Dark"}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
