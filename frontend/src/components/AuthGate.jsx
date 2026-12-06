import { useState } from "react";
import { ShieldAlert, LogIn, UserPlus, Loader2, KeyRound, Sun, Moon } from "lucide-react";
import { loginUser, registerUser, setStoredToken } from "../api/client";

export function AuthGate({ onAuthenticated, theme, onToggleTheme }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  const handleSubmit = async (event) => {
    event.preventDefault();
    setError("");
    setLoading(true);
    try {
      const response =
        mode === "login"
          ? await loginUser({ username: username.trim(), password })
          : await registerUser({
              username: username.trim(),
              email: email.trim(),
              password,
            });
      setStoredToken(response.access_token);
      onAuthenticated(response.user);
    } catch (err) {
      setError(err.message || "Authentication failed.");
    } finally {
      setLoading(false);
    }
  };

  const quickLogin = async (demoUser, demoPass) => {
    setError("");
    setLoading(true);
    try {
      const response = await loginUser({ username: demoUser, password: demoPass });
      setStoredToken(response.access_token);
      onAuthenticated(response.user);
    } catch (err) {
      setError(err.message || "Demo login failed.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div
      style={{
        minHeight: "100vh",
        display: "grid",
        placeItems: "center",
        padding: 24,
      }}
    >
      <div style={{ width: "100%", maxWidth: 440 }}>
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            marginBottom: 18,
          }}
        >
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
                Authenticated Security Operations Portal
              </div>
            </div>
          </div>

          <button
            type="button"
            className="icon-btn"
            onClick={onToggleTheme}
            aria-label="Toggle theme"
          >
            {theme === "dark" ? <Sun size={15} /> : <Moon size={15} />}
          </button>
        </div>

        <div className="card">
          <div className="nav-tabs" style={{ marginBottom: 18, width: "100%" }}>
            <button
              type="button"
              className={`nav-tab ${mode === "login" ? "active" : ""}`}
              style={{ flex: 1, justifyContent: "center" }}
              onClick={() => {
                setMode("login");
                setError("");
              }}
            >
              <LogIn size={15} />
              <span>Sign In</span>
            </button>
            <button
              type="button"
              className={`nav-tab ${mode === "register" ? "active" : ""}`}
              style={{ flex: 1, justifyContent: "center" }}
              onClick={() => {
                setMode("register");
                setError("");
              }}
            >
              <UserPlus size={15} />
              <span>Register Analyst</span>
            </button>
          </div>

          <form onSubmit={handleSubmit} className="report-stack" style={{ gap: 12 }}>
            <div>
              <label
                htmlFor="auth-username"
                style={{ display: "block", fontSize: "0.78rem", color: "var(--text-muted)", marginBottom: 5 }}
              >
                Username
              </label>
              <input
                id="auth-username"
                type="text"
                className="text-input mono"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="analyst"
                required
              />
            </div>

            {mode === "register" && (
              <div>
                <label
                  htmlFor="auth-email"
                  style={{ display: "block", fontSize: "0.78rem", color: "var(--text-muted)", marginBottom: 5 }}
                >
                  Email
                </label>
                <input
                  id="auth-email"
                  type="email"
                  className="text-input"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@example.com"
                  required
                />
              </div>
            )}

            <div>
              <label
                htmlFor="auth-password"
                style={{ display: "block", fontSize: "0.78rem", color: "var(--text-muted)", marginBottom: 5 }}
              >
                Password {mode === "register" && "(min 8 characters)"}
              </label>
              <input
                id="auth-password"
                type="password"
                className="text-input"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••••••"
                required
              />
            </div>

            {error && <div className="alert-banner error" style={{ margin: 0 }}>{error}</div>}

            <button type="submit" className="btn-primary" disabled={loading}>
              {loading ? (
                <>
                  <Loader2 size={16} className="spin" />
                  <span>Authenticating...</span>
                </>
              ) : mode === "login" ? (
                <>
                  <KeyRound size={16} />
                  <span>Sign In to SOC</span>
                </>
              ) : (
                <>
                  <UserPlus size={16} />
                  <span>Create Analyst Account</span>
                </>
              )}
            </button>
          </form>

          <div
            style={{
              marginTop: 18,
              paddingTop: 14,
              borderTop: "1px solid var(--border)",
            }}
          >
            <div style={{ fontSize: "0.75rem", color: "var(--text-muted)", marginBottom: 8 }}>
              Quick Local Demo Credentials (RBAC):
            </div>
            <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
              <button
                type="button"
                className="btn-secondary"
                style={{ flex: 1, justifyContent: "center" }}
                disabled={loading}
                onClick={() => quickLogin("analyst", "Analyst@123!")}
              >
                Demo Analyst
              </button>
              <button
                type="button"
                className="btn-secondary"
                style={{ flex: 1, justifyContent: "center" }}
                disabled={loading}
                onClick={() => quickLogin("admin", "Admin@123!")}
              >
                Demo Admin
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
