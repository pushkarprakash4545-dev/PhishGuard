import { useCallback, useEffect, useState } from "react";
import { ScrollText, RefreshCw } from "lucide-react";
import { listAuditLogs } from "../api/client";
import { formatTimestamp } from "../utils/security";

export function AuditLogView({ onNotify }) {
  const [logs, setLogs] = useState([]);
  const [loading, setLoading] = useState(false);

  const loadLogs = useCallback(async () => {
    setLoading(true);
    try {
      const data = await listAuditLogs();
      setLogs(data);
    } catch (err) {
      onNotify?.(err.message || "Failed to load audit logs.", "error");
    } finally {
      setLoading(false);
    }
  }, [onNotify]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  return (
    <div className="report-stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">Security Audit Log (Admin)</h1>
          <p className="section-desc">
            Immutable trail of authentication attempts, email/URL scans, and
            report deletions.
          </p>
        </div>

        <button type="button" className="btn-secondary" onClick={loadLogs} disabled={loading}>
          <RefreshCw size={14} className={loading ? "spin" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="card">
        {logs.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">
              <ScrollText size={24} />
            </div>
            <p style={{ margin: 0 }}>No audit events recorded yet.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="ioc-table">
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Actor</th>
                  <th>Role</th>
                  <th>Action</th>
                  <th>Target</th>
                  <th>Detail</th>
                  <th>Client IP</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => {
                  const tone = entry.action.includes("FAIL") || entry.action.includes("DELETE")
                    ? "high"
                    : entry.action.includes("SCAN")
                      ? "info"
                      : "low";
                  return (
                    <tr key={entry.id}>
                      <td style={{ color: "var(--text-secondary)", whiteSpace: "nowrap" }}>
                        {formatTimestamp(entry.created_at)}
                      </td>
                      <td className="mono">{entry.username}</td>
                      <td>
                        <span className="badge neutral">{entry.role}</span>
                      </td>
                      <td>
                        <span className={`badge ${tone} mono`}>{entry.action}</span>
                      </td>
                      <td className="mono" style={{ wordBreak: "break-all" }}>
                        {entry.target || "—"}
                      </td>
                      <td>{entry.detail || "—"}</td>
                      <td className="mono">{entry.ip_address}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
