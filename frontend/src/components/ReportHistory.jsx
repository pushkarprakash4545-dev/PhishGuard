import { useState } from "react";
import {
  FolderClock,
  Search,
  Download,
  Trash2,
  ArrowLeft,
  RefreshCw,
} from "lucide-react";
import {
  deleteReport,
  downloadReportBlob,
  getReport,
} from "../api/client";
import {
  formatTimestamp,
  getAuthTone,
  getClassificationTone,
} from "../utils/security";
import { EmailReportView } from "./EmailReportView";
import { SocAnalytics } from "./SocAnalytics";

export function ReportHistory({ reports, loading, onRefresh, onNotify, user }) {
  const [search, setSearch] = useState("");
  const [priorityFilter, setPriorityFilter] = useState("ALL");
  const [sortBy, setSortBy] = useState("newest");
  const [selectedReport, setSelectedReport] = useState(null);
  const [selectedId, setSelectedId] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [error, setError] = useState("");

  const isAdmin = user?.role === "admin";

  const handleOpenReport = async (reportId) => {
    setDetailLoading(true);
    setError("");
    try {
      const fullReport = await getReport(reportId);
      setSelectedReport(fullReport);
      setSelectedId(reportId);
    } catch (err) {
      setError(err.message || "Failed to load report.");
    } finally {
      setDetailLoading(false);
    }
  };

  const handleDownload = async (event, reportId, format) => {
    event.stopPropagation();
    try {
      await downloadReportBlob(reportId, format);
    } catch (err) {
      onNotify?.(err.message || "Download failed.", "error");
    }
  };

  const handleDelete = async (event, reportId) => {
    event.stopPropagation();
    try {
      await deleteReport(reportId);
      if (selectedId === reportId) {
        setSelectedId(null);
        setSelectedReport(null);
      }
      onNotify?.("Report deleted.", "success");
      onRefresh();
    } catch (err) {
      const msg = err.message || "Failed to delete report.";
      setError(msg);
      onNotify?.(msg, "error");
    }
  };

  if (selectedReport) {
    return (
      <div className="report-stack">
        <div className="no-print" style={{ display: "flex", alignItems: "center", gap: 12 }}>
          <button
            type="button"
            className="btn-secondary"
            onClick={() => {
              setSelectedReport(null);
              setSelectedId(null);
            }}
          >
            <ArrowLeft size={15} />
            <span>Back to SOC Analytics &amp; History</span>
          </button>
        </div>

        <EmailReportView
          report={selectedReport}
          reportId={selectedId}
          onNotify={onNotify}
        />
      </div>
    );
  }

  const filteredReports = reports
    .filter((item) => {
      const matchesPriority =
        priorityFilter === "ALL" ||
        item.classification.toUpperCase().includes(priorityFilter);

      const q = search.trim().toLowerCase();
      const matchesSearch =
        !q ||
        item.analyzed_file.toLowerCase().includes(q) ||
        item.sender.toLowerCase().includes(q) ||
        (item.subject || "").toLowerCase().includes(q);

      return matchesPriority && matchesSearch;
    })
    .sort((a, b) => {
      if (sortBy === "highest") return (b.score || 0) - (a.score || 0);
      if (sortBy === "lowest") return (a.score || 0) - (b.score || 0);
      return 0;
    });

  return (
    <div className="report-stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">SOC Analytics &amp; Report History</h1>
          <p className="section-desc">
            Threat metrics, authentication health, and SQLite-indexed reports.
          </p>
        </div>

        <button
          type="button"
          className="btn-secondary"
          onClick={onRefresh}
          disabled={loading}
        >
          <RefreshCw size={14} className={loading ? "spin" : ""} />
          <span>Refresh</span>
        </button>
      </div>

      <SocAnalytics reports={reports} />

      <div className="card">
        <div
          style={{
            display: "flex",
            justifyContent: "space-between",
            alignItems: "center",
            gap: 12,
            flexWrap: "wrap",
            marginBottom: 16,
          }}
        >
          <div
            style={{
              position: "relative",
              flex: "1 1 240px",
              maxWidth: 360,
            }}
          >
            <Search
              size={15}
              style={{
                position: "absolute",
                left: 12,
                top: "50%",
                transform: "translateY(-50%)",
                color: "var(--text-muted)",
              }}
            />
            <input
              type="text"
              className="text-input"
              style={{ paddingLeft: 36 }}
              placeholder="Filter by file, sender, or subject..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
            />
          </div>

          <div style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap" }}>
            <div className="sample-chips" style={{ margin: 0 }}>
              {["ALL", "HIGH", "MEDIUM", "LOW"].map((level) => (
                <button
                  key={level}
                  type="button"
                  className="chip-btn"
                  style={
                    priorityFilter === level
                      ? {
                          borderColor: "var(--accent)",
                          color: "var(--accent)",
                          background: "var(--accent-soft)",
                        }
                      : undefined
                  }
                  onClick={() => setPriorityFilter(level)}
                >
                  {level === "ALL" ? "All" : level}
                </button>
              ))}
            </div>

            <select
              className="text-input"
              style={{ width: "auto", padding: "6px 10px", fontSize: "0.8rem" }}
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value)}
              aria-label="Sort reports"
            >
              <option value="newest">Sort: Newest</option>
              <option value="highest">Sort: Highest Risk</option>
              <option value="lowest">Sort: Lowest Risk</option>
            </select>
          </div>
        </div>

        {error && <div className="alert-banner error">{error}</div>}

        {detailLoading ? (
          <div className="empty-state">Loading report details...</div>
        ) : filteredReports.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">
              <FolderClock size={24} />
            </div>
            <p style={{ margin: 0 }}>
              No matching reports found. Run an email scan to generate reports.
            </p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="reports-table">
              <thead>
                <tr>
                  <th>Source File</th>
                  <th>Sender</th>
                  <th>Auth (SPF/DKIM/DMARC)</th>
                  <th>Score</th>
                  <th>Classification</th>
                  <th>URLs</th>
                  <th>Generated</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredReports.map((item) => (
                  <tr key={item.id} onClick={() => handleOpenReport(item.id)}>
                    <td className="mono">{item.analyzed_file}</td>
                    <td className="mono">{item.sender}</td>
                    <td>
                      <div style={{ display: "flex", gap: 4 }}>
                        {["spf", "dkim", "dmarc"].map((k) => (
                          <span
                            key={k}
                            className={`badge ${getAuthTone(item[k])}`}
                            style={{ fontSize: "0.65rem", padding: "2px 6px" }}
                            title={`${k.toUpperCase()}: ${item[k]}`}
                          >
                            {k.toUpperCase()}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="mono tabular" style={{ fontWeight: 600 }}>
                      {item.score}/100
                    </td>
                    <td>
                      <span
                        className={`badge ${getClassificationTone(
                          item.classification
                        )}`}
                      >
                        {item.classification}
                      </span>
                    </td>
                    <td className="mono tabular">{item.url_count}</td>
                    <td style={{ color: "var(--text-secondary)" }}>
                      {formatTimestamp(item.generated_at)}
                    </td>
                    <td onClick={(e) => e.stopPropagation()}>
                      <div style={{ display: "flex", gap: 6 }}>
                        <button
                          type="button"
                          className="btn-secondary"
                          style={{ padding: "5px 8px", fontSize: "0.75rem" }}
                          onClick={(e) => handleDownload(e, item.id, "json")}
                          title="Download JSON"
                        >
                          <Download size={13} />
                          <span>JSON</span>
                        </button>
                        {item.txt_filename && (
                          <button
                            type="button"
                            className="btn-secondary"
                            style={{ padding: "5px 8px", fontSize: "0.75rem" }}
                            onClick={(e) => handleDownload(e, item.id, "txt")}
                            title="Download TXT"
                          >
                            <Download size={13} />
                            <span>TXT</span>
                          </button>
                        )}
                        {isAdmin && (
                          <button
                            type="button"
                            className="btn-danger"
                            onClick={(e) => handleDelete(e, item.id)}
                            title="Delete report (Admin)"
                          >
                            <Trash2 size={13} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
