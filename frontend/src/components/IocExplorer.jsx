import { useCallback, useEffect, useState } from "react";
import { Crosshair, Search, RefreshCw, Copy } from "lucide-react";
import { searchIocs } from "../api/client";
import { formatTimestamp, getClassificationTone } from "../utils/security";

export function IocExplorer({ onNotify }) {
  const [query, setQuery] = useState("");
  const [iocType, setIocType] = useState("ALL");
  const [iocs, setIocs] = useState([]);
  const [loading, setLoading] = useState(false);

  const loadIocs = useCallback(async () => {
    setLoading(true);
    try {
      const data = await searchIocs({ q: query.trim(), iocType });
      setIocs(data);
    } catch (err) {
      onNotify?.(err.message || "Failed to load IOCs.", "error");
    } finally {
      setLoading(false);
    }
  }, [query, iocType, onNotify]);

  useEffect(() => {
    loadIocs();
  }, [loadIocs]);

  const handleCopy = async (val) => {
    try {
      await navigator.clipboard.writeText(val);
      onNotify?.("IOC copied to clipboard.", "success");
    } catch {
      // ignore
    }
  };

  return (
    <div className="report-stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">Indexed IOC Explorer</h1>
          <p className="section-desc">
            Search all senders, domains, defanged URLs, and attachment SHA-256
            hashes indexed in SQLite across scan reports.
          </p>
        </div>

        <button type="button" className="btn-secondary" onClick={loadIocs} disabled={loading}>
          <RefreshCw size={14} className={loading ? "spin" : ""} />
          <span>Refresh</span>
        </button>
      </div>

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
          <div style={{ position: "relative", flex: "1 1 260px", maxWidth: 420 }}>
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
              className="text-input mono"
              style={{ paddingLeft: 36 }}
              placeholder="Search URL, domain, sender, or SHA-256..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
          </div>

          <div className="sample-chips" style={{ margin: 0 }}>
            {["ALL", "url", "domain", "sender", "sha256"].map((kind) => (
              <button
                key={kind}
                type="button"
                className="chip-btn mono"
                style={
                  iocType === kind
                    ? {
                        borderColor: "var(--accent)",
                        color: "var(--accent)",
                        background: "var(--accent-soft)",
                      }
                    : undefined
                }
                onClick={() => setIocType(kind)}
              >
                {kind.toUpperCase()}
              </button>
            ))}
          </div>
        </div>

        {iocs.length === 0 ? (
          <div className="empty-state">
            <div className="empty-icon">
              <Crosshair size={24} />
            </div>
            <p style={{ margin: 0 }}>No indexed IOCs match your filter.</p>
          </div>
        ) : (
          <div className="table-wrap">
            <table className="ioc-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Defanged Indicator</th>
                  <th>Source Email</th>
                  <th>Priority</th>
                  <th>Indexed</th>
                  <th>Copy</th>
                </tr>
              </thead>
              <tbody>
                {iocs.map((ioc) => (
                  <tr key={ioc.id}>
                    <td>
                      <span className="badge info mono">{ioc.ioc_type}</span>
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {ioc.defanged_value}
                    </td>
                    <td className="mono">{ioc.analyzed_file}</td>
                    <td>
                      <span className={`badge ${getClassificationTone(ioc.classification)}`}>
                        {ioc.classification}
                      </span>
                    </td>
                    <td style={{ color: "var(--text-secondary)" }}>
                      {formatTimestamp(ioc.generated_at)}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="icon-btn"
                        style={{ padding: "4px 8px" }}
                        onClick={() => handleCopy(ioc.defanged_value)}
                        title="Copy defanged indicator"
                      >
                        <Copy size={13} />
                      </button>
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
