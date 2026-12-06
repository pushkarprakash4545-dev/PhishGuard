import { Activity, ShieldAlert, AlertTriangle, ShieldCheck, BarChart3 } from "lucide-react";

export function SocAnalytics({ reports = [] }) {
  const total = reports.length;
  const highCount = reports.filter((r) =>
    r.classification?.toUpperCase().includes("HIGH")
  ).length;
  const mediumCount = reports.filter((r) =>
    r.classification?.toUpperCase().includes("MEDIUM")
  ).length;
  const lowCount = reports.filter((r) =>
    r.classification?.toUpperCase().includes("LOW")
  ).length;

  const avgScore = total
    ? Math.round(reports.reduce((acc, r) => acc + (r.score || 0), 0) / total)
    : 0;
  const totalUrls = reports.reduce((acc, r) => acc + (r.url_count || 0), 0);

  const pct = (count) => (total ? Math.round((count / total) * 100) : 0);

  // Chronological order (oldest -> newest) for the last 14 scans
  const trendData = [...reports].slice(0, 14).reverse();
  const chartW = 340;
  const chartH = 100;
  const padX = 14;
  const padY = 12;

  const points = trendData.map((item, idx) => {
    const x =
      trendData.length === 1
        ? chartW / 2
        : padX + (idx / (trendData.length - 1)) * (chartW - padX * 2);
    const y =
      padY + (1 - Math.max(0, Math.min(100, item.score || 0)) / 100) * (chartH - padY * 2);
    return { x, y, item };
  });

  const linePath = points
    .map((p, idx) => `${idx === 0 ? "M" : "L"} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`)
    .join(" ");

  const areaPath =
    points.length > 0
      ? `${linePath} L ${points[points.length - 1].x.toFixed(1)} ${chartH - padY} L ${points[0].x.toFixed(1)} ${chartH - padY} Z`
      : "";

  const authSummary = ["spf", "dkim", "dmarc"].map((proto) => {
    const pass = reports.filter((r) => (r[proto] || "").toLowerCase() === "pass").length;
    const fail = reports.filter((r) =>
      ["fail", "softfail"].includes((r[proto] || "").toLowerCase())
    ).length;
    return {
      label: proto.toUpperCase(),
      pass,
      fail,
      missing: Math.max(0, total - pass - fail),
    };
  });

  return (
    <div className="report-stack">
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-head">
            <span>Total Investigations</span>
            <Activity size={15} color="var(--accent)" />
          </div>
          <div className="kpi-number tabular">{total}</div>
          <div className="kpi-sub tabular">{totalUrls} URLs analyzed across scans</div>
        </div>

        <div className="kpi-card high">
          <div className="kpi-head">
            <span>High Priority</span>
            <ShieldAlert size={15} color="var(--risk-high)" />
          </div>
          <div className="kpi-number tabular" style={{ color: "var(--risk-high)" }}>
            {highCount}
          </div>
          <div className="kpi-sub tabular">{pct(highCount)}% of total scans</div>
        </div>

        <div className="kpi-card medium">
          <div className="kpi-head">
            <span>Medium Priority</span>
            <AlertTriangle size={15} color="var(--risk-medium)" />
          </div>
          <div className="kpi-number tabular" style={{ color: "var(--risk-medium)" }}>
            {mediumCount}
          </div>
          <div className="kpi-sub tabular">{pct(mediumCount)}% of total scans</div>
        </div>

        <div className="kpi-card low">
          <div className="kpi-head">
            <span>Avg Risk Score</span>
            <ShieldCheck size={15} color="var(--risk-low)" />
          </div>
          <div className="kpi-number tabular">
            {avgScore}
            <span style={{ fontSize: "0.95rem", color: "var(--text-muted)" }}>/100</span>
          </div>
          <div className="kpi-sub tabular">{lowCount} low-priority scans</div>
        </div>
      </div>

      {total > 0 && (
        <div className="analytics-grid">
          <div className="card">
            <div className="card-title">
              <BarChart3 size={16} />
              <span>Risk Priority Distribution</span>
            </div>

            <div className="stacked-bar" aria-label="Risk priority distribution">
              <div
                className="stacked-seg"
                style={{ width: `${pct(highCount)}%`, backgroundColor: "var(--risk-high)" }}
              />
              <div
                className="stacked-seg"
                style={{ width: `${pct(mediumCount)}%`, backgroundColor: "var(--risk-medium)" }}
              />
              <div
                className="stacked-seg"
                style={{ width: `${pct(lowCount)}%`, backgroundColor: "var(--risk-low)" }}
              />
            </div>

            <div className="legend-list">
              <div className="legend-row">
                <div className="legend-left">
                  <span className="legend-dot" style={{ background: "var(--risk-high)" }} />
                  <span>High Review Priority (60–100)</span>
                </div>
                <span className="mono tabular">
                  {highCount} ({pct(highCount)}%)
                </span>
              </div>
              <div className="legend-row">
                <div className="legend-left">
                  <span className="legend-dot" style={{ background: "var(--risk-medium)" }} />
                  <span>Medium Review Priority (30–59)</span>
                </div>
                <span className="mono tabular">
                  {mediumCount} ({pct(mediumCount)}%)
                </span>
              </div>
              <div className="legend-row">
                <div className="legend-left">
                  <span className="legend-dot" style={{ background: "var(--risk-low)" }} />
                  <span>Low Review Priority (0–29)</span>
                </div>
                <span className="mono tabular">
                  {lowCount} ({pct(lowCount)}%)
                </span>
              </div>
            </div>
          </div>

          <div className="card">
            <div className="card-title">
              <Activity size={16} />
              <span>Risk Score Trend (Latest {trendData.length})</span>
            </div>

            <svg
              viewBox={`0 0 ${chartW} ${chartH}`}
              style={{ width: "100%", height: 112, display: "block" }}
            >
              <defs>
                <linearGradient id="pgTrendFill" x1="0" x2="0" y1="0" y2="1">
                  <stop offset="0%" stopColor="var(--accent)" stopOpacity="0.32" />
                  <stop offset="100%" stopColor="var(--accent)" stopOpacity="0.02" />
                </linearGradient>
              </defs>
              <line
                x1={padX}
                y1={padY + (1 - 0.6) * (chartH - padY * 2)}
                x2={chartW - padX}
                y2={padY + (1 - 0.6) * (chartH - padY * 2)}
                stroke="var(--risk-high)"
                strokeDasharray="3 3"
                strokeOpacity="0.45"
              />
              <line
                x1={padX}
                y1={padY + (1 - 0.3) * (chartH - padY * 2)}
                x2={chartW - padX}
                y2={padY + (1 - 0.3) * (chartH - padY * 2)}
                stroke="var(--risk-medium)"
                strokeDasharray="3 3"
                strokeOpacity="0.4"
              />
              {areaPath && <path d={areaPath} fill="url(#pgTrendFill)" />}
              {linePath && (
                <path
                  d={linePath}
                  fill="none"
                  stroke="var(--accent)"
                  strokeWidth="2.2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                />
              )}
              {points.map((p, idx) => {
                const color =
                  p.item.score >= 60
                    ? "var(--risk-high)"
                    : p.item.score >= 30
                      ? "var(--risk-medium)"
                      : "var(--risk-low)";
                return (
                  <circle
                    key={p.item.id || idx}
                    cx={p.x}
                    cy={p.y}
                    r="3.8"
                    fill={color}
                    stroke="var(--bg-surface)"
                    strokeWidth="1.5"
                  >
                    <title>{`${p.item.analyzed_file}: ${p.item.score}/100`}</title>
                  </circle>
                );
              })}
            </svg>
            <div style={{ fontSize: "0.73rem", color: "var(--text-muted)", marginTop: 4 }}>
              Dashed thresholds at 30 (Medium) and 60 (High). Hover points for details.
            </div>
          </div>

          <div className="card">
            <div className="card-title">
              <ShieldCheck size={16} />
              <span>Authentication Health</span>
            </div>
            <div className="score-bars" style={{ marginTop: 4 }}>
              {authSummary.map((row) => (
                <div key={row.label}>
                  <div className="bar-row-head">
                    <span className="mono">{row.label}</span>
                    <span className="mono tabular" style={{ fontSize: "0.74rem" }}>
                      {row.pass} pass · {row.fail} fail · {row.missing} n/a
                    </span>
                  </div>
                  <div className="stacked-bar" style={{ height: 8 }}>
                    <div
                      className="stacked-seg"
                      style={{
                        width: `${pct(row.pass)}%`,
                        backgroundColor: "var(--risk-low)",
                      }}
                    />
                    <div
                      className="stacked-seg"
                      style={{
                        width: `${pct(row.fail)}%`,
                        backgroundColor: "var(--risk-high)",
                      }}
                    />
                    <div
                      className="stacked-seg"
                      style={{
                        width: `${pct(row.missing)}%`,
                        backgroundColor: "var(--border-strong)",
                      }}
                    />
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
