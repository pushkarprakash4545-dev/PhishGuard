import { useState } from "react";
import {
  AlertTriangle,
  Info,
  Link2,
  Download,
  Code2,
  ShieldQuestion,
  Printer,
  Copy,
  CheckCircle2,
  Crosshair,
  Paperclip,
  ShieldAlert,
} from "lucide-react";
import { RiskGauge } from "./RiskGauge";
import { AuthMatrix } from "./AuthMatrix";
import { ThreatIntelCard } from "./ThreatIntelCard";
import { downloadReportBlob } from "../api/client";
import { defangUrl, formatTimestamp } from "../utils/security";

export function EmailReportView({ report, savedFiles, reportId, onNotify }) {
  const [showRawJson, setShowRawJson] = useState(false);

  if (!report) return null;

  const findings = report.security_findings || [];
  const observations = report.observations || [];
  const threatIntel = report.threat_intelligence || [];
  const notes = report.important_notes || [];
  const emailInfo = report.email_information || {};
  const extractedUrls = report.extracted_urls || [];
  const attachments = report.attachments || [];
  const spoofedLinks = report.spoofed_links || [];

  const activeReportId =
    reportId ||
    (savedFiles?.json ? savedFiles.json.replace(/\.json$/i, "") : null);

  const iocRows = [
    emailInfo.sender && emailInfo.sender !== "Not found"
      ? { type: "Sender Email", value: emailInfo.sender, risk: "info" }
      : null,
    emailInfo.return_path && emailInfo.return_path !== "Not found"
      ? { type: "Return-Path", value: emailInfo.return_path, risk: "info" }
      : null,
    emailInfo.sender_domain
      ? { type: "Sender Domain", value: emailInfo.sender_domain, risk: "neutral" }
      : null,
    emailInfo.return_path_domain &&
    emailInfo.return_path_domain !== emailInfo.sender_domain
      ? {
          type: "Return-Path Domain",
          value: emailInfo.return_path_domain,
          risk: "medium",
        }
      : null,
    ...extractedUrls.map((url) => ({
      type: "Extracted URL (Defanged)",
      value: defangUrl(url),
      risk: "high",
    })),
    ...attachments.map((att) => ({
      type: `Attachment SHA-256 (${att.filename})`,
      value: att.sha256,
      risk: att.high_risk ? "high" : "neutral",
    })),
  ].filter(Boolean);

  const handleCopyIocs = async () => {
    const lines = iocRows.map((row) => `[${row.type}] ${row.value}`);
    try {
      await navigator.clipboard.writeText(lines.join("\n"));
      onNotify?.(`Copied ${lines.length} defanged IOCs to clipboard.`, "success");
    } catch {
      onNotify?.("Clipboard access unavailable.", "error");
    }
  };

  const handleDownload = async (format) => {
    if (!activeReportId) return;
    try {
      await downloadReportBlob(activeReportId, format);
    } catch (err) {
      onNotify?.(err.message || "Download failed.", "error");
    }
  };

  const pipelineStages = [
    "Header Extraction",
    `MIME & Attachments (${attachments.length})`,
    `URL Intel (${extractedUrls.length})`,
    `Risk Score (${report.risk_assessment?.score ?? 0}/100)`,
  ];

  return (
    <div className="report-stack">
      <div
        className="card"
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 12,
          flexWrap: "wrap",
          padding: "14px 18px",
        }}
      >
        <div>
          <div style={{ fontWeight: 600, fontSize: "0.95rem" }}>
            Investigation Report:{" "}
            <span className="mono">{report.analyzed_file}</span>
          </div>
          <div
            style={{
              fontSize: "0.78rem",
              color: "var(--text-muted)",
              marginTop: 2,
            }}
          >
            {report.generated_at
              ? `Generated ${formatTimestamp(report.generated_at)}`
              : "Live in-memory analysis"}
          </div>
        </div>

        <div className="no-print" style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
          {iocRows.length > 0 && (
            <button type="button" className="btn-secondary" onClick={handleCopyIocs}>
              <Copy size={14} />
              <span>Copy IOCs</span>
            </button>
          )}
          <button
            type="button"
            className="btn-secondary"
            onClick={() => window.print()}
          >
            <Printer size={14} />
            <span>Print / PDF</span>
          </button>
          {activeReportId && (
            <>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => handleDownload("json")}
              >
                <Download size={14} />
                <span>JSON</span>
              </button>
              <button
                type="button"
                className="btn-secondary"
                onClick={() => handleDownload("txt")}
              >
                <Download size={14} />
                <span>TXT</span>
              </button>
            </>
          )}
          <button
            type="button"
            className="btn-secondary"
            onClick={() => setShowRawJson((prev) => !prev)}
          >
            <Code2 size={14} />
            <span>{showRawJson ? "Hide JSON" : "Raw JSON"}</span>
          </button>
        </div>
      </div>

      <div className="pipeline-steps">
        {pipelineStages.map((stage, idx) => (
          <div key={stage} className="pipeline-step done">
            <CheckCircle2 size={15} color="var(--risk-low)" style={{ flexShrink: 0 }} />
            <span>
              <strong className="mono" style={{ marginRight: 5 }}>
                0{idx + 1}
              </strong>
              {stage}
            </span>
          </div>
        ))}
      </div>

      {showRawJson && (
        <div className="card">
          <div className="card-title">
            <Code2 size={16} />
            <span>Raw Structured JSON Payload</span>
          </div>
          <pre className="json-viewer">{JSON.stringify(report, null, 2)}</pre>
        </div>
      )}

      <div className="two-col">
        <RiskGauge riskAssessment={report.risk_assessment} />
        <AuthMatrix
          emailInfo={{
            ...emailInfo,
            analyzed_file: report.analyzed_file,
          }}
          authentication={report.authentication}
        />
      </div>

      <div className="two-col">
        <div className="card">
          <div className="card-title">
            <AlertTriangle size={16} />
            <span>Security Findings ({findings.length})</span>
          </div>
          {findings.length > 0 ? (
            <ul className="signal-list">
              {findings.map((finding, idx) => (
                <li key={idx} className="signal-item finding">
                  <AlertTriangle
                    size={15}
                    color="var(--risk-high)"
                    style={{ flexShrink: 0, marginTop: 2 }}
                  />
                  <span>{finding}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p
              style={{
                margin: 0,
                fontSize: "0.85rem",
                color: "var(--text-secondary)",
              }}
            >
              No configured high-risk email indicators detected.
            </p>
          )}
        </div>

        <div className="card">
          <div className="card-title">
            <Info size={16} />
            <span>Analyst Observations ({observations.length})</span>
          </div>
          {observations.length > 0 ? (
            <ul className="signal-list">
              {observations.map((obs, idx) => (
                <li key={idx} className="signal-item">
                  <Info
                    size={15}
                    color="var(--accent)"
                    style={{ flexShrink: 0, marginTop: 2 }}
                  />
                  <span>{obs}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p
              style={{
                margin: 0,
                fontSize: "0.85rem",
                color: "var(--text-secondary)",
              }}
            >
              No additional observations recorded.
            </p>
          )}
        </div>
      </div>

      {spoofedLinks.length > 0 && (
        <div className="card">
          <div className="card-title">
            <ShieldAlert size={16} color="var(--risk-high)" />
            <span>Deceptive HTML Hyperlinks ({spoofedLinks.length})</span>
          </div>
          <div className="table-wrap">
            <table className="ioc-table">
              <thead>
                <tr>
                  <th>Visible Anchor Text</th>
                  <th>Displayed Domain</th>
                  <th>Actual Destination (Defanged)</th>
                </tr>
              </thead>
              <tbody>
                {spoofedLinks.map((link, idx) => (
                  <tr key={idx}>
                    <td>{link.display_text}</td>
                    <td className="mono">{link.display_domain}</td>
                    <td className="mono" style={{ color: "var(--risk-high)" }}>
                      {defangUrl(link.href)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {attachments.length > 0 && (
        <div className="card">
          <div className="card-title">
            <Paperclip size={16} />
            <span>MIME Attachments &amp; SHA-256 Forensics ({attachments.length})</span>
          </div>
          <div className="table-wrap">
            <table className="ioc-table">
              <thead>
                <tr>
                  <th>Filename</th>
                  <th>MIME Type</th>
                  <th>Size</th>
                  <th>Risk</th>
                  <th>SHA-256 Hash</th>
                </tr>
              </thead>
              <tbody>
                {attachments.map((att, idx) => (
                  <tr key={`${att.sha256}-${idx}`}>
                    <td className="mono">{att.filename}</td>
                    <td className="mono">{att.content_type}</td>
                    <td className="mono tabular">{att.size_bytes} B</td>
                    <td>
                      <span className={`badge ${att.high_risk ? "high" : "low"}`}>
                        {att.high_risk ? "High-Risk Ext" : "Standard"}
                      </span>
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {att.sha256}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {iocRows.length > 0 && (
        <div className="card">
          <div className="card-title">
            <Crosshair size={16} />
            <span>Indicators of Compromise (IOC) Artifact Table</span>
          </div>
          <div className="table-wrap">
            <table className="ioc-table">
              <thead>
                <tr>
                  <th>Indicator Type</th>
                  <th>Defanged Value</th>
                </tr>
              </thead>
              <tbody>
                {iocRows.map((row, idx) => (
                  <tr key={`${row.type}-${idx}`}>
                    <td style={{ width: 240 }}>
                      <span className={`badge ${row.risk}`}>{row.type}</span>
                    </td>
                    <td className="mono" style={{ wordBreak: "break-all" }}>
                      {row.value}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="card">
        <div className="card-title">
          <Link2 size={16} />
          <span>Extracted URLs &amp; Threat Intelligence ({threatIntel.length})</span>
        </div>

        {threatIntel.length > 0 ? (
          <div className="report-stack">
            {threatIntel.map((item, idx) => (
              <ThreatIntelCard
                key={`${item.url}-${idx}`}
                url={item.url}
                result={item.result}
                onNotify={onNotify}
              />
            ))}
          </div>
        ) : (
          <p
            style={{
              margin: 0,
              fontSize: "0.85rem",
              color: "var(--text-secondary)",
            }}
          >
            No HTTP/HTTPS URLs were extracted from this email.
          </p>
        )}
      </div>

      {notes.length > 0 && (
        <div className="card">
          <div className="card-title">
            <ShieldQuestion size={16} />
            <span>Methodology &amp; Analyst Disclaimers</span>
          </div>
          <ul
            style={{
              margin: 0,
              paddingLeft: 18,
              display: "flex",
              flexDirection: "column",
              gap: 6,
              fontSize: "0.82rem",
              color: "var(--text-secondary)",
            }}
          >
            {notes.map((note, idx) => (
              <li key={idx}>{note}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  );
}
