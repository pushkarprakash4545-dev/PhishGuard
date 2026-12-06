import { MailCheck, AlertCircle } from "lucide-react";
import { getAuthTone } from "../utils/security";

export function AuthMatrix({ emailInfo = {}, authentication = {} }) {
  const senderDomain = emailInfo.sender_domain;
  const returnPathDomain = emailInfo.return_path_domain;
  const domainsDiffer =
    senderDomain && returnPathDomain && senderDomain !== returnPathDomain;

  const authRows = [
    { label: "SPF", value: authentication.spf || "not found" },
    { label: "DKIM", value: authentication.dkim || "not found" },
    { label: "DMARC", value: authentication.dmarc || "not found" },
  ];

  return (
    <div className="card">
      <div className="card-title">
        <MailCheck size={16} />
        <span>Header &amp; Authentication Forensics</span>
      </div>

      <div className="kv-list">
        <div className="kv-row">
          <span className="kv-label">Analyzed Source</span>
          <span className="kv-value mono">
            {emailInfo.analyzed_file || "—"}
          </span>
        </div>
        <div className="kv-row">
          <span className="kv-label">Subject</span>
          <span className="kv-value">{emailInfo.subject || "Not found"}</span>
        </div>
        <div className="kv-row">
          <span className="kv-label">From (Sender)</span>
          <span className="kv-value mono">{emailInfo.sender || "Not found"}</span>
        </div>
        <div className="kv-row">
          <span className="kv-label">Return-Path</span>
          <span className="kv-value mono">
            {emailInfo.return_path || "Not found"}
          </span>
        </div>
      </div>

      {domainsDiffer && (
        <div className="alert-banner warning" style={{ marginTop: 12, marginBottom: 0 }}>
          <AlertCircle size={16} style={{ flexShrink: 0, marginTop: 1 }} />
          <div>
            <strong>Domain Alignment Observation:</strong> Sender domain (
            <span className="mono">{senderDomain}</span>) differs from
            Return-Path domain (
            <span className="mono">{returnPathDomain}</span>).
          </div>
        </div>
      )}

      <div className="auth-grid">
        {authRows.map((row) => (
          <div key={row.label} className="auth-box">
            <div className="auth-name">{row.label}</div>
            <span className={`badge ${getAuthTone(row.value)}`}>
              {row.value}
            </span>
          </div>
        ))}
      </div>
    </div>
  );
}
