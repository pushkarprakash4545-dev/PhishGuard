import { useEffect, useRef, useState } from "react";
import {
  Upload,
  Play,
  Loader2,
  FileText,
  Sparkles,
  AlertTriangle,
  CheckCircle2,
} from "lucide-react";
import { getSamples, scanEmailFile, scanEmailText } from "../api/client";
import { EmailReportView } from "./EmailReportView";

const SCAN_STAGES = [
  "Parsing Email Headers",
  "Evaluating SPF / DKIM / DMARC",
  "Querying Phishunt API",
  "Calculating Risk Score",
];

export function EmailScanner({ onReportSaved, onNotify }) {
  const [samples, setSamples] = useState([]);
  const [emailText, setEmailText] = useState("");
  const [filename, setFilename] = useState("pasted_email.txt");
  const [selectedFile, setSelectedFile] = useState(null);
  const [saveReport, setSaveReport] = useState(true);
  const [isDragging, setIsDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [activeStage, setActiveStage] = useState(0);
  const [error, setError] = useState("");
  const [scanOutput, setScanOutput] = useState(null);

  const fileInputRef = useRef(null);

  useEffect(() => {
    getSamples()
      .then((data) => setSamples(data))
      .catch(() => setSamples([]));
  }, []);

  useEffect(() => {
    if (!loading) return undefined;
    setActiveStage(0);
    const timer = setInterval(() => {
      setActiveStage((prev) => (prev < SCAN_STAGES.length - 1 ? prev + 1 : prev));
    }, 600);
    return () => clearInterval(timer);
  }, [loading]);

  const handleLoadSample = (sample) => {
    setSelectedFile(null);
    setEmailText(sample.content);
    setFilename(sample.filename);
    setError("");
  };

  const handleFileChosen = async (file) => {
    if (!file) return;
    setSelectedFile(file);
    setFilename(file.name);
    setError("");
    try {
      const preview = await file.text();
      setEmailText(preview);
    } catch {
      setEmailText("");
    }
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setIsDragging(false);
    const file = event.dataTransfer.files?.[0];
    if (file) handleFileChosen(file);
  };

  const handleAnalyze = async (event) => {
    event.preventDefault();
    setError("");

    if (!selectedFile && !emailText.trim()) {
      setError("Paste raw email content, upload a file, or load a sample first.");
      return;
    }

    setLoading(true);
    try {
      const data = selectedFile
        ? await scanEmailFile(selectedFile, saveReport)
        : await scanEmailText({
            content: emailText,
            filename,
            saveReport,
          });
      setScanOutput(data);
      const priority = data?.report?.risk_assessment?.classification || "Completed";
      onNotify?.(`Scan finished: ${priority}`, "success");
      if (saveReport && onReportSaved) {
        onReportSaved();
      }
    } catch (err) {
      const msg = err.message || "Email scan failed.";
      setError(msg);
      onNotify?.(msg, "error");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div>
      <div className="section-header">
        <div>
          <h1 className="section-title">Email Security Analyzer</h1>
          <p className="section-desc">
            Inspect raw headers (SPF, DKIM, DMARC), sender alignment, urgency
            indicators, and live URL threat intelligence.
          </p>
        </div>
      </div>

      <div className="scanner-grid">
        <form className="card" onSubmit={handleAnalyze}>
          <div className="card-title">
            <FileText size={16} />
            <span>Email Evidence Input</span>
          </div>

          {samples.length > 0 && (
            <div>
              <div
                style={{
                  fontSize: "0.75rem",
                  color: "var(--text-muted)",
                  marginBottom: 7,
                  display: "flex",
                  alignItems: "center",
                  gap: 5,
                }}
              >
                <Sparkles size={13} />
                <span>Quick-Load Test Fixtures:</span>
              </div>
              <div className="sample-chips">
                {samples.map((sample) => (
                  <button
                    key={sample.id}
                    type="button"
                    className="chip-btn"
                    onClick={() => handleLoadSample(sample)}
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div
            className={`dropzone ${isDragging ? "dragging" : ""}`}
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            role="button"
            tabIndex={0}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                fileInputRef.current?.click();
              }
            }}
          >
            <Upload size={18} style={{ marginBottom: 4 }} />
            <div>
              {selectedFile ? (
                <span>
                  Selected file:{" "}
                  <strong className="mono">{selectedFile.name}</strong>
                </span>
              ) : (
                <span>
                  Drop <span className="mono">.txt</span> or{" "}
                  <span className="mono">.eml</span> file here, or click to browse
                </span>
              )}
            </div>
            <input
              ref={fileInputRef}
              type="file"
              accept=".txt,.eml,text/plain,message/rfc822"
              style={{ display: "none" }}
              onChange={(e) => handleFileChosen(e.target.files?.[0])}
            />
          </div>

          <label
            htmlFor="source-name"
            style={{
              display: "block",
              fontSize: "0.76rem",
              color: "var(--text-muted)",
              marginBottom: 5,
            }}
          >
            Source / Case Label
          </label>
          <input
            id="source-name"
            type="text"
            className="text-input mono"
            value={filename}
            onChange={(e) => setFilename(e.target.value)}
            placeholder="suspicious_email.txt"
            style={{ marginBottom: 12 }}
          />

          <label
            htmlFor="raw-email"
            style={{
              display: "block",
              fontSize: "0.76rem",
              color: "var(--text-muted)",
              marginBottom: 5,
            }}
          >
            Raw Email (Headers + Body)
          </label>
          <textarea
            id="raw-email"
            className="textarea-email"
            value={emailText}
            onChange={(e) => {
              setSelectedFile(null);
              setEmailText(e.target.value);
            }}
            placeholder={`From: security@example.com\nReturn-Path: bounce@example.com\nAuthentication-Results: spf=fail dkim=pass dmarc=fail\nSubject: Urgent Action Required\n\nPaste raw email headers and body here...`}
          />

          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: 8,
              fontSize: "0.82rem",
              color: "var(--text-secondary)",
              margin: "12px 0 14px",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={saveReport}
              onChange={(e) => setSaveReport(e.target.checked)}
            />
            <span>Save JSON &amp; TXT reports to history</span>
          </label>

          {error && (
            <div className="alert-banner error">
              <AlertTriangle size={16} style={{ flexShrink: 0 }} />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            className="btn-primary"
            disabled={loading}
            style={{ width: "100%" }}
          >
            {loading ? (
              <>
                <Loader2 size={17} className="spin" />
                <span>Analyzing &amp; Querying Threat Intel...</span>
              </>
            ) : (
              <>
                <Play size={16} />
                <span>Run Security Scan</span>
              </>
            )}
          </button>
        </form>

        <div>
          {loading ? (
            <div className="card report-stack">
              <div className="card-title">
                <Loader2 size={16} className="spin" />
                <span>Live Forensics Pipeline Running...</span>
              </div>
              <div className="pipeline-steps">
                {SCAN_STAGES.map((stage, idx) => {
                  const isDone = idx < activeStage;
                  const isActive = idx === activeStage;
                  return (
                    <div
                      key={stage}
                      className={`pipeline-step ${
                        isDone ? "done" : isActive ? "active" : ""
                      }`}
                    >
                      {isDone ? (
                        <CheckCircle2 size={15} color="var(--risk-low)" />
                      ) : isActive ? (
                        <Loader2 size={15} className="spin" />
                      ) : (
                        <span className="mono">0{idx + 1}</span>
                      )}
                      <span>{stage}</span>
                    </div>
                  );
                })}
              </div>
            </div>
          ) : scanOutput ? (
            <EmailReportView
              report={scanOutput.report}
              savedFiles={scanOutput.saved_files}
              onNotify={onNotify}
            />
          ) : (
            <div className="card empty-state">
              <div className="empty-icon">
                <FileText size={24} />
              </div>
              <h3 style={{ margin: "0 0 8px", color: "var(--text-primary)" }}>
                Ready for Email Triage
              </h3>
              <p
                style={{
                  margin: "0 auto",
                  maxWidth: 440,
                  fontSize: "0.88rem",
                  lineHeight: 1.55,
                }}
              >
                Load a sample fixture on the left or paste raw email headers and
                body to inspect authentication signals, IOC tables, and
                Phishunt threat intelligence.
              </p>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
