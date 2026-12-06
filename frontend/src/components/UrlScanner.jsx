import { useState } from "react";
import { Globe, Search, Loader2, AlertTriangle } from "lucide-react";
import { scanUrl } from "../api/client";
import { ThreatIntelCard } from "./ThreatIntelCard";

const EXAMPLE_URLS = [
  "https://micros0ft-security.example/verify",
  "https://example.com",
];

export function UrlScanner({ onNotify }) {
  const [urlInput, setUrlInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [lookupResult, setLookupResult] = useState(null);

  const runLookup = async (targetUrl) => {
    const trimmed = targetUrl.trim();
    if (!trimmed) {
      setError("Enter an absolute HTTP or HTTPS URL to investigate.");
      return;
    }

    setError("");
    setLoading(true);
    try {
      const response = await scanUrl(trimmed);
      setLookupResult(response);
      const verdict = response?.result?.verdict || "complete";
      onNotify?.(`URL lookup finished: ${verdict}`, "success");
    } catch (err) {
      const msg = err.message || "URL investigation failed.";
      setError(msg);
      onNotify?.(msg, "error");
    } finally {
      setLoading(false);
    }
  };

  const handleSubmit = (event) => {
    event.preventDefault();
    runLookup(urlInput);
  };

  return (
    <div className="report-stack">
      <div className="section-header">
        <div>
          <h1 className="section-title">URL Threat Intelligence</h1>
          <p className="section-desc">
            Validate URL structure and query the Phishunt passive threat
            intelligence API without directly visiting the target.
          </p>
        </div>
      </div>

      <form className="card" onSubmit={handleSubmit}>
        <div className="card-title">
          <Globe size={16} />
          <span>Target URL Lookup</span>
        </div>

        <div style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
          <input
            type="text"
            className="text-input mono"
            style={{ flex: "1 1 320px" }}
            placeholder="https://example.com/login"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
          />
          <button type="submit" className="btn-primary" disabled={loading}>
            {loading ? (
              <>
                <Loader2 size={16} className="spin" />
                <span>Investigating...</span>
              </>
            ) : (
              <>
                <Search size={16} />
                <span>Investigate URL</span>
              </>
            )}
          </button>
        </div>

        <div className="sample-chips" style={{ marginTop: 12, marginBottom: 0 }}>
          {EXAMPLE_URLS.map((sample) => (
            <button
              key={sample}
              type="button"
              className="chip-btn mono"
              onClick={() => {
                setUrlInput(sample);
                runLookup(sample);
              }}
            >
              Try: {sample}
            </button>
          ))}
        </div>

        {error && (
          <div className="alert-banner error" style={{ marginTop: 14, marginBottom: 0 }}>
            <AlertTriangle size={16} style={{ flexShrink: 0 }} />
            <span>{error}</span>
          </div>
        )}
      </form>

      {lookupResult ? (
        <div className="card">
          <ThreatIntelCard
            url={lookupResult.url}
            result={lookupResult.result}
            onNotify={onNotify}
          />
        </div>
      ) : (
        <div className="card empty-state">
          <div className="empty-icon">
            <Globe size={24} />
          </div>
          <h3 style={{ margin: "0 0 8px", color: "var(--text-primary)" }}>
            Passive URL Inspection
          </h3>
          <p
            style={{
              margin: "0 auto",
              maxWidth: 460,
              fontSize: "0.88rem",
              lineHeight: 1.55,
            }}
          >
            Submit any HTTP/HTTPS URL above to inspect domain-shape heuristics,
            brand impersonation signals, feed listings, and Bayesian probability
            evidence.
          </p>
        </div>
      )}
    </div>
  );
}
