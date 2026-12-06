import { useState } from "react";
import {
  Copy,
  Check,
  ShieldAlert,
  Radar,
  ChevronDown,
  ChevronUp,
  Lock,
} from "lucide-react";
import { defangUrl, getScoreTone, getVerdictTone } from "../utils/security";

export function ThreatIntelCard({ url, result, onNotify }) {
  const [copied, setCopied] = useState(false);
  const [showSignals, setShowSignals] = useState(false);

  const hasError = result && "error" in result;
  const live = result?.live_analysis || {};
  const known = result?.known || {};
  const feeds = result?.external_feeds || {};
  const probability = result?.probability || {};
  const history = result?.history || {};
  const meta = result?.meta || {};
  const verdict = result?.verdict || "unknown";
  const confidence = result?.verdict_confidence || "unknown";
  const urlRiskScore = live?.url_risk_score;
  const reasons = Array.isArray(result?.verdict_basis)
    ? result.verdict_basis
    : [];
  const whySignals = Array.isArray(live?.why) ? live.why : [];
  const urlSignals = live?.url_signals || {};
  const pathSignals = live?.path_signals || {};
  const probEvidence = Array.isArray(probability?.evidence)
    ? probability.evidence
    : [];

  const mergedSignals = [
    ...Object.entries(pathSignals).map(([k, v]) => ({
      name: `path:${k}`,
      value: v,
    })),
    ...Object.entries(urlSignals).map(([k, v]) => ({
      name: k,
      value: v,
    })),
  ].filter((item) => typeof item.value === "number");

  const activeSignalsCount = mergedSignals.filter((s) => s.value > 0).length;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(defangUrl(url));
      setCopied(true);
      onNotify?.("Defanged URL copied to clipboard.", "success");
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Ignore clipboard failures in restricted contexts
    }
  };

  return (
    <div className="intel-card">
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          gap: 10,
          marginBottom: 10,
          flexWrap: "wrap",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
          <Radar size={16} color="var(--accent)" />
          <span style={{ fontSize: "0.84rem", fontWeight: 600 }}>
            Phishunt Threat Intelligence
          </span>
          {meta.passive_only && (
            <span
              className="badge neutral"
              title="Passive URL/domain analysis only; target page was not fetched."
            >
              <Lock size={11} />
              <span>Passive Only</span>
            </span>
          )}
        </div>

        {!hasError && (
          <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
            <span className={`badge ${getVerdictTone(verdict)}`}>
              {verdict.replace(/_/g, " ")}
            </span>
            <span className="badge info">Confidence: {confidence}</span>
          </div>
        )}
      </div>

      <div className="defanged-url-bar" title="Defanged URL (safe for inspection)">
        <span>{defangUrl(url)}</span>
        <button
          type="button"
          className="icon-btn no-print"
          onClick={handleCopy}
          style={{ padding: "4px 8px", fontSize: "0.74rem", flexShrink: 0 }}
        >
          {copied ? <Check size={13} /> : <Copy size={13} />}
          <span>{copied ? "Copied" : "Copy Defanged"}</span>
        </button>
      </div>

      {hasError ? (
        <div className="alert-banner error" style={{ marginTop: 12, marginBottom: 0 }}>
          <ShieldAlert size={16} style={{ flexShrink: 0 }} />
          <span>Lookup failed: {result.error}</span>
        </div>
      ) : (
        <>
          {live.impersonation && (
            <div
              className="alert-banner error"
              style={{ marginTop: 12, marginBottom: 0 }}
            >
              <ShieldAlert size={16} style={{ flexShrink: 0 }} />
              <div>
                <strong>Brand Impersonation Detected:</strong>{" "}
                {live.brand_match
                  ? `Targets "${live.brand_match}"`
                  : "Suspicious brand impersonation pattern"}
              </div>
            </div>
          )}

          <div className="intel-metrics">
            <div className="metric-box">
              <div className="metric-label">URL Risk Score</div>
              <div className="metric-value tabular">
                <span className={`badge ${getScoreTone(urlRiskScore)}`}>
                  {urlRiskScore ?? "?"} / 100 ({live.url_risk || "unknown"})
                </span>
              </div>
            </div>

            <div className="metric-box">
              <div className="metric-label">Est. Malicious Prob.</div>
              <div className="metric-value mono tabular">
                {probability.percent !== undefined
                  ? `${probability.percent}%`
                  : "Unavailable"}
                {probability.relative_risk ? (
                  <span
                    style={{
                      fontSize: "0.73rem",
                      color: "var(--text-muted)",
                      marginLeft: 6,
                    }}
                  >
                    ({probability.relative_risk}x base)
                  </span>
                ) : null}
              </div>
            </div>

            <div className="metric-box">
              <div className="metric-label">Active Phishing Feed</div>
              <div className="metric-value">
                <span
                  className={`badge ${
                    known.in_active_feed ? "high" : "neutral"
                  }`}
                >
                  {known.in_active_feed ? "Listed" : "Not Listed"}
                </span>
              </div>
            </div>

            <div className="metric-box">
              <div className="metric-label">External Feeds</div>
              <div className="metric-value" style={{ fontSize: "0.78rem" }}>
                OpenPhish: {feeds.openphish ? "Yes" : "No"} · PhishTank:{" "}
                {feeds.phishtank ? "Yes" : "No"}
              </div>
            </div>

            <div className="metric-box">
              <div className="metric-label">Apex History</div>
              <div className="metric-value mono tabular" style={{ fontSize: "0.78rem" }}>
                {history.apex_prior_detections ?? 0} prior ·{" "}
                {history.apex_candidates_seen ?? 0} candidates
              </div>
            </div>
          </div>

          {reasons.length > 0 && (
            <div style={{ marginTop: 12 }}>
              <div className="metric-label" style={{ marginBottom: 4 }}>
                Verdict Basis
              </div>
              <ul
                style={{
                  margin: 0,
                  paddingLeft: 18,
                  fontSize: "0.82rem",
                  color: "var(--text-secondary)",
                }}
              >
                {reasons.map((reason, idx) => (
                  <li key={idx}>{reason}</li>
                ))}
              </ul>
            </div>
          )}

          {(whySignals.length > 0 || mergedSignals.length > 0 || probEvidence.length > 0) && (
            <div style={{ marginTop: 12 }}>
              <button
                type="button"
                className="btn-secondary no-print"
                onClick={() => setShowSignals((prev) => !prev)}
                style={{ padding: "5px 10px", fontSize: "0.78rem" }}
              >
                {showSignals ? <ChevronUp size={14} /> : <ChevronDown size={14} />}
                <span>
                  {showSignals ? "Hide" : "Inspect"} Deep Telemetry (
                  {whySignals.length} weighted · {activeSignalsCount} active signals)
                </span>
              </button>

              {showSignals && (
                <div style={{ marginTop: 12, display: "flex", flexDirection: "column", gap: 14 }}>
                  {whySignals.length > 0 && (
                    <div>
                      <div className="metric-label" style={{ marginBottom: 6 }}>
                        Scoring Contribution (`live_analysis.why`)
                      </div>
                      <div className="score-bars" style={{ marginTop: 0 }}>
                        {whySignals.map((sig, idx) => (
                          <div key={`${sig.signal}-${idx}`}>
                            <div className="bar-row-head">
                              <span className="mono">
                                {sig.signal} ({sig.kind})
                              </span>
                              <span className="mono tabular">+{sig.points} pts</span>
                            </div>
                            <div className="progress-track">
                              <div
                                className="progress-fill"
                                style={{
                                  width: `${Math.min(Number(sig.points) * 2.5, 100)}%`,
                                  backgroundColor: "var(--accent)",
                                }}
                              />
                            </div>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                  {mergedSignals.length > 0 && (
                    <div>
                      <div className="metric-label" style={{ marginBottom: 4 }}>
                        URL &amp; Path Heuristic Heatmap ({activeSignalsCount}/
                        {mergedSignals.length} non-zero)
                      </div>
                      <div className="signal-heatmap">
                        {mergedSignals.map((sig) => {
                          const cls =
                            sig.value >= 0.75
                              ? "triggered"
                              : sig.value > 0
                                ? "elevated"
                                : "";
                          return (
                            <div key={sig.name} className={`signal-cell ${cls}`}>
                              <span className="signal-name mono" title={sig.name}>
                                {sig.name}
                              </span>
                              <span className="signal-val mono tabular">
                                {sig.value.toFixed(2)}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  )}

                  {probEvidence.length > 0 && (
                    <div>
                      <div className="metric-label" style={{ marginBottom: 6 }}>
                        Bayesian Evidence Breakdown
                      </div>
                      <div style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
                        {probEvidence.map((ev, idx) => {
                          const tone =
                            ev.direction === "toward_malicious"
                              ? "high"
                              : ev.direction === "toward_benign"
                                ? "low"
                                : "neutral";
                          return (
                            <span key={idx} className={`badge ${tone} mono`}>
                              {ev.class}: {String(ev.value)} (LLR{" "}
                              {ev.llr > 0 ? `+${ev.llr}` : ev.llr})
                            </span>
                          );
                        })}
                      </div>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
        </>
      )}
    </div>
  );
}
