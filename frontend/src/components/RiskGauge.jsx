import { ShieldAlert, ShieldCheck, AlertTriangle } from "lucide-react";
import { getClassificationTone, getScoreTone } from "../utils/security";

const COLOR_BY_TONE = {
  high: "var(--risk-high)",
  medium: "var(--risk-medium)",
  low: "var(--risk-low)",
  neutral: "var(--risk-neutral)",
};

export function RiskGauge({ riskAssessment }) {
  const score = Number(riskAssessment?.score ?? 0);
  const classification =
    riskAssessment?.classification || "LOW REVIEW PRIORITY";
  const recommendedAction = riskAssessment?.recommended_action || "";
  const emailScore = Number(riskAssessment?.email_indicator_score ?? 0);
  const urlContribution = Number(riskAssessment?.url_risk_contribution ?? 0);
  const highestUrlScore = riskAssessment?.highest_url_risk_score;

  const tone = getClassificationTone(classification);
  const strokeColor = COLOR_BY_TONE[tone];

  const radius = 58;
  const circumference = 2 * Math.PI * radius;
  const clampedScore = Math.max(0, Math.min(100, score));
  const strokeDashoffset =
    circumference - (clampedScore / 100) * circumference;

  const Icon =
    tone === "high"
      ? ShieldAlert
      : tone === "medium"
        ? AlertTriangle
        : ShieldCheck;

  return (
    <div className="card">
      <div className="card-title">
        <Icon size={16} />
        <span>Risk Assessment &amp; Triage</span>
      </div>

      <div className="risk-hero">
        <div className="gauge-wrap">
          <svg width="148" height="148" viewBox="0 0 148 148">
            <circle
              cx="74"
              cy="74"
              r={radius}
              fill="none"
              stroke="var(--border)"
              strokeWidth="11"
            />
            <circle
              cx="74"
              cy="74"
              r={radius}
              fill="none"
              stroke={strokeColor}
              strokeWidth="11"
              strokeLinecap="round"
              strokeDasharray={circumference}
              strokeDashoffset={strokeDashoffset}
              transform="rotate(-90 74 74)"
              style={{ transition: "stroke-dashoffset 0.5s ease" }}
            />
          </svg>
          <div className="gauge-center">
            <div className="gauge-score" style={{ color: strokeColor }}>
              {clampedScore}
            </div>
            <div className="gauge-max">/ 100 RISK</div>
          </div>
        </div>

        <div>
          <div style={{ marginBottom: 10 }}>
            <span className={`badge ${tone}`}>{classification}</span>
          </div>
          <p
            style={{
              margin: "0 0 12px",
              fontSize: "0.9rem",
              lineHeight: 1.5,
              color: "var(--text-primary)",
            }}
          >
            {recommendedAction}
          </p>

          <div className="score-bars">
            <div>
              <div className="bar-row-head">
                <span>Email Indicator Score</span>
                <span className="mono">{emailScore} / 100</span>
              </div>
              <div className="progress-track">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min(emailScore, 100)}%`,
                    backgroundColor: COLOR_BY_TONE[getScoreTone(emailScore)],
                  }}
                />
              </div>
            </div>

            <div>
              <div className="bar-row-head">
                <span>
                  URL Risk Contribution{" "}
                  {highestUrlScore !== null && highestUrlScore !== undefined
                    ? `(Peak URL: ${highestUrlScore}/100)`
                    : "(Unavailable)"}
                </span>
                <span className="mono">{urlContribution} / 40</span>
              </div>
              <div className="progress-track">
                <div
                  className="progress-fill"
                  style={{
                    width: `${Math.min((urlContribution / 40) * 100, 100)}%`,
                    backgroundColor:
                      COLOR_BY_TONE[
                        getScoreTone(highestUrlScore ?? urlContribution)
                      ],
                  }}
                />
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
