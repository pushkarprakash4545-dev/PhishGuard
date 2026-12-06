/**
 * Defang a URL so analysts can inspect it without accidentally clicking or triggering prefetching.
 * Example: https://micros0ft.example/verify -> hxxps://micros0ft[.]example/verify
 */
export function defangUrl(url) {
  if (!url || typeof url !== "string") return "";
  return url
    .replace(/^https:\/\//i, "hxxps://")
    .replace(/^http:\/\//i, "hxxp://")
    .replace(/\./g, "[.]");
}

export function getClassificationTone(classification = "") {
  const upper = classification.toUpperCase();
  if (upper.includes("HIGH")) return "high";
  if (upper.includes("MEDIUM")) return "medium";
  if (upper.includes("LOW")) return "low";
  return "neutral";
}

export function getScoreTone(score) {
  if (typeof score !== "number") return "neutral";
  if (score >= 60) return "high";
  if (score >= 30) return "medium";
  return "low";
}

export function getAuthTone(value = "") {
  const normalized = String(value).toLowerCase();
  if (normalized === "pass") return "low";
  if (normalized === "fail") return "high";
  if (normalized === "softfail") return "medium";
  return "neutral";
}

export function getVerdictTone(verdict = "") {
  const v = String(verdict).toLowerCase();
  if (v.includes("phishing") || v.includes("malicious")) return "high";
  if (v.includes("suspicious")) return "medium";
  if (v.includes("benign") || v.includes("safe")) return "low";
  return "neutral";
}

export function formatTimestamp(isoString) {
  if (!isoString) return "—";
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}
