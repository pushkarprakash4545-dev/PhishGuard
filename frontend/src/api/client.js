const API_BASE = import.meta.env.VITE_API_BASE || "";

async function request(path, options = {}) {
  const response = await fetch(`${API_BASE}${path}`, options);
  const contentType = response.headers.get("content-type") || "";
  const isJson = contentType.includes("application/json");
  const payload = isJson ? await response.json() : await response.text();

  if (!response.ok) {
    const message =
      (isJson && payload && (payload.detail || payload.error)) ||
      (typeof payload === "string" && payload) ||
      `Request failed (${response.status})`;
    throw new Error(message);
  }

  return payload;
}

export function getHealth() {
  return request("/api/health");
}

export function getSamples() {
  return request("/api/samples");
}

export function scanEmailText({ content, filename, saveReport = true }) {
  return request("/api/scan/email", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      content,
      filename: filename || "pasted_email.txt",
      save_report: saveReport,
    }),
  });
}

export function scanEmailFile(file, saveReport = true) {
  const formData = new FormData();
  formData.append("file", file);
  formData.append("save_report", String(saveReport));

  return request("/api/scan/email/upload", {
    method: "POST",
    body: formData,
  });
}

export function scanUrl(url) {
  return request("/api/scan/url", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url }),
  });
}

export function listReports() {
  return request("/api/reports");
}

export function getReport(reportId) {
  return request(`/api/reports/${encodeURIComponent(reportId)}`);
}

export function deleteReport(reportId) {
  return request(`/api/reports/${encodeURIComponent(reportId)}`, {
    method: "DELETE",
  });
}

export function getDownloadUrl(reportId, format = "json") {
  return `${API_BASE}/api/reports/${encodeURIComponent(reportId)}/download?format=${format}`;
}
