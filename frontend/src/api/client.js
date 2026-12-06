const API_BASE = import.meta.env.VITE_API_BASE || "";
const TOKEN_KEY = "phishguard-token";

let unauthorizedHandler = null;

export function setUnauthorizedHandler(fn) {
  unauthorizedHandler = fn;
}

export function getStoredToken() {
  return localStorage.getItem(TOKEN_KEY) || "";
}

export function setStoredToken(token) {
  if (token) {
    localStorage.setItem(TOKEN_KEY, token);
  } else {
    localStorage.removeItem(TOKEN_KEY);
  }
}

async function request(path, options = {}) {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token && !headers.has("Authorization")) {
    headers.set("Authorization", `Bearer ${token}`);
  }

  const response = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  if (response.status === 401 && !path.startsWith("/api/auth/login") && !path.startsWith("/api/auth/register")) {
    setStoredToken("");
    unauthorizedHandler?.();
  }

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

export function loginUser({ username, password }) {
  return request("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password }),
  });
}

export function registerUser({ username, email, password }) {
  return request("/api/auth/register", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, email, password }),
  });
}

export function getMe() {
  return request("/api/auth/me");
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

export async function downloadReportBlob(reportId, format = "json") {
  const token = getStoredToken();
  const response = await fetch(
    `${API_BASE}/api/reports/${encodeURIComponent(reportId)}/download?format=${format}`,
    {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    }
  );
  if (!response.ok) {
    throw new Error(`Failed to download ${format.toUpperCase()} report.`);
  }
  const blob = await response.blob();
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = `${reportId}.${format}`;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function searchIocs({ q = "", iocType = "ALL" } = {}) {
  const params = new URLSearchParams();
  if (q) params.set("q", q);
  if (iocType) params.set("ioc_type", iocType);
  return request(`/api/iocs?${params.toString()}`);
}

export function listAuditLogs() {
  return request("/api/audit");
}
