import { getSessionId } from "./session";

const API_BASE = (import.meta.env.VITE_API_URL || "http://localhost:8000").replace(/\/+$/, "");

async function request(path, options = {}) {
  const headers = {
    "X-Session-Id": getSessionId(),
    ...(options.headers || {}),
  };

  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers,
    });
  } catch {
    const err = new Error(
      "Cannot reach the server. It may be waking up, please try again in a minute."
    );
    err.isNetwork = true;
    throw err;
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }

  if (!response.ok) {
    const detail = (data && data.detail) || `Request failed (${response.status})`;
    const err = new Error(detail);
    err.status = response.status;
    err.data = data;
    throw err;
  }

  return data;
}

export function createScan(url, focus = "all", depth = "quick") {
  return request("/api/scans", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, focus, depth }),
  });
}

export function getScan(id) {
  return request(`/api/scans/${encodeURIComponent(id)}`);
}

export function getHistory() {
  return request("/api/scans");
}

export function getExamples() {
  return request("/api/examples");
}

export function getLimits() {
  return request("/api/limits");
}
