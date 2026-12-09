const API_BASE = (import.meta.env.VITE_API_URL || "").replace(/\/$/, "");

async function request(path, options = {}) {
  const token = localStorage.getItem("sentinelsoc_admin_token");
  const response = await fetch(`${API_BASE}${path}`, {
    headers: {
      "Content-Type": "application/json",
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
      ...(options.headers || {}),
    },
    ...options,
  });

  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const errBody = await response.json();
      if (errBody?.detail) {
        detail = typeof errBody.detail === "string" ? errBody.detail : JSON.stringify(errBody.detail);
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }

  return response.json();
}

export function fetchDashboardSummary() {
  return request("/api/dashboard/summary");
}

export function fetchVulnerabilities(params = {}) {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([key, val]) => {
    if (val !== undefined && val !== null && val !== "") {
      qs.set(key, String(val));
    }
  });
  return request(`/api/vulnerabilities/?${qs.toString()}`);
}

export function fetchVulnerabilityDetail(cveId) {
  return request(`/api/vulnerabilities/${encodeURIComponent(cveId)}`);
}

export function lookupCveOnline(cveId) {
  return request(`/api/vulnerabilities/${encodeURIComponent(cveId)}/lookup`, {
    method: "POST",
  });
}

export function fetchSyncStatus() {
  return request("/api/sync/status");
}

export function triggerSync(source = "all") {
  return request("/api/sync/trigger", {
    method: "POST",
    body: JSON.stringify({ source }),
  });
}

export function updatePrioritizationConfig(config) {
  return request("/api/config/prioritization", {
    method: "PUT",
    body: JSON.stringify(config),
  });
}

export function fetchNews(params = {}) {
  const qs = new URLSearchParams();
  Object.entries(params).forEach(([key, val]) => {
    if (val !== undefined && val !== null && val !== "") {
      qs.set(key, String(val));
    }
  });
  return request(`/api/news/?${qs.toString()}`);
}

export function refreshNews() {
  return request("/api/news/refresh", { method: "POST" });
}

export function fetchNewsDetail(articleId) {
  return request(`/api/news/${articleId}`);
}

export function createAssistantConversation(mode) {
  return request("/api/assistant/conversations", {
    method: "POST",
    body: JSON.stringify({ mode }),
  });
}

export function fetchAssistantConversation(conversationId) {
  return request(`/api/assistant/conversations/${conversationId}`);
}

export function listAssistantConversations() {
  return request("/api/assistant/conversations");
}

export function sendAssistantMessage(conversationId, content) {
  return request(`/api/assistant/conversations/${conversationId}/messages`, {
    method: "POST",
    body: JSON.stringify({ content }),
  });
}

export function clearAssistantConversation(conversationId) {
  return request(`/api/assistant/conversations/${conversationId}`, {
    method: "DELETE",
  });
}

export function fetchAssets() {
  return request("/api/assets/");
}

export function createAsset(asset) {
  return request("/api/assets/", {
    method: "POST",
    body: JSON.stringify(asset),
  });
}

export function updateAsset(assetId, asset) {
  return request(`/api/assets/${assetId}`, {
    method: "PUT",
    body: JSON.stringify(asset),
  });
}

export function deleteAsset(assetId) {
  return request(`/api/assets/${assetId}`, { method: "DELETE" });
}

export function fetchAsset(assetId) {
  return request(`/api/assets/${assetId}`);
}

export function fetchAssetMatches(assetId) {
  return request(`/api/assets/${assetId}/matches`);
}

export function fetchEpssHistory(cveId) {
  return request(`/api/assets/epss/${encodeURIComponent(cveId)}/history`);
}

export function adminLogin(username, password) {
  return request("/api/admin/login", {
    method: "POST",
    body: JSON.stringify({ username, password }),
  });
}
