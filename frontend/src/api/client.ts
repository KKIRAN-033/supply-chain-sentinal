/** API client for Supply-Chain Sentinel backend. */

const RAW_API_URL = (import.meta.env.VITE_API_URL || '').trim();
const API_BASE = RAW_API_URL
  ? (RAW_API_URL.endsWith('/api/v1') ? RAW_API_URL : `${RAW_API_URL.replace(/\/$/, '')}/api/v1`)
  : '/api/v1';

export function isSafeExternalUrl(raw: unknown): boolean {
  if (typeof raw !== 'string') return false;
  const trimmed = raw.trim();
  if (!trimmed) return false;
  try {
    const parsed = new URL(trimmed);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const url = `${API_BASE}${path}`;
  const apiKey = localStorage.getItem('sentinel_api_key') || '';
  const authToken = localStorage.getItem('sentinel_auth_token') || '';
  const { headers: optionHeaders, signal: externalSignal, ...restOptions } = options;
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((optionHeaders as Record<string, string>) || {}),
  };
  // Send only one credential header to avoid ambiguous auth conflicts (ISS-36 / ISS-50)
  if (authToken) {
    headers['Authorization'] = `Bearer ${authToken}`;
  } else if (apiKey) {
    headers['X-API-Key'] = apiKey;
  }
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 30000);
  if (externalSignal) {
    externalSignal.addEventListener('abort', () => controller.abort(), { once: true });
  }
  let res: Response;
  try {
    res = await fetch(url, {
      ...restOptions,
      headers,
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timeoutId);
  }

  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/login') && !path.startsWith('/auth/bootstrap')) {
      localStorage.removeItem('sentinel_auth_token');
      localStorage.removeItem('sentinel_api_key');
      localStorage.removeItem('sentinel_user');
      window.dispatchEvent(new Event('sentinel:auth-expired'));
    }
    const error = await res.json().catch(() => ({ message: res.statusText }));
    const errorMsg = (typeof error.detail === 'string' ? error.detail : error.detail?.message) || error.message || `API error ${res.status}`;
    throw new Error(errorMsg);
  }

  return res.json();
}

export const api = {
  // Auth
  authStatus: () =>
    request<{ initialized: boolean; bootstrap_required: boolean; bootstrap_token_required?: boolean }>('/auth/status'),
  bootstrapAdmin: (data: { username: string; name: string; password: string; bootstrap_token?: string }) =>
    request<{ access_token: string; token_type: string; expires_in: number; user: any }>('/auth/bootstrap', {
      method: 'POST',
      headers: data.bootstrap_token ? { 'X-Bootstrap-Token': data.bootstrap_token } : {},
      body: JSON.stringify(data),
    }),
  login: (data: { username: string; password: string }) =>
    request<{ access_token: string; token_type: string; expires_in: number; user: any }>('/auth/login', {
      method: 'POST',
      body: JSON.stringify(data),
    }),
  getMe: () => request<any>('/auth/me'),
  logout: () => request<any>('/auth/logout', { method: 'POST' }),
  changePassword: (data: { current_password: string; new_password: string }) =>
    request<any>('/auth/change-password', { method: 'POST', body: JSON.stringify(data) }),
  listUsers: () => request<any[]>('/auth/users'),
  createUser: (data: { username: string; name: string; password: string; role: string }) =>
    request<any>('/auth/users', { method: 'POST', body: JSON.stringify(data) }),
  updateUser: (userId: string, data: { name?: string; role?: string; is_active?: boolean }) =>
    request<any>(`/auth/users/${encodeURIComponent(userId)}`, { method: 'PATCH', body: JSON.stringify(data) }),
  listApiKeys: () => request<any[]>('/auth/api-keys'),
  createApiKey: (data: { name: string; role: string; expires_in_days: number }) =>
    request<any>('/auth/api-keys', { method: 'POST', body: JSON.stringify(data) }),
  revokeApiKey: (keyId: string) =>
    request<any>(`/auth/api-keys/${encodeURIComponent(keyId)}`, { method: 'DELETE' }),

  // Projects
  listProjects: () => request<any[]>('/projects'),
  listArchivedProjects: () => request<any[]>('/projects/archived'),
  createProject: (data: { name: string; repo_url?: string; environment?: string; criticality?: string }) =>
    request<any>('/projects', { method: 'POST', body: JSON.stringify(data) }),
  updateProject: (id: string, data: { name?: string; repo_url?: string | null; environment?: string; criticality?: string }) =>
    request<any>(`/projects/${encodeURIComponent(id)}`, { method: 'PATCH', body: JSON.stringify(data) }),
  archiveProject: (id: string) =>
    request<any>(`/projects/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  restoreProject: (id: string) =>
    request<any>(`/projects/${encodeURIComponent(id)}/restore`, { method: 'POST' }),
  getProject: (id: string) => request<any>(`/projects/${encodeURIComponent(id)}`),
  getProjectManifests: (projectId: string) => request<{manifests: {name: string, path: string, format: string, download_url: string}[]}>(`/projects/${projectId}/manifests`),
  getProjectManifestContent: (projectId: string, path: string) => request<{path: string, format: string, content: string}>(`/projects/${projectId}/manifest-content?path=${encodeURIComponent(path)}`),
  getManifestsFromUrl: (repoUrl: string) => request<{repo_url: string, manifests: {name: string, path: string, format: string, download_url: string}[]}>(`/projects/manifests-from-url?repo_url=${encodeURIComponent(repoUrl)}`),
  getManifestContentFromUrl: (repoUrl: string, path: string) => request<{path: string, format: string, content: string}>(`/projects/manifest-content-from-url?repo_url=${encodeURIComponent(repoUrl)}&path=${encodeURIComponent(path)}`),
  getOrCreateProjectByRepo: (data: { name?: string; repo_url: string; environment?: string; criticality?: string }) =>
    request<any>('/projects/by-repo', { method: 'POST', body: JSON.stringify(data) }),

  // Scans
  createScan: (projectId: string, data: { input_type?: string; ecosystem?: string; raw_content: string; source?: string }) =>
    request<{ scan_id: string; status: string; created_at: string }>(
      `/projects/${projectId}/scans`,
      { method: 'POST', body: JSON.stringify(data) },
    ),
  getScanStatus: (scanId: string) => request<any>(`/scans/${scanId}/status`),
  getScanReport: (scanId: string) => request<any>(`/scans/${scanId}/report`),
  getScanFindings: (scanId: string) => request<any[]>(`/scans/${scanId}/findings`),
  getScanDiff: (scanId: string, baseScanId?: string) =>
    request<any>(`/scans/${encodeURIComponent(scanId)}/diff${baseScanId ? `?base_scan_id=${encodeURIComponent(baseScanId)}` : ''}`),
  compareScans: (scanId: string, baseScanId: string) =>
    request<any>(`/scans/${encodeURIComponent(scanId)}/compare/${encodeURIComponent(baseScanId)}`),
  getScanExplain: (scanId: string) => request<any>(`/scans/${scanId}/explain`),
  getScanRaw: (scanId: string) => request<{raw_content: string}>(`/scans/${scanId}/raw`),

  // Risk History
  getRiskHistory: (projectId: string) => request<any[]>(`/projects/${projectId}/risk-history`),

  // Dependencies
  getDependencies: (projectId: string) => request<any>(`/projects/${projectId}/dependencies`),

  // Policies
  getPolicies: (projectId: string) => request<any[]>(`/projects/${projectId}/policies`),
  createPolicy: (projectId: string, data: { name: string; environment: string; rules: Record<string, any> }) =>
    request<any>(`/projects/${projectId}/policies`, { method: 'POST', body: JSON.stringify(data) }),
  generateAIPolicy: (projectId: string, data?: { environment?: string; criticality?: string }) =>
    request<any>(`/projects/${projectId}/policies/ai-generate`, { method: 'POST', body: JSON.stringify(data || {}) }),
  deletePolicy: (projectId: string, policyId: string) =>
    request<any>(`/projects/${projectId}/policies/${policyId}`, { method: 'DELETE' }),

  // Audit Logs
  listAuditLogs: (orgId?: string, limit: number = 100, projectId?: string) =>
    request<any[]>(`/audit-logs?limit=${limit}${orgId ? `&org_id=${encodeURIComponent(orgId)}` : ''}${projectId ? `&project_id=${encodeURIComponent(projectId)}` : ''}`),

  // What-If Simulator (single or batch actions)
  simulateRemediation: (
    scanId: string,
    data: {
      action?: string;
      component_purl?: string;
      target_version?: string;
      actions?: { action: string; component_purl: string; target_version?: string }[];
    }
  ) => request<any>(`/scans/${scanId}/simulate`, { method: 'POST', body: JSON.stringify(data) }),

  // Attack Paths
  getAttackPaths: (scanId: string) =>
    request<{
      paths: any[];
      total_paths: number;
      edge_count?: number;
      relationship_evidence?: string;
      message?: string;
    }>(`/scans/${scanId}/attack-paths`),

  // Continuous Monitoring
  getMonitoringStatus: (projectId: string) =>
    request<any>(`/monitoring/${projectId}/status`),

  // Persistent Alerts (ISS-19 / ISS-32)
  listAlerts: (projectId?: string, status?: string, limit: number = 100) => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (projectId) params.set('project_id', projectId);
    if (status) params.set('status', status);
    return request<any[]>(`/alerts?${params.toString()}`);
  },
  updateAlertStatus: (alertId: string, status: 'OPEN' | 'ACKNOWLEDGED' | 'RESOLVED') =>
    request<any>(`/alerts/${encodeURIComponent(alertId)}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
  getNotificationSettings: () => request<any>('/alerts/settings'),
  updateNotificationSettings: (data: {
    enabled: boolean;
    email_recipients: string;
    webhook_url: string;
    min_severity: string;
    notify_fix_available: boolean;
  }) => request<any>('/alerts/settings', { method: 'PUT', body: JSON.stringify(data) }),
  matchAdvisoriesNow: () => request<any>('/alerts/match-now', { method: 'POST' }),

  // Vulnerability Intelligence
  getIntelligenceStatus: () => request<any>('/intelligence/status'),
  getIntelligenceSources: () => request<any[]>('/intelligence/sources'),
  getIntelligenceSyncHistory: (limit: number = 50) =>
    request<any[]>(`/intelligence/sync-history?limit=${limit}`),
  getIntelligenceFreshness: () => request<any>('/intelligence/freshness'),
  triggerIntelligenceSync: (sources?: string[]) =>
    request<any>('/intelligence/sync', {
      method: 'POST',
      body: JSON.stringify(sources && sources.length > 0 ? { sources } : {}),
    }),

  // Unified AI Security Analyst
  getAIStatus: () => request<any>('/ai/status'),
  analyzeAI: (data: {
    project_id: string;
    scan_id?: string;
    finding_id?: string;
    component_purl?: string;
    question?: string;
    mode?: string;
    deep_reasoning?: boolean;
  }) => request<any>('/ai/analyze', { method: 'POST', body: JSON.stringify(data) }),

  getSuggestedQuestions: (projectId: string, findingId?: string) =>
    request<{ id: string; text: string; mode: string }[]>(
      `/ai/suggested-questions?project_id=${encodeURIComponent(projectId)}${findingId ? `&finding_id=${encodeURIComponent(findingId)}` : ''}`
    ),
};
