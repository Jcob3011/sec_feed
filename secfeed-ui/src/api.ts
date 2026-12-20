export interface UserInfo {
  id: number;
  name: string;
  email: string;
  role: string;
  createdAt: string;
}

export interface AuthResponse {
  token: string;
  tokenType: string;
  user: UserInfo;
}

export interface Vulnerability {
  id: number;
  externalId: string;
  cveId: string | null;
  title: string;
  description: string;
  source: string;
  vendor: string | null;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  cvssScore: number | null;
  tags: string | null;
  url: string | null;
  status: 'NEW' | 'INVESTIGATING' | 'MITIGATED' | 'IGNORED';
  publishedAt: string;
  ingestedAt: string;
}

export interface AnalystNote {
  id: number;
  vulnerabilityId: number;
  authorEmail: string;
  content: string;
  createdAt: string;
}

export interface VulnStats {
  total: number;
  bySeverity: Record<string, number>;
  bySource: Record<string, number>;
  byStatus: Record<string, number>;
}

export interface SourceStatus {
  id: string;
  name: string;
  url: string;
  format: string;
  enabled: boolean;
  builtIn: boolean;
  lastStatus: string;
  lastFetchedCount: number;
  lastSyncAt: string | null;
  lastError: string | null;
}

export interface CollectorStatus {
  name: string;
  state: string;
  failureRate: number;
  numberOfFailedCalls: number;
  numberOfSuccessfulCalls: number;
  numberOfBufferedCalls: number;
  sources: Record<string, SourceStatus>;
}

export interface WatchlistRule {
  id: number;
  userId: number;
  name: string;
  keyword: string;
  minSeverity: string;
  sourceFilter: string | null;
  webhookUrl: string | null;
  active: boolean;
  createdAt: string;
}

export interface AlertNotification {
  id: number;
  userId: number;
  recipientEmail: string;
  type: string;
  matchedRule: string;
  externalId: string | null;
  cveId: string | null;
  source: string;
  severity: string;
  title: string;
  message: string;
  readFlag: boolean;
  webhookSent: boolean;
  webhookStatus: string | null;
  createdAt: string;
}

const API_BASE = '/api/v1';
const TOKEN_KEY = 'secfeed_jwt';
const USER_KEY = 'secfeed_user';

export function getStoredToken(): string | null {
  return localStorage.getItem(TOKEN_KEY);
}

export function getStoredUser(): UserInfo | null {
  const raw = localStorage.getItem(USER_KEY);
  return raw ? JSON.parse(raw) : null;
}

export function saveAuth(auth: AuthResponse) {
  localStorage.setItem(TOKEN_KEY, auth.token);
  localStorage.setItem(USER_KEY, JSON.stringify(auth.user));
}

export function clearAuth() {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...(options.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers['Authorization'] = `Bearer ${token}`;
  }

  const res = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (!res.ok) {
    let msg = `HTTP ${res.status}`;
    try {
      const errBody = await res.json();
      msg = errBody.message || errBody.error || msg;
    } catch {
    }
    throw new Error(msg);
  }
  if (res.status === 204) {
    return undefined as T;
  }
  return res.json();
}

export function buildExportUrl(format: 'csv' | 'json', params: Record<string, string>): string {
  const filtered = Object.entries(params).filter(([, v]) => v && v !== 'ALL');
  const qs = new URLSearchParams([['format', format], ...filtered]).toString();
  return `${API_BASE}/vulnerabilities/export?${qs}`;
}

export const api = {
  login: (email: string, password: string) =>
    request<AuthResponse>('/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  register: (name: string, email: string, password: string) =>
    request<AuthResponse>('/auth/register', {
      method: 'POST',
      body: JSON.stringify({ name, email, password }),
    }),
  getVulnerabilities: (params: Record<string, string>) => {
    const qs = new URLSearchParams(
      Object.entries(params).filter(([, v]) => v && v !== 'ALL')
    ).toString();
    return request<Vulnerability[]>(`/vulnerabilities${qs ? `?${qs}` : ''}`);
  },
  getStats: () => request<VulnStats>('/vulnerabilities/stats'),
  getCacheStats: () => request<Record<string, any>>('/vulnerabilities/cache-stats'),
  createVulnerability: (payload: Record<string, unknown>) =>
    request<Vulnerability>('/vulnerabilities', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  updateVulnStatus: (id: number, status: string) =>
    request<Vulnerability>(`/vulnerabilities/${id}/status`, {
      method: 'PATCH',
      body: JSON.stringify({ status }),
    }),
  deleteVulnerability: (id: number) =>
    request<void>(`/vulnerabilities/${id}`, { method: 'DELETE' }),
  getNotes: (vulnId: number) => request<AnalystNote[]>(`/vulnerabilities/${vulnId}/notes`),
  addNote: (vulnId: number, content: string) =>
    request<AnalystNote>(`/vulnerabilities/${vulnId}/notes`, {
      method: 'POST',
      body: JSON.stringify({ content }),
    }),
  deleteNote: (vulnId: number, noteId: number) =>
    request<void>(`/vulnerabilities/${vulnId}/notes/${noteId}`, { method: 'DELETE' }),
  getCollectorStatus: () => request<CollectorStatus>('/collector/status'),
  addSource: (payload: Record<string, unknown>) =>
    request<SourceStatus>('/collector/sources', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  toggleSource: (id: string) =>
    request<SourceStatus>(`/collector/sources/${encodeURIComponent(id)}/toggle`, { method: 'PATCH' }),
  deleteSource: (id: string) =>
    request<void>(`/collector/sources/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  syncCollector: (source?: string) =>
    request<any>(`/collector/sync${source ? `?source=${encodeURIComponent(source)}` : ''}`, { method: 'POST' }),
  simulateDiscovery: (payload?: Record<string, unknown>) =>
    request<any>('/collector/simulate', {
      method: 'POST',
      body: JSON.stringify(payload || {}),
    }),
  testCircuitBreaker: () =>
    request<CollectorStatus>('/collector/test-failure', { method: 'POST' }),
  getWatchlists: () => request<WatchlistRule[]>('/watchlists'),
  createWatchlist: (payload: Record<string, unknown>) =>
    request<WatchlistRule>('/watchlists', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  deleteWatchlist: (id: number) =>
    request<void>(`/watchlists/${id}`, { method: 'DELETE' }),
  getNotifications: () => request<AlertNotification[]>('/notifications'),
  markNotificationRead: (id: number) =>
    request<AlertNotification>(`/notifications/${id}/read`, { method: 'PATCH' }),
  markAllNotificationsRead: () =>
    request<void>('/notifications/read-all', { method: 'PATCH' }),
};
