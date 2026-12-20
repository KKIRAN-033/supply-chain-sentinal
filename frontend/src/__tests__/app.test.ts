import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';

function createMemoryStorage() {
  const store = new Map<string, string>();
  return {
    getItem: (k: string) => (store.has(k) ? store.get(k)! : null),
    setItem: (k: string, v: string) => { store.set(k, String(v)); },
    removeItem: (k: string) => { store.delete(k); },
    clear: () => { store.clear(); },
  };
}

describe('Supply-Chain Sentinel Frontend Tests', () => {
  let storage: ReturnType<typeof createMemoryStorage>;
  let dispatchedEvents: string[];
  let fetchCalls: Array<{ url: string; init: RequestInit }>;

  beforeEach(() => {
    storage = createMemoryStorage();
    dispatchedEvents = [];
    fetchCalls = [];

    vi.stubGlobal('localStorage', storage);
    vi.stubGlobal('window', {
      dispatchEvent: (evt: Event) => {
        dispatchedEvents.push(evt.type);
        return true;
      },
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string, init: RequestInit = {}) => {
        fetchCalls.push({ url, init });
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      })
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it('validates external advisory URLs strictly (ISS-34)', async () => {
    const { isSafeExternalUrl } = await import('../api/client');
    expect(isSafeExternalUrl('https://nvd.nist.gov/vuln/detail/CVE-2026-0001')).toBe(true);
    expect(isSafeExternalUrl('http://example.com/advisory')).toBe(true);
    expect(isSafeExternalUrl('javascript:alert(1)')).toBe(false);
    expect(isSafeExternalUrl('data:text/html,<script>alert(1)</script>')).toBe(false);
    expect(isSafeExternalUrl('file:///etc/passwd')).toBe(false);
    expect(isSafeExternalUrl('vbscript:msgbox(1)')).toBe(false);
    expect(isSafeExternalUrl('not-a-valid-url')).toBe(false);
    expect(isSafeExternalUrl('')).toBe(false);
    expect(isSafeExternalUrl(null)).toBe(false);
  });

  it('sends only one auth header (Bearer preferred over X-API-Key) (ISS-36/ISS-50)', async () => {
    const { api } = await import('../api/client');
    storage.setItem('sentinel_auth_token', 'sct_tok_123');
    storage.setItem('sentinel_api_key', 'sck_key_456');

    await api.listProjects();
    const h1 = fetchCalls[0].init.headers as Record<string, string>;
    expect(h1['Authorization']).toBe('Bearer sct_tok_123');
    expect(h1['X-API-Key']).toBeUndefined();

    storage.removeItem('sentinel_auth_token');
    await api.listProjects();
    const h2 = fetchCalls[1].init.headers as Record<string, string>;
    expect(h2['Authorization']).toBeUndefined();
    expect(h2['X-API-Key']).toBe('sck_key_456');
  });

  it('preserves Content-Type when sending X-Bootstrap-Token (ISS-50)', async () => {
    const { api } = await import('../api/client');
    await api.bootstrapAdmin({
      username: 'admin@example.com',
      name: 'Admin',
      password: 'VeryStrongPassword#2026',
      bootstrap_token: 'btok_123456789012345678901234',
    });
    const headers = fetchCalls[0].init.headers as Record<string, string>;
    expect(headers['Content-Type']).toBe('application/json');
    expect(headers['X-Bootstrap-Token']).toBe('btok_123456789012345678901234');
  });

  it('clears auth token, API key, and user on 401 and skips clear on /auth/login (ISS-50)', async () => {
    const { api } = await import('../api/client');
    storage.setItem('sentinel_auth_token', 'sct_expired');
    storage.setItem('sentinel_api_key', 'sck_stale');
    storage.setItem('sentinel_user', JSON.stringify({ role: 'analyst' }));

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response(JSON.stringify({ detail: 'Unauthorized' }), { status: 401 }))
    );

    await expect(api.login({ username: 'u@example.com', password: 'wrong' })).rejects.toThrow();
    expect(storage.getItem('sentinel_auth_token')).toBe('sct_expired');

    await expect(api.listProjects()).rejects.toThrow();
    expect(storage.getItem('sentinel_auth_token')).toBeNull();
    expect(storage.getItem('sentinel_api_key')).toBeNull();
    expect(storage.getItem('sentinel_user')).toBeNull();
    expect(dispatchedEvents).toContain('sentinel:auth-expired');
  });

  it('URL-encodes compare/diff IDs and forwards What-If actions (ISS-46/ISS-50)', async () => {
    const { api } = await import('../api/client');
    await api.compareScans('scan/a', 'scan b');
    expect(fetchCalls[0].url).toContain('/scans/scan%2Fa/compare/scan%20b');

    await api.simulateRemediation('scn_1', {
      action: 'replace',
      component_purl: 'pkg:npm/lodash@4.17.20',
      target_version: '4.17.21',
    });
    const body = JSON.parse(String(fetchCalls[1].init.body));
    expect(body).toEqual({
      action: 'replace',
      component_purl: 'pkg:npm/lodash@4.17.20',
      target_version: '4.17.21',
    });
  });

  it('enforces ReportsPage field mapping, WhatIf replace UI, and viewer RBAC gating (ISS-51/ISS-57)', () => {
    const root = path.resolve(__dirname, '..');
    const reportsSrc = fs.readFileSync(path.join(root, 'pages/ReportsPage.tsx'), 'utf8');
    expect(reportsSrc).toContain('total_dependencies ?? scanReport.summary?.total_components');
    expect(reportsSrc).not.toContain('PASS (SSDF)');
    expect(reportsSrc).not.toContain('SLSA Level 2 — PASS');

    const whatIfSrc = fs.readFileSync(path.join(root, 'pages/WhatIfSimulator.tsx'), 'utf8');
    expect(whatIfSrc).toContain("'upgrade'");
    expect(whatIfSrc).toContain("'remove'");
    expect(whatIfSrc).toContain("'replace'");

    const policiesSrc = fs.readFileSync(path.join(root, 'pages/Policies.tsx'), 'utf8');
    expect(policiesSrc).toContain("u?.role === 'admin' || u?.role === 'analyst'");
    expect(policiesSrc).toContain('selectedProjectId && canMutate');

    const monSrc = fs.readFileSync(path.join(root, 'pages/MonitoringPage.tsx'), 'utf8');
    expect(monSrc).toContain("u?.role === 'admin' || u?.role === 'analyst'");
    expect(monSrc).toContain('canMutate && (');
  });
});
