import { useEffect, useState } from 'react';
import { api } from '../api/client';

export default function SettingsPage() {
  const [apiKey, setApiKey] = useState(localStorage.getItem('sentinel_api_key') || '');
  const [saved, setSaved] = useState(false);
  const [intelStatus, setIntelStatus] = useState<string>('Checking...');
  const [aiStatusText, setAiStatusText] = useState<string>('Checking...');
  const [notifEnabled, setNotifEnabled] = useState(true);
  const [notifEmails, setNotifEmails] = useState('');
  const [notifWebhook, setNotifWebhook] = useState('');
  const [notifMinSeverity, setNotifMinSeverity] = useState('HIGH');
  const [notifFixAvail, setNotifFixAvail] = useState(true);
  const [notifSaving, setNotifSaving] = useState(false);
  const [notifMessage, setNotifMessage] = useState<string | null>(null);
  const [notifError, setNotifError] = useState<string | null>(null);

  const canMutate = (() => {
    try {
      const u = JSON.parse(localStorage.getItem('sentinel_user') || 'null');
      return u?.role === 'admin' || u?.role === 'analyst';
    } catch {
      return false;
    }
  })();

  useEffect(() => {
    api.getIntelligenceStatus()
      .then(res => setIntelStatus(`${res.overall_status} (OSV/GHSA/NVD/KEV)`))
      .catch(() => setIntelStatus('Unavailable (sign in to inspect)'));
    api.getAIStatus()
      .then(res => setAiStatusText(`${res.provider}${res.model ? ` (${res.model})` : ''}`))
      .catch(() => setAiStatusText('Unavailable'));
    api.getNotificationSettings()
      .then(res => {
        setNotifEnabled(Boolean(res?.enabled ?? true));
        setNotifEmails(res?.email_recipients || '');
        setNotifWebhook(res?.webhook_url || '');
        setNotifMinSeverity(res?.min_severity || 'HIGH');
        setNotifFixAvail(Boolean(res?.notify_fix_available ?? true));
      })
      .catch(() => {});
  }, []);

  const handleSaveNotifications = async () => {
    setNotifSaving(true);
    setNotifMessage(null);
    setNotifError(null);
    try {
      await api.updateNotificationSettings({
        enabled: notifEnabled,
        email_recipients: notifEmails,
        webhook_url: notifWebhook,
        min_severity: notifMinSeverity,
        notify_fix_available: notifFixAvail,
      });
      setNotifMessage('Notification preferences saved.');
      setTimeout(() => setNotifMessage(null), 3000);
    } catch (err: any) {
      setNotifError(err?.message || 'Failed to save notification settings.');
    } finally {
      setNotifSaving(false);
    }
  };

  const handleSaveKey = () => {
    localStorage.setItem('sentinel_api_key', apiKey);
    setSaved(true);
    setTimeout(() => setSaved(false), 2000);
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="border-b border-sentinel-border pb-4">
        <h1 className="text-2xl font-bold text-white flex items-center gap-2">
          <span>⚙️</span> Platform Settings
        </h1>
        <p className="text-sm text-gray-400 mt-1">
          Organization preferences, API credentials, and deterministic engine thresholds
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        {/* API Credentials */}
        <div className="card p-6 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <span>🔑</span> API Key Configuration
          </h2>
          <p className="text-xs text-gray-400">
            Configure an organization-scoped API key (<code className="bg-sentinel-surface px-1.5 py-0.5 rounded text-sentinel-accent font-mono">sck_...</code>) issued via <code className="bg-sentinel-surface px-1.5 py-0.5 rounded text-sentinel-accent font-mono">/api/v1/auth/api-keys</code>, sent in <code className="bg-sentinel-surface px-1.5 py-0.5 rounded text-sentinel-accent font-mono">X-API-Key</code>.
          </p>
          <div className="space-y-2">
            <input
              type="password"
              autoComplete="new-password"
              placeholder="Enter Organization Scoped API Key (sck_...)"
              value={apiKey}
              onChange={e => setApiKey(e.target.value)}
              className="input-field text-xs py-2 font-mono"
            />
            <div className="flex justify-between items-center pt-2">
              <span className="text-[11px] text-gray-500">Stored in browser localStorage</span>
              <button onClick={handleSaveKey} className="btn-primary text-xs py-1.5 px-4">
                {saved ? '✓ Saved!' : 'Save Key'}
              </button>
            </div>
          </div>
        </div>

        {/* Storage Architecture */}
        <div className="card p-6 space-y-4">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <span>💾</span> Backend Persistence Status
          </h2>
          <div className="space-y-3 text-xs">
            <div className="flex justify-between py-1.5 border-b border-sentinel-border">
              <span className="text-gray-400">Active Storage Engine:</span>
              <span className="text-green-400 font-semibold">Configured via backend SCS_DATABASE_URL</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-sentinel-border">
              <span className="text-gray-400">PostgreSQL Ready:</span>
              <span className="text-sentinel-accent font-semibold">SQLAlchemy Dialect (SQLite dev / PostgreSQL prod)</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-sentinel-border">
              <span className="text-gray-400">Emergency JSON Fallback:</span>
              <span className="text-gray-300 font-semibold">Non-production environments only</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-sentinel-border">
              <span className="text-gray-400">Intelligence Status:</span>
              <span className="text-white font-semibold">{intelStatus}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-gray-400">AI Security Analyst:</span>
              <span className="text-white font-semibold">{aiStatusText}</span>
            </div>
          </div>
        </div>

        {/* Alert Notification Preferences */}
        <div className="card p-6 space-y-4 md:col-span-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <span>🔔</span> Continuous Monitoring &amp; Alert Notifications
              </h2>
              <p className="text-xs text-gray-400 mt-0.5">
                Configure organization-scoped email recipients, HTTPS webhook URL, and minimum alert severity.
              </p>
            </div>
            <label className="flex items-center gap-2 text-xs text-gray-200 cursor-pointer">
              <input
                type="checkbox"
                checked={notifEnabled}
                onChange={e => setNotifEnabled(e.target.checked)}
                disabled={!canMutate}
              />
              <span>Alerts Enabled</span>
            </label>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="space-y-1.5">
              <label htmlFor="notif-emails" className="text-gray-400 block uppercase text-[10px] font-semibold">
                Email Recipients (comma-separated)
              </label>
              <input
                id="notif-emails"
                type="text"
                placeholder="security@company.com, devops@company.com"
                value={notifEmails}
                onChange={e => setNotifEmails(e.target.value)}
                disabled={!canMutate}
                className="input-field text-xs py-2"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="notif-webhook" className="text-gray-400 block uppercase text-[10px] font-semibold">
                HTTPS Webhook URL (optional)
              </label>
              <input
                id="notif-webhook"
                type="url"
                placeholder="https://hooks.slack.com/services/..."
                value={notifWebhook}
                onChange={e => setNotifWebhook(e.target.value)}
                disabled={!canMutate}
                className="input-field text-xs py-2 font-mono"
              />
            </div>

            <div className="space-y-1.5">
              <label htmlFor="notif-severity" className="text-gray-400 block uppercase text-[10px] font-semibold">
                Minimum Alert Severity
              </label>
              <select
                id="notif-severity"
                value={notifMinSeverity}
                onChange={e => setNotifMinSeverity(e.target.value)}
                disabled={!canMutate}
                className="input-field text-xs py-2"
              >
                <option value="CRITICAL">CRITICAL only</option>
                <option value="HIGH">HIGH &amp; CRITICAL</option>
                <option value="MEDIUM">MEDIUM &amp; above</option>
                <option value="LOW">ALL (LOW &amp; above)</option>
              </select>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-sentinel-border">
            <label className="flex items-center gap-2 text-xs text-gray-300 cursor-pointer">
              <input
                type="checkbox"
                checked={notifFixAvail}
                onChange={e => setNotifFixAvail(e.target.checked)}
                disabled={!canMutate}
              />
              <span>Notify when a new fixed version becomes available for an open alert</span>
            </label>

            <div className="flex items-center gap-3">
              {notifMessage && <span className="text-xs text-green-400">{notifMessage}</span>}
              {notifError && <span className="text-xs text-red-400">{notifError}</span>}
              {canMutate && (
                <button
                  onClick={handleSaveNotifications}
                  disabled={notifSaving}
                  className="btn-primary text-xs py-1.5 px-4 whitespace-nowrap"
                >
                  {notifSaving ? 'Saving...' : 'Save Preferences'}
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Engine Rules & Thresholds */}
        <div className="card p-6 space-y-4 md:col-span-2">
          <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
            <span>🛡️</span> Deterministic Security Engine Parameters
          </h2>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
            <div className="bg-sentinel-surface p-3 rounded-lg border border-sentinel-border">
              <span className="text-gray-400 block uppercase text-[10px]">Vulnerability Weight</span>
              <span className="text-base font-bold text-white mt-1 block">40%</span>
              <span className="text-gray-500 text-[10px]">OSV / GHSA / NVD</span>
            </div>
            <div className="bg-sentinel-surface p-3 rounded-lg border border-sentinel-border">
              <span className="text-gray-400 block uppercase text-[10px]">Behavioral Weight</span>
              <span className="text-base font-bold text-white mt-1 block">20%</span>
              <span className="text-gray-500 text-[10px]">Post-install hooks</span>
            </div>
            <div className="bg-sentinel-surface p-3 rounded-lg border border-sentinel-border">
              <span className="text-gray-400 block uppercase text-[10px]">Typosquatting Weight</span>
              <span className="text-base font-bold text-white mt-1 block">20%</span>
              <span className="text-gray-500 text-[10px]">Levenshtein distance</span>
            </div>
            <div className="bg-sentinel-surface p-3 rounded-lg border border-sentinel-border">
              <span className="text-gray-400 block uppercase text-[10px]">Reputation Weight</span>
              <span className="text-base font-bold text-white mt-1 block">10%</span>
              <span className="text-gray-500 text-[10px]">Known-bad packages</span>
            </div>
            <div className="bg-sentinel-surface p-3 rounded-lg border border-sentinel-border">
              <span className="text-gray-400 block uppercase text-[10px]">Health & Hygiene</span>
              <span className="text-base font-bold text-white mt-1 block">10%</span>
              <span className="text-gray-500 text-[10px]">Unpinned wildcards</span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
