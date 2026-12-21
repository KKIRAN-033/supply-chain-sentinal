import { useEffect, useState } from 'react';
import { api } from '../api/client';

export default function MonitoringPage() {
  const [projects, setProjects] = useState<any[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>('');
  const [status, setStatus] = useState<any | null>(null);
  const [aiStatus, setAiStatus] = useState<any | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [matching, setMatching] = useState(false);
  const [syncNotice, setSyncNotice] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const canMutate = (() => {
    try {
      const u = JSON.parse(localStorage.getItem('sentinel_user') || 'null');
      return u?.role === 'admin' || u?.role === 'analyst';
    } catch {
      return false;
    }
  })();

  useEffect(() => {
    api.listProjects()
      .then(prjs => {
        setProjects(prjs);
        if (prjs.length > 0) {
          const saved = localStorage.getItem('sentinel_active_project');
          const current = prjs.find(p => p.id === saved) ? saved! : prjs[0].id;
          setSelectedProjectId(current);
        }
      })
      .catch(console.error)
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    const handleStorage = () => {
      const saved = localStorage.getItem('sentinel_active_project');
      if (saved && saved !== selectedProjectId) setSelectedProjectId(saved);
    };
    const handleCustomChange = (e: any) => {
      if (e.detail && e.detail !== selectedProjectId) setSelectedProjectId(e.detail);
    };
    window.addEventListener('storage', handleStorage);
    window.addEventListener('sentinel:project-change', handleCustomChange);
    const handleMatchNow = async () => {
    setMatching(true);
    setSyncNotice(null);
    try {
      const res = await api.matchAdvisoriesNow();
      setSyncNotice(
        `Advisory match complete: ${res.matched ?? 0} matched, ${res.created ?? 0} new alert(s), ${res.deduplicated ?? 0} deduplicated.`
      );
      if (selectedProjectId) loadMonitoring(selectedProjectId);
    } catch (err: any) {
      setSyncNotice(`Match error: ${err?.message || 'Unauthorized or unavailable'}`);
    } finally {
      setMatching(false);
    }
  };

  return () => {
      window.removeEventListener('storage', handleStorage);
      window.removeEventListener('sentinel:project-change', handleCustomChange);
    };
  }, [selectedProjectId]);

  const handleProjectSelect = (id: string) => {
    setSelectedProjectId(id);
    localStorage.setItem('sentinel_active_project', id);
    window.dispatchEvent(new Event('storage'));
    window.dispatchEvent(new CustomEvent('sentinel:project-change', { detail: id }));
  };

  const loadMonitoring = (projectId: string) => {
    setLoading(true);
    Promise.all([
      api.getMonitoringStatus(projectId),
      api.getAIStatus().catch(() => null),
    ])
      .then(([mon, ai]) => {
        setStatus(mon);
        if (ai) setAiStatus(ai);
      })
      .catch(console.error)
      .finally(() => setLoading(false));
  };

  useEffect(() => {
    if (!selectedProjectId) return;
    loadMonitoring(selectedProjectId);
  }, [selectedProjectId]);

  const handleManualSync = async () => {
    if (!selectedProjectId) return;
    setSyncing(true);
    setSyncNotice(null);
    try {
      const res = await api.triggerIntelligenceSync();
      const updatedTotal = (res.results || []).reduce(
        (acc: number, r: any) => acc + Number(r.records_updated ?? r.records_upserted ?? 0),
        0
      );
      setSyncNotice(`Sync finished (${updatedTotal} records upserted).`);
      loadMonitoring(selectedProjectId);
    } catch (err: any) {
      setSyncNotice(`Sync request error: ${err?.message || 'Unauthorized or unavailable'}`);
    } finally {
      setSyncing(false);
    }
  };

  const handleMatchNow = async () => {
    setMatching(true);
    setSyncNotice(null);
    try {
      const res = await api.matchAdvisoriesNow();
      setSyncNotice(
        `Advisory match complete: ${res.matched ?? 0} matched, ${res.created ?? 0} new alert(s), ${res.deduplicated ?? 0} deduplicated.`
      );
      if (selectedProjectId) loadMonitoring(selectedProjectId);
    } catch (err: any) {
      setSyncNotice(`Match error: ${err?.message || 'Unauthorized or unavailable'}`);
    } finally {
      setMatching(false);
    }
  };

  return (
    <div className="p-6 space-y-6 max-w-7xl mx-auto">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-sentinel-border pb-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <span>📡</span> Continuous Supply Chain Monitoring
          </h1>
          <p className="text-sm text-gray-400 mt-1">
            Advisory feed synchronization status, worker heartbeat, and historical advisory-to-project alert matching
          </p>
        </div>

        <select
          value={selectedProjectId}
          onChange={e => handleProjectSelect(e.target.value)}
          className="input-field py-1.5 px-3 text-sm max-w-xs"
        >
          {projects.map(p => (
            <option key={p.id} value={p.id}>{p.name}</option>
          ))}
        </select>
      </div>

      {loading ? (
        <div className="flex justify-center py-24">
          <div className="animate-spin w-8 h-8 border-2 border-sentinel-accent border-t-transparent rounded-full" />
        </div>
      ) : !status ? (
        <div className="card text-center py-16 text-gray-400">
          Monitoring state not available.
        </div>
      ) : (
        <div className="space-y-6">
          {/* Stale Intelligence Warning Banner */}
          {status.intelligence_status?.stale_warning && (
            <div className="p-3.5 rounded-lg bg-amber-950/50 border border-amber-500/40 text-amber-200 text-xs flex flex-wrap items-center justify-between gap-2">
              <span>
                ⚠️ <strong>Stale Vulnerability Data Warning:</strong> One or more upstream feeds exceed the configured freshness ceiling ({status.intelligence_status?.max_stale_seconds}s). Cached local advisories remain in use; do not treat cached results as real-time upstream verification.
              </span>
              <span className="font-mono text-[11px] uppercase px-2 py-0.5 rounded bg-amber-500/20">
                {status.intelligence_status?.overall_status}
              </span>
            </div>
          )}

          {/* Status Cards */}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
            <div className="card p-4">
              <span className="text-xs text-gray-500 uppercase tracking-wider block">Worker Health</span>
              <span className={`text-base font-bold mt-1 flex items-center gap-2 ${status.worker_alive ? 'text-green-400' : 'text-amber-400'}`}>
                <span className={`w-2 h-2 rounded-full ${status.worker_alive ? 'bg-green-500 animate-pulse' : 'bg-amber-400'}`}></span>
                {status.status_label}
              </span>
              <span className="text-[11px] text-gray-400 mt-1 block truncate">
                {status.worker_status?.last_heartbeat_at
                  ? `Heartbeat: ${String(status.worker_status.last_heartbeat_at).split('.')[0]}`
                  : 'Worker heartbeat not recorded'}
              </span>
            </div>

            <div className="card p-4">
              <span className="text-xs text-gray-500 uppercase tracking-wider block">Last Scan History</span>
              <span className="text-xs font-mono text-white mt-1 block truncate">
                {status.last_scan_at ? status.last_scan_at.split('.')[0] : 'None'}
              </span>
              <span className="text-[11px] text-gray-400 mt-1 block">Historical Scans: {status.total_scans}</span>
            </div>

            <div className="card p-4">
              <span className="text-xs text-gray-500 uppercase tracking-wider block">Intelligence Freshness</span>
              <span className="text-sm font-semibold text-white mt-1 block">
                {status.intelligence_status?.overall_status || 'UNAVAILABLE'}
              </span>
              <span className="text-[11px] text-gray-400 mt-1 block">
                {status.monitored_ecosystems.join(', ') || 'No scans yet'}
              </span>
            </div>

            <div className="card p-4">
              <span className="text-xs text-gray-500 uppercase tracking-wider block">AI Analyst Runtime</span>
              <span className="text-sm font-bold text-sentinel-accent mt-1 block truncate">
                {aiStatus?.provider || 'Deterministic Analyst'}
              </span>
              <span className="text-[11px] text-gray-400 mt-1 block truncate">
                {aiStatus?.model || 'Deterministic mode'}{aiStatus?.fallback_active ? ' · Fallback active' : ''}
              </span>
            </div>
          </div>

          {/* Upstream Intelligence Source Synchronization Matrix */}
          <div className="card p-0 overflow-hidden border border-sentinel-border">
            <div className="p-4 bg-sentinel-card/80 border-b border-sentinel-border flex flex-wrap items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-bold text-white uppercase tracking-wider">
                  Vulnerability Intelligence Sources
                </h2>
                <p className="text-[11px] text-gray-400 mt-0.5">
                  Upstream publication vs. local application fetch timestamps (OSV.dev, GHSA, NVD 2.0, CISA KEV, CVE CNA)
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {syncNotice && <span className="text-xs text-gray-300 font-mono">{syncNotice}</span>}
                {canMutate && (
                  <button
                    onClick={handleMatchNow}
                    disabled={matching}
                    className="px-3 py-1.5 rounded-lg bg-sentinel-surface hover:bg-sentinel-card border border-sentinel-border text-xs font-semibold text-gray-200 whitespace-nowrap"
                  >
                    {matching ? 'Matching...' : '🔔 Match Projects Now'}
                  </button>
                )}
                {canMutate && (
                  <button
                    onClick={handleManualSync}
                    disabled={syncing}
                    className="btn-primary text-xs py-1.5 px-3 disabled:opacity-50"
                  >
                    {syncing ? 'Synchronizing...' : 'Sync Intelligence'}
                  </button>
                )}
              </div>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-sentinel-surface text-gray-400 uppercase text-[10px]">
                  <tr>
                    <th className="px-4 py-2.5">Source</th>
                    <th className="px-4 py-2.5">Freshness</th>
                    <th className="px-4 py-2.5">Last Success (Fetch)</th>
                    <th className="px-4 py-2.5">Upstream Update</th>
                    <th className="px-4 py-2.5">Records Updated</th>
                    <th className="px-4 py-2.5">Last Error</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-sentinel-border/40 text-gray-300">
                  {(status.intelligence_status?.sources || []).map((src: any) => (
                    <tr key={src.source} className="hover:bg-sentinel-card/30">
                      <td className="px-4 py-2.5 font-mono font-semibold text-white uppercase">{src.source}</td>
                      <td className="px-4 py-2.5">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                          src.freshness === 'FRESH' ? 'bg-green-500/20 text-green-400' :
                          src.freshness === 'SYNCING' ? 'bg-blue-500/20 text-blue-400' :
                          src.freshness === 'STALE' ? 'bg-amber-500/20 text-amber-300' :
                          'bg-red-500/20 text-red-300'
                        }`}>
                          {src.freshness}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono text-[11px]">{src.last_success_at ? String(src.last_success_at).split('.')[0] : 'Never'}</td>
                      <td className="px-4 py-2.5 font-mono text-[11px]">{src.last_source_update_at ? String(src.last_source_update_at).split('.')[0] : 'Unknown'}</td>
                      <td className="px-4 py-2.5 font-mono">{src.records_updated ?? 0}</td>
                      <td className="px-4 py-2.5 text-red-300 max-w-xs truncate" title={src.last_error || ''}>{src.last_error || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Real Security Event Stream */}
          <div className="card p-0 overflow-hidden border border-sentinel-border">
            <div className="p-4 bg-sentinel-card/80 border-b border-sentinel-border flex items-center justify-between">
              <h2 className="text-sm font-bold text-white uppercase tracking-wider flex items-center gap-2">
                <span>⚡</span> Security Event Stream ({status.recent_events?.length || 0})
              </h2>
              <span className="text-xs text-gray-400 font-mono">Backend Audit Sync</span>
            </div>

            {(!status.recent_events || status.recent_events.length === 0) ? (
              <div className="p-8 text-center text-gray-500 text-xs">
                No recent security monitoring events recorded.
              </div>
            ) : (
              <div className="divide-y divide-sentinel-border/40">
                {status.recent_events.map((evt: any, idx: number) => {
                  let details: any = null;
                  if (typeof evt.details === 'string') {
                    try { details = JSON.parse(evt.details); } catch { details = null; }
                  } else {
                    details = evt.details;
                  }
                  const handleMatchNow = async () => {
    setMatching(true);
    setSyncNotice(null);
    try {
      const res = await api.matchAdvisoriesNow();
      setSyncNotice(
        `Advisory match complete: ${res.matched ?? 0} matched, ${res.created ?? 0} new alert(s), ${res.deduplicated ?? 0} deduplicated.`
      );
      if (selectedProjectId) loadMonitoring(selectedProjectId);
    } catch (err: any) {
      setSyncNotice(`Match error: ${err?.message || 'Unauthorized or unavailable'}`);
    } finally {
      setMatching(false);
    }
  };

  return (
                    <div key={idx} className="p-4 hover:bg-sentinel-card/40 transition-colors flex items-start justify-between gap-4">
                      <div className="space-y-1">
                        <div className="flex items-center gap-2">
                          <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            evt.action.includes('completed') ? 'bg-green-500/20 text-green-400' :
                            evt.action.includes('started') ? 'bg-blue-500/20 text-blue-400' :
                            'bg-gray-500/20 text-gray-300'
                          }`}>
                            {evt.action.replace(/_/g, ' ')}
                          </span>
                          <span className="text-xs font-mono text-gray-400">{evt.resource_type}: {evt.id}</span>
                        </div>
                        {details && (
                          <p className="text-xs text-gray-300 font-mono">
                            {details.risk_score !== undefined && `Score: ${details.risk_score} pts (${details.risk_level}) · Findings: ${details.findings_count} · Policy: ${details.policy_decision}`}
                            {details.input_type && `Input: ${details.input_type} · Hash: ${details.sbom_hash?.slice(0, 12)}...`}
                          </p>
                        )}
                      </div>
                      <span className="text-xs font-mono text-gray-500 shrink-0">
                        {evt.created_at ? evt.created_at.split('.')[0] : ''}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
