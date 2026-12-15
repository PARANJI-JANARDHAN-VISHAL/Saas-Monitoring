import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import DriveActivityPanel from '../components/DriveActivityPanel';
import ProviderIdentityPanel from '../components/ProviderIdentityPanel';
import {
  Activity,
  Database,
  History,
  Laptop,
  RefreshCw,
  ScrollText,
  Server,
  ShieldCheck,
  ShieldAlert,
  ShieldOff,
} from 'lucide-react';
import {
  disconnectOneDriveOAuth,
  checkRoleProfiles,
  errorMessage,
  getAuditLogs,
  getConsentHistory,
  getDemoJob,
  generateDemoRun,
  getDemoStatus,
  resetDemoRuns,
  getSystemHealth,
  startOneDriveOAuth,
  syncOneDriveFiles,
  testOneDriveIntegration,
} from '../api';
import {
  Badge,
  btnSecondary,
  consentTone,
  cx,
  Drawer,
  EmptyState,
  ErrorState,
  formatDateTime,
  formatNumber,
  InlineNotice,
  inputClass,
  KeyValue,
  LoadingState,
  PageHeader,
  Pagination,
  Panel,
  StatCard,
  statusTone,
  timeAgo,
} from '../components/ui';

const AUDIT_LIMIT = 50;
const CONSENT_LIMIT = 100;

const TABS = [
  { id: 'health', label: 'Operational health', icon: Activity },
  { id: 'audit', label: 'Audit trail', icon: ScrollText },
  { id: 'consent', label: 'Consent history', icon: History },
  { id: 'demo', label: 'Synthetic demo', icon: ShieldAlert },
];

function formatUptime(seconds) {
  const value = Number(seconds);
  if (!Number.isFinite(value) || value < 0) return '—';
  const days = Math.floor(value / 86400);
  const hours = Math.floor((value % 86400) / 3600);
  const minutes = Math.floor((value % 3600) / 60);
  const secs = Math.floor(value % 60);
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m ${secs}s`;
  if (minutes > 0) return `${minutes}m ${secs}s`;
  return `${secs}s`;
}

function IntegrationStatusBadge({ status, configured, label }) {
  const normalizedStatus = status || (configured ? 'configured' : 'not_configured');
  if (normalizedStatus === 'failed' || normalizedStatus === 'error') {
    return <Badge tone="red">{label}: Error</Badge>;
  }
  if (normalizedStatus === 'connected') {
    return <Badge tone="green">{label}: Connected</Badge>;
  }
  if (normalizedStatus === 'configured') {
    return <Badge tone="amber">{label}: Configured</Badge>;
  }
  return <Badge tone="neutral">{label}: Not configured</Badge>;
}

function piiEngineLabel(privacy) {
  const status = privacy?.status;
  if (status === 'presidio') return 'Presidio (en_core_web_sm)';
  if (status === 'regex') return 'Regex (configured)';
  if (status === 'regex_fallback') return 'Regex fallback';
  if (status === 'unavailable') return 'Unavailable';
  return privacy?.active || 'Unavailable';
}

function piiEngineTone(privacy) {
  const status = privacy?.status;
  if (status === 'presidio') return 'green';
  if (status === 'regex') return 'amber';
  if (status === 'regex_fallback') return 'orange';
  return 'red';
}

export default function SystemHealth() {
  const [tab, setTab] = useState('health');

  const [health, setHealth] = useState(null);
  const [healthLoading, setHealthLoading] = useState(true);
  const [healthRefreshing, setHealthRefreshing] = useState(false);
  const [healthError, setHealthError] = useState('');

  const [auditLogs, setAuditLogs] = useState([]);
  const [auditLoading, setAuditLoading] = useState(false);
  const [auditError, setAuditError] = useState('');
  const [auditSkip, setAuditSkip] = useState(0);
  const [auditFilters, setAuditFilters] = useState({ actor_id: '', action: '', target_type: '' });
  const [appliedAuditFilters, setAppliedAuditFilters] = useState({ actor_id: '', action: '', target_type: '' });
  const [selectedAudit, setSelectedAudit] = useState(null);

  const [demoStatus, setDemoStatus] = useState(null);
  const [demoLoading, setDemoLoading] = useState(false);
  const [demoBusy, setDemoBusy] = useState(false);
  const [demoError, setDemoError] = useState('');
  const [demoResult, setDemoResult] = useState(null);
  const demoMounted = useRef(true);
  useEffect(() => {
    demoMounted.current = true;
    return () => { demoMounted.current = false; };
  }, []);

  const [consentHistory, setConsentHistory] = useState([]);
  const [consentLoading, setConsentLoading] = useState(false);
  const [consentError, setConsentError] = useState('');
  const [consentUser, setConsentUser] = useState('');
  const [appliedConsentUser, setAppliedConsentUser] = useState('');

  const [oneDriveBusy, setOneDriveBusy] = useState(false);
  const [oneDriveNotice, setOneDriveNotice] = useState(null);
  const [oneDriveMfaRequired, setOneDriveMfaRequired] = useState(false);
  const [oneDriveMfaCode, setOneDriveMfaCode] = useState('');

  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const od = params.get('onedrive');
    if (od === 'connected') {
      setOneDriveNotice({ tone: 'success', text: 'Microsoft OneDrive delegated OAuth connection verified.' });
    } else if (od === 'error') {
      const reason = params.get('reason') || 'authorization_failed';
      setOneDriveNotice({ tone: 'danger', text: `OneDrive authorization failed (${reason}).` });
    }
    if (od) {
      params.delete('onedrive');
      params.delete('reason');
      const next = `${window.location.pathname}${params.toString() ? `?${params.toString()}` : ''}`;
      window.history.replaceState({}, '', next);
    }
  }, []);

  const loadHealth = useCallback(async ({ silent = false } = {}) => {
    if (silent) setHealthRefreshing(true);
    else setHealthLoading(true);
    setHealthError('');
    try {
      const result = await getSystemHealth();
      setHealth(result);
    } catch (err) {
      setHealthError(errorMessage(err, 'Could not load system health.'));
    } finally {
      setHealthLoading(false);
      setHealthRefreshing(false);
    }
  }, []);

  const loadAudit = useCallback(
    async ({ silent = false, nextSkip = auditSkip } = {}) => {
      if (!silent) setAuditLoading(true);
      setAuditError('');
      try {
        const result = await getAuditLogs({
          limit: AUDIT_LIMIT,
          skip: nextSkip,
          actor_id: appliedAuditFilters.actor_id || undefined,
          action: appliedAuditFilters.action || undefined,
          target_type: appliedAuditFilters.target_type || undefined,
        });
        setAuditLogs(Array.isArray(result) ? result : []);
      } catch (err) {
        setAuditError(errorMessage(err, 'Could not load the audit trail.'));
      } finally {
        setAuditLoading(false);
      }
    },
    [auditSkip, appliedAuditFilters],
  );

  const loadConsent = useCallback(async () => {
    setConsentLoading(true);
    setConsentError('');
    try {
      const result = await getConsentHistory({
        limit: CONSENT_LIMIT,
        user_id: appliedConsentUser || undefined,
      });
      setConsentHistory(Array.isArray(result) ? result : []);
    } catch (err) {
      setConsentError(errorMessage(err, 'Could not load consent history.'));
    } finally {
      setConsentLoading(false);
    }
  }, [appliedConsentUser]);

  const loadDemo = useCallback(async () => {
    setDemoLoading(true);
    setDemoError('');
    try {
      setDemoStatus(await getDemoStatus());
    } catch (err) {
      setDemoError(errorMessage(err, 'Could not load synthetic demo status.'));
    } finally {
      setDemoLoading(false);
    }
  }, []);

  useEffect(() => {
    loadHealth();
  }, [loadHealth]);

  useEffect(() => {
    if (tab === 'audit') loadAudit();
  }, [tab, loadAudit]);

  useEffect(() => {
    if (tab === 'consent') loadConsent();
  }, [tab, loadConsent]);

  useEffect(() => {
    if (tab === 'demo') loadDemo();
  }, [tab, loadDemo]);

  const applyAuditFilters = () => {
    setAuditSkip(0);
    setAppliedAuditFilters({
      actor_id: auditFilters.actor_id.trim(),
      action: auditFilters.action.trim(),
      target_type: auditFilters.target_type.trim(),
    });
    if (auditSkip === 0) loadAudit({ nextSkip: 0 });
  };

  const resetAuditFilters = () => {
    const empty = { actor_id: '', action: '', target_type: '' };
    setAuditFilters(empty);
    setAppliedAuditFilters(empty);
    setAuditSkip(0);
    if (auditSkip === 0) loadAudit({ nextSkip: 0 });
  };

  const refreshCurrent = () => {
    if (tab === 'health') loadHealth({ silent: true });
    else if (tab === 'audit') loadAudit({ silent: true });
    else if (tab === 'consent') loadConsent();
    else loadDemo();
  };

  const generateDemo = async () => {
    setDemoBusy(true);
    setDemoError('');
    setDemoResult(null);
    try {
      const started = await generateDemoRun();
      if (started.job_id) {
        let completed = false;
        for (let attempt = 0; attempt < 180 && demoMounted.current; attempt += 1) {
          await new Promise((resolve) => setTimeout(resolve, 2500));
          if (!demoMounted.current) return;
          const job = await getDemoJob(started.job_id);
          if (job.status === 'FAILED') throw new Error(job.error || 'Demo generation failed.');
          if (job.status === 'COMPLETED') {
            setDemoResult(job.result);
            completed = true;
            break;
          }
        }
        if (!completed) {
          if (demoMounted.current) setDemoError(`Demo job ${started.job_id} is still running. Refresh the demo history later.`);
          return;
        }
      } else {
        setDemoResult(started);
      }
      await Promise.all([loadDemo(), loadHealth({ silent: true })]);
    } catch (err) {
      setDemoError(errorMessage(err, 'Could not generate synthetic demo data.'));
    } finally {
      setDemoBusy(false);
    }
  };

  const resetDemo = async () => {
    setDemoBusy(true);
    setDemoError('');
    try {
      setDemoResult(await resetDemoRuns());
      await Promise.all([loadDemo(), loadHealth({ silent: true })]);
    } catch (err) {
      setDemoError(errorMessage(err, 'Could not reset synthetic demo data.'));
    } finally {
      setDemoBusy(false);
    }
  };

  const verifyRoleProfiles = async () => {
    setDemoBusy(true);
    setDemoError('');
    try {
      setDemoResult(await checkRoleProfiles());
    } catch (err) {
      setDemoError(errorMessage(err, 'Could not verify role profiles.'));
    } finally {
      setDemoBusy(false);
    }
  };

  const runOneDriveAction = async (actionFn, successText) => {
    setOneDriveBusy(true);
    setOneDriveNotice(null);
    try {
      const code = oneDriveMfaCode.trim() || undefined;
      const result = await actionFn(code);
      setOneDriveMfaRequired(false);
      setOneDriveMfaCode('');
      if (result?.authorization_url) {
        window.location.assign(result.authorization_url);
        return;
      }
      if (successText) {
        setOneDriveNotice({
          tone: 'success',
          text: typeof successText === 'function' ? successText(result) : successText,
        });
      }
      await loadHealth({ silent: true });
    } catch (err) {
      const detail = err?.response?.data?.detail;
      if (err?.response?.status === 403 && typeof detail === 'string' && detail.toLowerCase().includes('mfa')) {
        setOneDriveMfaRequired(true);
        setOneDriveNotice({ tone: 'warning', text: detail });
      } else {
        setOneDriveNotice({ tone: 'danger', text: errorMessage(err, 'OneDrive operation failed.') });
      }
    } finally {
      setOneDriveBusy(false);
    }
  };

  const databaseConnected = Boolean(health?.database?.connected);
  const collections = health?.database?.collections;
  const collectionEntries = useMemo(() => Object.entries(collections || {}), [collections]);
  const totalDocuments = useMemo(
    () =>
      collectionEntries.reduce((total, [, value]) => total + (Number.isFinite(Number(value)) ? Number(value) : 0), 0),
    [collectionEntries],
  );

  const busy = healthRefreshing || auditLoading || consentLoading || demoLoading || demoBusy;

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Operations"
        title="System health"
        subtitle="Live operational state, append-only audit trail and consent transition history. Unavailable counters are reported as unavailable, not replaced with zero or synthetic values."
        actions={
          <button type="button" onClick={refreshCurrent} className={btnSecondary} disabled={busy}>
            <RefreshCw size={14} className={busy ? 'animate-spin' : ''} />
            Refresh
          </button>
        }
      />

      <div className="flex flex-wrap gap-1 rounded-xl border border-slate-800 bg-[#111827]/80 p-1">
        {TABS.map((item) => {
          const Icon = item.icon;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => setTab(item.id)}
              className={cx(
                'inline-flex items-center gap-2 rounded-lg px-3 py-2 text-xs font-semibold transition',
                tab === item.id ? 'bg-blue-500/10 text-blue-300 ring-1 ring-inset ring-blue-500/20' : 'text-slate-400 hover:bg-slate-800/60 hover:text-slate-100',
              )}
            >
              <Icon size={14} />
              {item.label}
            </button>
          );
        })}
      </div>

      {tab === 'health' ? (
        healthError ? (
          <ErrorState message={healthError} onRetry={() => loadHealth()} />
        ) : healthLoading && !health ? (
          <LoadingState label="Reading live service health…" />
        ) : health ? (
          <>
            <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
              <StatCard
                label="Database"
                value={databaseConnected ? 'Connected' : 'Unavailable'}
                hint={health.database?.name || 'MongoDB'}
                icon={Database}
                tone={databaseConnected ? 'green' : 'red'}
              />
              <StatCard label="Active devices" value={formatNumber(health.devices?.active)} hint={`${formatNumber(health.devices?.stale)} stale`} icon={Laptop} tone="blue" />
              <StatCard label="Documents counted" value={formatNumber(totalDocuments)} hint="Across reported collections" icon={Server} tone="purple" />
              <StatCard label="Uptime" value={formatUptime(health.uptime_seconds)} hint={`Version ${health.version}`} icon={Activity} tone="amber" />
            </div>

            {databaseConnected ? (
              <InlineNotice tone="success">
                The API is serving requests and the MongoDB ping succeeded.
              </InlineNotice>
            ) : (
              <InlineNotice tone="danger">
                MongoDB is not reachable. Data-backed pages will return service-unavailable errors until the
                database connection is restored.
              </InlineNotice>
            )}

            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <DriveActivityPanel />
              <ProviderIdentityPanel />
              <Panel title="Memory monitoring" subtitle="Recent five-minute samples retained for up to 24 hours">
                <div className="grid grid-cols-2 gap-3">
                  <KeyValue label="Container usage">{health.memory?.current?.container_bytes != null ? `${(health.memory.current.container_bytes / 1048576).toFixed(1)} MiB` : 'Unavailable'}</KeyValue>
                  <KeyValue label="Container limit">{health.memory?.current?.limit_bytes != null ? `${(health.memory.current.limit_bytes / 1048576).toFixed(1)} MiB` : 'Unavailable'}</KeyValue>
                  <KeyValue label="Highest sample">{health.memory?.highest_sample_bytes != null ? `${(health.memory.highest_sample_bytes / 1048576).toFixed(1)} MiB` : 'Unavailable'}</KeyValue>
                  <KeyValue label="Samples">{health.memory?.sample_count ?? 0}</KeyValue>
                </div>
              </Panel>
              <Panel title="Service" subtitle="Reported by the running API process">
                <div className="grid grid-cols-2 gap-3">
                  <KeyValue label="Version">{health.version}</KeyValue>
                  <KeyValue label="Environment">{health.environment}</KeyValue>
                  <KeyValue label="Server time">{formatDateTime(health.server_time)}</KeyValue>
                  <KeyValue label="Uptime">{formatUptime(health.uptime_seconds)}</KeyValue>
                  <KeyValue label="Database">{health.database?.name || '—'}</KeyValue>
                  <KeyValue label="Risk auto-analysis">{health.risk_engine?.auto_enabled ? 'Enabled' : 'Disabled'}</KeyValue>
                  <KeyValue label="Privacy engine configured">{health.privacy_engine?.configured || '—'}</KeyValue>
                  <KeyValue label="Privacy engine active">{piiEngineLabel(health.privacy_engine)}</KeyValue>
                  <KeyValue label="Privacy model">{health.privacy_engine?.model_name || 'en_core_web_sm'}</KeyValue>
                  <KeyValue label="Privacy probe">{health.privacy_engine?.checked_at ? formatDateTime(health.privacy_engine.checked_at) : '—'}</KeyValue>
                  <KeyValue label="OCR engine">
                    {health.ocr_engine?.available
                      ? `${health.ocr_engine.engine} ${health.ocr_engine.version || ''}`.trim()
                      : 'Not configured'}
                  </KeyValue>
                  <KeyValue label="Event retention">{formatNumber(health.retention?.events_days)} days</KeyValue>
                  <KeyValue label="Audit retention">{formatNumber(health.retention?.audit_days)} days</KeyValue>
                </div>
              </Panel>

              <Panel title="Device fleet" subtitle="Enrollment state from the devices collection">
                <div className="grid grid-cols-2 gap-3">
                  <KeyValue label="Active">{formatNumber(health.devices?.active)}</KeyValue>
                  <KeyValue label="Revoked">{formatNumber(health.devices?.revoked)}</KeyValue>
                  <KeyValue label="Stale heartbeats">{formatNumber(health.devices?.stale)}</KeyValue>
                  <KeyValue label="Stale after">{formatNumber(health.devices?.stale_after_seconds)} seconds</KeyValue>
                </div>
                <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                  A device is stale when it is still marked ACTIVE but its last heartbeat is older than the
                  configured threshold. Staleness does not revoke the credential automatically.
                </p>
              </Panel>
            </div>

            <Panel title="Collections" subtitle="Document counts measured from the live database" bodyClassName="p-0">
              {collectionEntries.length === 0 ? (
                <p className="p-4 text-xs text-slate-500">No collection counts were reported.</p>
              ) : (
                <div className="grid grid-cols-2 gap-px bg-slate-800 sm:grid-cols-3 xl:grid-cols-5">
                  {collectionEntries.map(([name, value]) => (
                    <div key={name} className="bg-[#111827] p-4">
                      <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">{name.replaceAll('_', ' ')}</p>
                      <p className="mt-1 text-xl font-bold tabular-nums text-white">{value == null ? '—' : formatNumber(value)}</p>
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <Panel title="Integrations" subtitle="External notification and tracking services">
                <div className="space-y-3">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-200">Slack Notifications</p>
                        <p className="text-[11px] text-slate-400">Automated alerts for HIGH and CRITICAL security events</p>
                      </div>
                      <IntegrationStatusBadge
                        status={health.integrations?.slack?.status}
                        configured={Boolean(health.integrations?.slack_configured)}
                        label="Slack"
                      />
                    </div>
                    {health.integrations?.slack?.error && (
                      <p className="mt-2 text-[10px] text-red-400">
                        Error: {health.integrations.slack.error}
                      </p>
                    )}
                    {health.integrations?.slack?.last_delivery_at && (
                      <p className="mt-1 text-[10px] text-slate-500">
                        Last delivery: {formatDateTime(health.integrations.slack.last_delivery_at)}
                      </p>
                    )}
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-200">Jira Incident Tracking</p>
                        <p className="text-[11px] text-slate-400">
                          Automatic ticket provisioning in project{' '}
                          <span className="font-mono text-slate-300">
                            {health.integrations?.jira?.project_key || 'SEC'}
                          </span>
                        </p>
                      </div>
                      <IntegrationStatusBadge
                        status={health.integrations?.jira?.status}
                        configured={Boolean(health.integrations?.jira_configured)}
                        label="Jira"
                      />
                    </div>
                    {health.integrations?.jira?.error && (
                      <p className="mt-2 text-[10px] text-red-400">
                        Error: {health.integrations.jira.error}
                      </p>
                    )}
                    {health.integrations?.jira?.last_delivery_at && (
                      <p className="mt-1 text-[10px] text-slate-500">
                        Last delivery: {formatDateTime(health.integrations.jira.last_delivery_at)}
                        {health.integrations.jira.last_issue_key && (
                          <span className="ml-2 font-mono text-slate-300">
                            ({health.integrations.jira.last_issue_key})
                          </span>
                        )}
                      </p>
                    )}
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-200">Google Drive Storage</p>
                        <p className="text-[11px] text-slate-400">Workspace file analysis and audit synchronization</p>
                      </div>
                      <IntegrationStatusBadge
                        status={health.integrations?.google_drive?.status}
                        configured={Boolean(health.integrations?.google_drive_configured)}
                        label="Google Drive"
                      />
                    </div>
                    {health.integrations?.google_drive?.error && (
                      <p className="mt-2 text-[10px] text-red-400">
                        Error: {health.integrations.google_drive.error}
                      </p>
                    )}
                    {health.integrations?.google_drive?.last_sync_at && (
                      <p className="mt-1 text-[10px] text-slate-500">
                        Last sync: {formatDateTime(health.integrations.google_drive.last_sync_at)}
                        {health.integrations.google_drive.last_sync_result && (
                          <span className="ml-2 text-slate-400">
                            ({health.integrations.google_drive.last_sync_result})
                          </span>
                        )}
                      </p>
                    )}
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-200">OneDrive / SharePoint</p>
                        <p className="text-[11px] text-slate-400">
                          {health.integrations?.onedrive?.auth_mode === 'delegated'
                            ? 'Delegated OAuth 2.0 (personal OneDrive) metadata & content monitoring'
                            : 'Microsoft Graph document library monitoring'}
                        </p>
                      </div>
                      <IntegrationStatusBadge
                        status={health.integrations?.onedrive?.status}
                        configured={Boolean(health.integrations?.onedrive_configured)}
                        label="OneDrive"
                      />
                    </div>
                    {health.integrations?.onedrive?.account_label && (
                      <p className="mt-1 text-[10px] text-slate-400">
                        Account: {health.integrations.onedrive.account_label}
                        {health.integrations.onedrive.drive_type ? ` (${health.integrations.onedrive.drive_type})` : ''}
                      </p>
                    )}
                    {health.integrations?.onedrive?.error && (
                      <p className="mt-2 text-[10px] text-red-400">
                        Error: {health.integrations.onedrive.error}
                      </p>
                    )}
                    {health.integrations?.onedrive?.last_sync_at && (
                      <p className="mt-1 text-[10px] text-slate-500">
                        Last sync: {formatDateTime(health.integrations.onedrive.last_sync_at)}
                      </p>
                    )}
                    {oneDriveNotice && (
                      <div className="mt-2">
                        <InlineNotice tone={oneDriveNotice.tone}>{oneDriveNotice.text}</InlineNotice>
                      </div>
                    )}
                    {oneDriveMfaRequired && (
                      <div className="mt-2 flex flex-wrap items-center gap-2">
                        <input
                          type="text"
                          inputMode="numeric"
                          maxLength={6}
                          placeholder="6-digit MFA code"
                          value={oneDriveMfaCode}
                          onChange={(e) => setOneDriveMfaCode(e.target.value)}
                          className={`${inputClass} w-40 py-1 text-xs`}
                        />
                      </div>
                    )}
                    <div className="mt-3 flex flex-wrap gap-2">
                      {health.integrations?.onedrive?.oauth_app_configured &&
                      !health.integrations?.onedrive?.oauth_connected &&
                      health.integrations?.onedrive?.auth_mode !== 'app_only' ? (
                        <button
                          type="button"
                          className={btnSecondary}
                          disabled={oneDriveBusy}
                          onClick={() => runOneDriveAction((code) => startOneDriveOAuth(code))}
                        >
                          Connect OneDrive
                        </button>
                      ) : null}
                      {health.integrations?.onedrive?.oauth_connected ? (
                        <>
                          <button
                            type="button"
                            className={btnSecondary}
                            disabled={oneDriveBusy}
                            onClick={() =>
                              runOneDriveAction(
                                () => syncOneDriveFiles(),
                                (res) => `Synchronized ${res?.synchronized ?? 0} OneDrive files.`,
                              )
                            }
                          >
                            Sync OneDrive
                          </button>
                          <button
                            type="button"
                            className={btnSecondary}
                            disabled={oneDriveBusy}
                            onClick={() =>
                              runOneDriveAction(
                                (code) => testOneDriveIntegration(code),
                                (res) => `OneDrive status: ${res?.state || res?.status || 'checked'}.`,
                              )
                            }
                          >
                            Test Connection
                          </button>
                          <button
                            type="button"
                            className={btnSecondary}
                            disabled={oneDriveBusy}
                            onClick={() =>
                              runOneDriveAction(
                                (code) => disconnectOneDriveOAuth(code),
                                'Disconnected OneDrive OAuth session.',
                              )
                            }
                          >
                            Disconnect
                          </button>
                        </>
                      ) : null}
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <div className="flex items-center justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-200">Pinecone Vector Store</p>
                        <p className="text-[11px] text-slate-400">
                          Provider: {health.integrations?.pinecone?.provider || 'local_vector_db'}
                        </p>
                      </div>
                      <IntegrationStatusBadge
                        status={health.integrations?.pinecone?.status}
                        configured={Boolean(health.integrations?.pinecone?.configured)}
                        label="Pinecone"
                      />
                    </div>
                    {health.integrations?.pinecone?.error && (
                      <p className="mt-2 text-[10px] text-red-400">
                        Error: {health.integrations.pinecone.error}
                      </p>
                    )}
                    <p className="mt-1 text-[10px] text-slate-500">
                      Indexed vectors: {formatNumber(health.integrations?.pinecone?.total_indexed ?? 0)}
                    </p>
                  </div>
                </div>
                <p className="mt-3 text-[11px] leading-relaxed text-slate-500">
                  External services safely skip outbound delivery when not configured. Credentials and tokens
                  are never exposed in responses or logs.
                </p>
              </Panel>

              <Panel title="Runtime" subtitle="Reported by the server process">
                <div className="grid grid-cols-2 gap-3">
                  <KeyValue label="Python">{health.runtime?.python || '—'}</KeyValue>
                  <KeyValue label="Platform" className="col-span-2">{health.runtime?.platform || '—'}</KeyValue>
                </div>
                <div className="mt-3 flex flex-wrap gap-2">
                  {databaseConnected ? (
                    <Badge tone="green"><ShieldCheck size={11} className="mr-0.5" /> database reachable</Badge>
                  ) : (
                    <Badge tone="red"><ShieldOff size={11} className="mr-0.5" /> database unavailable</Badge>
                  )}
                  <Badge tone={piiEngineTone(health.privacy_engine)}>
                    PII engine: {piiEngineLabel(health.privacy_engine)}
                  </Badge>
                  {health.privacy_engine?.fallback_reason ? (
                    <Badge tone="orange">
                      Fallback reason: {health.privacy_engine.fallback_reason}
                    </Badge>
                  ) : null}
                </div>
              </Panel>
            </div>
          </>
        ) : null
      ) : null}

      {tab === 'audit' ? (
        <>
          <Panel title="Audit filters" subtitle="The trail never stores passwords, tokens, raw event payloads or file contents." bodyClassName="p-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-5">
              <input
                value={auditFilters.actor_id}
                onChange={(event) => setAuditFilters({ ...auditFilters, actor_id: event.target.value })}
                placeholder="Actor ID"
                className={inputClass}
              />
              <input
                value={auditFilters.action}
                onChange={(event) => setAuditFilters({ ...auditFilters, action: event.target.value })}
                placeholder="Action (e.g. auth.login)"
                className={inputClass}
              />
              <input
                value={auditFilters.target_type}
                onChange={(event) => setAuditFilters({ ...auditFilters, target_type: event.target.value })}
                placeholder="Target type (e.g. user)"
                className={inputClass}
              />
              <button type="button" className={btnSecondary} onClick={applyAuditFilters}>Apply</button>
              <button type="button" className="text-xs font-semibold text-slate-500 hover:text-slate-300" onClick={resetAuditFilters}>Reset</button>
            </div>
          </Panel>

          {auditError ? <ErrorState message={auditError} onRetry={() => loadAudit()} /> : null}

          <Panel title="Append-only audit trail" subtitle={`${auditLogs.length} entr${auditLogs.length === 1 ? 'y' : 'ies'} in the current page`} bodyClassName="p-0">
            {auditLoading ? (
              <LoadingState />
            ) : auditLogs.length === 0 ? (
              <EmptyState
                icon={ScrollText}
                title="No audit entries match this view"
                message="Administrative and authentication actions are recorded here as they occur."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>Actor</th>
                      <th>Action</th>
                      <th>Target</th>
                      <th>Result</th>
                      <th>Reason</th>
                      <th>Client IP</th>
                      <th className="text-right">Details</th>
                    </tr>
                  </thead>
                  <tbody>
                    {auditLogs.map((entry) => (
                      <tr key={entry._id}>
                        <td className="whitespace-nowrap text-slate-400" title={formatDateTime(entry.timestamp)}>{timeAgo(entry.timestamp)}</td>
                        <td>
                          <p className="text-slate-200">{entry.actor_id || 'system'}</p>
                          <p className="text-[10px] text-slate-500">{entry.actor_role || '—'}</p>
                        </td>
                        <td className="font-mono text-[11px] text-slate-300">{entry.action}</td>
                        <td>
                          <p className="text-slate-400">{entry.target_type || '—'}</p>
                          <p className="max-w-[12rem] truncate font-mono text-[10px] text-slate-600" title={entry.target_id || ''}>{entry.target_id || '—'}</p>
                        </td>
                        <td><Badge tone={statusTone(String(entry.result || '').toUpperCase())}>{entry.result || '—'}</Badge></td>
                        <td className="max-w-[18rem] text-[11px] text-slate-500">
                          <span className="line-clamp-2" title={entry.reason || ''}>{entry.reason || '—'}</span>
                        </td>
                        <td className="font-mono text-[10px] text-slate-500">{entry.client_ip || '—'}</td>
                        <td className="text-right">
                          <button type="button" className={btnSecondary} onClick={() => setSelectedAudit(entry)}>Open</button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            <Pagination
              skip={auditSkip}
              limit={AUDIT_LIMIT}
              count={auditLogs.length}
              loading={auditLoading}
              onPrevious={() => setAuditSkip((value) => Math.max(0, value - AUDIT_LIMIT))}
              onNext={() => setAuditSkip((value) => value + AUDIT_LIMIT)}
            />
          </Panel>
        </>
      ) : null}

      {tab === 'consent' ? (
        <>
          <Panel title="Consent filter" subtitle="Every consent transition is recorded with the previous and new state" bodyClassName="p-4">
            <div className="flex flex-col gap-2 sm:flex-row">
              <input
                value={consentUser}
                onChange={(event) => setConsentUser(event.target.value)}
                placeholder="Filter by exact user ID"
                className={inputClass}
              />
              <button
                type="button"
                className={btnSecondary}
                onClick={() => setAppliedConsentUser(consentUser.trim())}
              >
                Apply
              </button>
              <button
                type="button"
                className={btnSecondary}
                onClick={() => { setConsentUser(''); setAppliedConsentUser(''); }}
              >
                Clear
              </button>
            </div>
            <p className="mt-2 text-[11px] leading-relaxed text-slate-500">
              DECLINED or REVOKED consent revokes all active endpoint devices server-side, so ingestion
              stops immediately.
            </p>
          </Panel>

          {consentError ? <ErrorState message={consentError} onRetry={() => loadConsent()} /> : null}

          <Panel
            title="Consent history"
            subtitle={`${consentHistory.length} transition${consentHistory.length === 1 ? '' : 's'} in the current view`}
            bodyClassName="p-0"
          >
            {consentLoading ? (
              <LoadingState />
            ) : consentHistory.length === 0 ? (
              <EmptyState
                icon={History}
                title="No consent transitions recorded"
                message="A transition is written when an account selects ALLOWED, DECLINED or REVOKED."
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="soc-table">
                  <thead>
                    <tr>
                      <th>Time</th>
                      <th>User</th>
                      <th>Previous</th>
                      <th>New</th>
                      <th>Client IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {consentHistory.map((entry) => (
                      <tr key={entry._id}>
                        <td className="whitespace-nowrap text-slate-400" title={formatDateTime(entry.timestamp)}>{timeAgo(entry.timestamp)}</td>
                        <td className="font-medium text-slate-200">{entry.user_id}</td>
                        <td><Badge tone={consentTone(entry.previous_state)}>{(entry.previous_state || '—').replace('_', ' ')}</Badge></td>
                        <td><Badge tone={consentTone(entry.new_state)}>{(entry.new_state || '—').replace('_', ' ')}</Badge></td>
                        <td className="font-mono text-[10px] text-slate-500">{entry.client_ip || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Panel>
        </>
      ) : null}

      {tab === 'demo' ? (
        <>
          <InlineNotice tone="warning">
            This mode creates clearly-labelled synthetic users, devices and events. It uses the same PII,
            UEBA, risk, alert and incident services as monitored data. Reset removes only this isolated demo data.
          </InlineNotice>
          {demoError ? <ErrorState message={demoError} onRetry={loadDemo} /> : null}
          {demoLoading ? <LoadingState label="Reading synthetic demo status…" /> : (
            <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
              <Panel title="Synthetic demo controls" subtitle="Administrative, isolated from real monitoring data">
                <div className="space-y-3 text-sm text-slate-400">
                  <p>Generate normal endpoint activity for Finance, Developer and HR profiles, then a suspicious HR deletion of a finance export. The generated PII analysis, role mismatch, risk assessment, alert and critical incident are derived by the production services.</p>
                  <div className="flex flex-wrap gap-2">
                    <button type="button" onClick={verifyRoleProfiles} className={btnSecondary} disabled={demoBusy}>
                      Verify role profiles
                    </button>
                    <button type="button" onClick={generateDemo} className={btnSecondary} disabled={demoBusy}>
                      <ShieldAlert size={14} /> {demoBusy ? 'Generating…' : 'Generate demo run'}
                    </button>
                    <button type="button" onClick={resetDemo} className="inline-flex items-center justify-center gap-2 rounded-lg border border-red-900/60 bg-red-950/20 px-4 py-2 text-sm font-semibold text-red-200 transition hover:bg-red-950/40 disabled:cursor-not-allowed disabled:opacity-60" disabled={demoBusy}>
                      Reset synthetic data
                    </button>
                  </div>
                </div>
              </Panel>
              <Panel title="Demo status" subtitle="Run records are retained only for synthetic data cleanup">
                {(demoStatus?.runs || []).length === 0 ? (
                  <EmptyState icon={ShieldAlert} title="No synthetic run exists" message="Generate a demo run to populate the dashboard using the real processing pipeline." />
                ) : (
                  <div className="space-y-2">
                    {demoStatus.runs.map((run) => (
                      <div key={run.run_id} className="rounded-lg border border-purple-900/40 bg-purple-950/10 p-3">
                        <p className="font-mono text-xs text-purple-200">{run.run_id}</p>
                        <p className="mt-1 text-[11px] text-slate-500">Created {formatDateTime(run.created_at)} · {run.user_ids?.length || 0} synthetic users</p>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>
          )}
          {demoResult ? (
            <Panel title="Last demo operation" subtitle="Server response from the live demo API">
              <pre className="custom-scrollbar max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] leading-relaxed text-slate-300">{JSON.stringify(demoResult, null, 2)}</pre>
            </Panel>
          ) : null}
        </>
      ) : null}

      <Drawer
        open={Boolean(selectedAudit)}
        onClose={() => setSelectedAudit(null)}
        title="Audit entry"
        subtitle={selectedAudit?.action}
      >
        {selectedAudit ? (
          <div className="space-y-5">
            <section className="grid grid-cols-2 gap-3">
              <KeyValue label="Timestamp" className="col-span-2">{formatDateTime(selectedAudit.timestamp)}</KeyValue>
              <KeyValue label="Actor">{selectedAudit.actor_id || 'system'}</KeyValue>
              <KeyValue label="Actor role">{selectedAudit.actor_role || '—'}</KeyValue>
              <KeyValue label="Action" className="col-span-2">{selectedAudit.action}</KeyValue>
              <KeyValue label="Target type">{selectedAudit.target_type || '—'}</KeyValue>
              <KeyValue label="Target ID">{selectedAudit.target_id || '—'}</KeyValue>
              <KeyValue label="Result">{selectedAudit.result || '—'}</KeyValue>
              <KeyValue label="Client IP">{selectedAudit.client_ip || '—'}</KeyValue>
              <KeyValue label="Reason" className="col-span-2">{selectedAudit.reason || '—'}</KeyValue>
            </section>
            <section>
              <h3 className="mb-2 text-sm font-bold text-slate-100">Metadata</h3>
              <pre className="custom-scrollbar max-h-72 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-[10px] leading-relaxed text-slate-400">{JSON.stringify(selectedAudit.metadata || {}, null, 2)}</pre>
            </section>
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
