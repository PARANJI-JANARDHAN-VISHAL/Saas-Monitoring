import React, { useCallback, useEffect, useRef, useState } from 'react';
import { Activity, RefreshCw } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import ProviderReportedLabel from '../components/ProviderReportedLabel';
import { errorMessage, getEvents, investigateEvent } from '../api';
import {
  AUTO_REFRESH_INTERVAL_MS,
  buildEventsQueryParams,
  dedupeEvents,
} from '../utils/liveActivityPolling';
import {
  Badge,
  btnSecondary,
  Drawer,
  EmptyState,
  ErrorState,
  formatDateTime,
  inputClass,
  KeyValue,
  LoadingState,
  PageHeader,
  Pagination,
  Panel,
  SearchInput,
  selectClass,
  severityTone,
  statusTone,
  timeAgo,
} from '../components/ui';

const LIMIT = 50;
const ACTIONS = ['', 'ACCESS', 'VIEW', 'DOWNLOAD', 'UPLOAD', 'MODIFY', 'DELETE', 'SHARE', 'PERMISSION_CHANGE', 'EXECUTE', 'SESSION', 'SYSTEM'];
const PROVIDERS = [
  { value: 'google_drive', label: 'Google Drive' },
  { value: 'onedrive', label: 'OneDrive' },
  { value: 'sharepoint', label: 'SharePoint' },
  { value: 'slack', label: 'Slack' },
  { value: 'jira', label: 'Jira' },
  { value: 'endpoint', label: 'Endpoint Agent' },
  { value: 'unknown_saas', label: 'Unknown' },
];
const SOURCES = [
  { value: 'saas_proxy', label: 'MITM Proxy' },
  { value: 'endpoint_agent', label: 'Endpoint Agent' },
  { value: 'sensitive_files', label: 'Sensitive Files' },
  { value: 'microsoft_graph', label: 'Microsoft Graph' },
  { value: 'offline_analysis', label: 'Offline Analysis' },
  { value: 'privacy_scan', label: 'Privacy Scan' },
  { value: 'provider_api', label: 'Provider API' },
  { value: 'provider_webhook', label: 'Provider Webhook' },
  { value: 'application_action', label: 'Application action' },
];

const PROVIDER_LABELS = Object.fromEntries(PROVIDERS.map((p) => [p.value, p.label]));
const SOURCE_LABELS = Object.fromEntries(SOURCES.map((s) => [s.value, s.label]));

function formatProviderLabel(saasApp) {
  if (!saasApp) return 'Unknown';
  const key = String(saasApp).trim().toLowerCase();
  return PROVIDER_LABELS[key] || saasApp;
}

function providerTone(saasApp) {
  switch (String(saasApp || '').trim().toLowerCase()) {
    case 'google_drive':
      return 'blue';
    case 'onedrive':
      return 'cyan';
    case 'sharepoint':
      return 'purple';
    case 'slack':
      return 'amber';
    case 'jira':
      return 'blue';
    case 'endpoint':
      return 'cyan';
    default:
      return 'neutral';
  }
}

function formatSourceLabel(source) {
  if (!source) return 'Unknown';
  const key = String(source).trim().toLowerCase();
  return SOURCE_LABELS[key] || source;
}

function sourceTone(source) {
  switch (String(source || '').trim().toLowerCase()) {
    case 'endpoint_agent':
      return 'cyan';
    case 'saas_proxy':
      return 'purple';
    case 'microsoft_graph':
    case 'provider_api':
    case 'provider_webhook':
      return 'blue';
    default:
      return 'neutral';
  }
}

function unverifiedLabel(event) {
  if (event?.source === 'saas_proxy') return 'Unverified proxy identity';
  return 'Unverified identity';
}

export default function LiveActivity() {
  const { isAdmin } = useAuth();
  const [events, setEvents] = useState([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState('');
  const [skip, setSkip] = useState(0);
  const [query, setQuery] = useState('');
  const [appliedQuery, setAppliedQuery] = useState('');
  const [source, setSource] = useState('');
  const [provider, setProvider] = useState('');
  const [action, setAction] = useState('');
  const [userId, setUserId] = useState('');
  const [appliedUserId, setAppliedUserId] = useState('');
  const [autoRefresh, setAutoRefresh] = useState(true);

  const [selected, setSelected] = useState(null);
  const [context, setContext] = useState(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState('');
  const mounted = useRef(true);
  const inFlightRef = useRef(false);
  const requestSeqRef = useRef(0);

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);

  const load = useCallback(
    async ({ silent = false, nextSkip = skip, force = false } = {}) => {
      if (silent && !force && inFlightRef.current) {
        return;
      }
      inFlightRef.current = true;
      const seq = ++requestSeqRef.current;
      if (silent) setRefreshing(true);
      else setLoading(true);
      if (!silent) setError('');
      try {
        const result = await getEvents(
          buildEventsQueryParams({
            limit: LIMIT,
            skip: nextSkip,
            query: appliedQuery,
            source,
            provider,
            action,
            userId: appliedUserId,
            isAdmin,
          }),
        );
        if (mounted.current && seq === requestSeqRef.current) {
          const deduped = dedupeEvents(result);
          setEvents(deduped);
          setError('');
        }
      } catch (err) {
        // Retain existing events on failure and surface a graceful error message.
        if (mounted.current && seq === requestSeqRef.current) {
          setError(errorMessage(err, 'Could not load activity events.'));
        }
      } finally {
        if (seq === requestSeqRef.current) {
          inFlightRef.current = false;
        }
        if (mounted.current && seq === requestSeqRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [skip, appliedQuery, source, provider, action, appliedUserId, isAdmin],
  );

  useEffect(() => {
    load({ force: true });
  }, [load]);

  useEffect(() => {
    if (!autoRefresh) return undefined;
    const tick = () => {
      if (typeof document !== 'undefined' && document.visibilityState !== 'visible') return;
      if (inFlightRef.current) return;
      void load({ silent: true, nextSkip: skip });
    };
    const timer = window.setInterval(tick, AUTO_REFRESH_INTERVAL_MS);
    const onVisibilityChange = () => {
      if (document.visibilityState === 'visible' && !inFlightRef.current) {
        void load({ silent: true, nextSkip: skip });
      }
    };
    document.addEventListener('visibilitychange', onVisibilityChange);
    return () => {
      window.clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisibilityChange);
    };
  }, [autoRefresh, load, skip]);

  const applyFilters = () => {
    const nextQuery = query.trim();
    const nextUserId = userId.trim();
    const unchanged =
      skip === 0 && nextQuery === appliedQuery && nextUserId === appliedUserId;
    setSkip(0);
    setAppliedQuery(nextQuery);
    setAppliedUserId(nextUserId);
    if (unchanged) {
      void load({ nextSkip: 0, force: true });
    }
  };

  const openEvent = async (event) => {
    setSelected(event);
    setContext(null);
    setDetailError('');
    setDetailLoading(true);
    try {
      const result = await investigateEvent(event.event_id);
      setContext(result);
    } catch (err) {
      setDetailError(errorMessage(err, 'Could not load correlated event context.'));
    } finally {
      setDetailLoading(false);
    }
  };

  const closeDetail = () => {
    setSelected(null);
    setContext(null);
    setDetailError('');
  };

  const resetFilters = () => {
    setQuery('');
    setAppliedQuery('');
    setSource('');
    setProvider('');
    setAction('');
    setUserId('');
    setAppliedUserId('');
    setSkip(0);
  };

  return (
    <div className="space-y-6">
      <PageHeader
        eyebrow="Telemetry"
        title="Live activity"
        subtitle="Endpoint and SaaS events from your authorised scope. Endpoint identity is derived from the enrolled device; proxy events are explicitly marked identity-unverified."
        actions={
          <>
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-700 bg-slate-800/60 px-3 py-2 text-xs font-medium text-slate-300">
              <input type="checkbox" checked={autoRefresh} onChange={(event) => setAutoRefresh(event.target.checked)} className="h-3.5 w-3.5 accent-blue-500" />
              Auto-refresh 10s
            </label>
            <button type="button" className={btnSecondary} onClick={() => load({ silent: true })} disabled={refreshing}>
              <RefreshCw size={14} className={refreshing ? 'animate-spin' : ''} />
              Refresh
            </button>
          </>
        }
      />

      {error ? <ErrorState message={error} onRetry={() => load()} /> : null}

      <Panel title="Filters" bodyClassName="p-4">
        <div className="grid grid-cols-1 gap-2 md:grid-cols-2 xl:grid-cols-7">
          <SearchInput value={query} onChange={setQuery} onSubmit={applyFilters} placeholder="Search resource or app" className="xl:col-span-2" />
          <select aria-label="Filter by provider" value={provider} onChange={(event) => { setProvider(event.target.value); setSkip(0); }} className={selectClass}>
            <option value="">All providers</option>
            {PROVIDERS.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
          </select>
          <select aria-label="Filter by source" value={source} onChange={(event) => { setSource(event.target.value); setSkip(0); }} className={selectClass}>
            <option value="">All sources</option>
            {SOURCES.map((item) => <option key={item.value} value={item.value}>{item.label}</option>)}
          </select>
          <select aria-label="Filter by action" value={action} onChange={(event) => { setAction(event.target.value); setSkip(0); }} className={selectClass}>
            <option value="">All actions</option>
            {ACTIONS.filter(Boolean).map((item) => <option key={item} value={item}>{item}</option>)}
          </select>
          {isAdmin ? (
            <input value={userId} onChange={(event) => setUserId(event.target.value)} placeholder="Filter by user ID" className={inputClass} />
          ) : <div className="hidden xl:block" />}
          <div className="flex gap-2">
            <button type="button" className={btnSecondary} onClick={applyFilters}>Apply</button>
            <button type="button" className="text-xs font-semibold text-slate-500 hover:text-slate-300" onClick={resetFilters}>Reset</button>
          </div>
        </div>
      </Panel>

      <Panel title="Event stream" subtitle={`${events.length} event${events.length === 1 ? '' : 's'} in the current page`} bodyClassName="p-0">
        {loading ? (
          <LoadingState />
        ) : events.length === 0 ? (
          <EmptyState
            icon={Activity}
            title="No events match this view"
            message="Events require an enrolled endpoint agent with ALLOWED consent, or a SaaS proxy configured with the server-side ingestion key. Events are never fabricated by the frontend."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="soc-table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Type</th>
                  <th>Action</th>
                  <th>Source</th>
                  <th>User</th>
                  <th>Application</th>
                  <th>Resource</th>
                  <th>Device</th>
                  <th className="text-right">Context</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.event_id} className="cursor-pointer">
                    <td className="whitespace-nowrap text-slate-400" title={formatDateTime(event.timestamp)}>{timeAgo(event.timestamp)}</td>
                    <td className="font-mono text-[11px] text-slate-300">{event.event_type}</td>
                    <td><Badge tone="neutral">{event.action}</Badge></td>
                    <td><Badge tone={sourceTone(event.source)}>{formatSourceLabel(event.source)}</Badge></td>
                    <td className="text-slate-600 dark:text-slate-300">
                      {event.user_display_name || event.user_id || <span className="font-medium text-amber-700 dark:text-amber-400">unverified</span>}
                      {event.display_identity_status === 'CURRENT_MAPPING' && <span className="ml-1 text-xs text-slate-500" title="Mapped after capture">· mapped</span>}
                      {event.display_identity_status === 'PROVIDER_REPORTED' && <ProviderReportedLabel
                        provider={event.saas_app}
                        identityVerified={event.metadata?.identity_verified === true && event.metadata?.identity_status === 'VERIFIED'}
                        mappedUserId={event.user_id}
                      />}
                    </td>
                    <td><Badge tone={providerTone(event.saas_app)}>{formatProviderLabel(event.saas_app)}</Badge></td>
                    <td className="max-w-[16rem] truncate text-slate-400" title={event.resource_name || event.resource_id || ''}>{event.resource_name || event.resource_id || '—'}</td>
                    <td className="max-w-[10rem] truncate text-[11px] text-slate-500" title={event.device_id || ''}>{event.device_info?.hostname || event.device_id || '—'}</td>
                    <td className="text-right">
                      <button type="button" className={btnSecondary} onClick={() => openEvent(event)}>Open</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <Pagination skip={skip} limit={LIMIT} count={events.length} loading={loading} onPrevious={() => setSkip((value) => Math.max(0, value - LIMIT))} onNext={() => setSkip((value) => value + LIMIT)} />
      </Panel>

      <Drawer open={Boolean(selected)} onClose={closeDetail} title="Event context" subtitle={selected?.event_id}>
        {detailLoading ? (
          <LoadingState label="Correlating related events, alerts and risk…" />
        ) : detailError ? (
          <ErrorState message={detailError} onRetry={() => selected && openEvent(selected)} />
        ) : context ? (
          <div className="space-y-5">
            <section className="grid grid-cols-2 gap-3">
              <KeyValue label="Event type">{context.event?.event_type}</KeyValue>
              <KeyValue label="Action">{context.event?.action}</KeyValue>
              <KeyValue label="Source">{formatSourceLabel(context.event?.source)}</KeyValue>
              <KeyValue label="Timestamp">{formatDateTime(context.event?.timestamp)}</KeyValue>
              <KeyValue label="User">{selected?.user_display_name || context.event?.user_id || <span className="font-medium text-amber-700 dark:text-amber-300">{unverifiedLabel(context.event)}</span>}
                {selected?.display_identity_status === 'PROVIDER_REPORTED' && <ProviderReportedLabel
                  provider={selected.saas_app}
                  detail
                  identityVerified={selected.metadata?.identity_verified === true && selected.metadata?.identity_status === 'VERIFIED'}
                  mappedUserId={selected.user_id}
                />}
              </KeyValue>
              <KeyValue label="Device">{context.event?.device_info?.hostname || context.event?.device_id || '—'}</KeyValue>
              <KeyValue label="Provider">{formatProviderLabel(context.event?.saas_app)}</KeyValue>
              <KeyValue label="Resource">{context.event?.resource_name || context.event?.resource_id || '—'}</KeyValue>
              <KeyValue label="Correlation ID" className="col-span-2">{context.correlation_id}</KeyValue>
            </section>

            {context.risk_assessment ? (
              <section className="rounded-lg border border-slate-800 bg-slate-900/40 p-4">
                <div className="flex items-center justify-between">
                  <h3 className="text-sm font-bold text-slate-100">Risk assessment</h3>
                  <Badge tone={severityTone(context.risk_assessment.risk_category)}>{context.risk_assessment.risk_category}</Badge>
                </div>
                <p className="mt-2 font-mono text-2xl font-bold text-white">{Number(context.risk_assessment.combined_score).toFixed(1)}<span className="ml-1 text-xs font-normal text-slate-500">/ 100</span></p>
                <div className="mt-3 grid grid-cols-2 gap-2 text-[11px] sm:grid-cols-4">
                  {[['Privacy', context.risk_assessment.privacy_score], ['Behaviour', context.risk_assessment.behavioral_score], ['Endpoint', context.risk_assessment.endpoint_score], ['Access', context.risk_assessment.access_score]].map(([label, value]) => (
                    <div key={label} className="rounded-md border border-slate-800 bg-slate-950/40 p-2">
                      <p className="text-slate-500">{label}</p>
                      <p className="font-mono text-slate-200">{Number(value || 0).toFixed(1)}</p>
                    </div>
                  ))}
                </div>
                {(context.risk_assessment.explanation || []).length > 0 ? (
                  <ul className="mt-3 list-disc space-y-1 pl-5 text-[11px] leading-relaxed text-slate-400">
                    {context.risk_assessment.explanation.map((item, index) => <li key={index}>{item}</li>)}
                  </ul>
                ) : null}
              </section>
            ) : null}

            <div className="grid gap-4 sm:grid-cols-2">
              <section>
                <h3 className="mb-2 text-sm font-bold text-slate-100">Alerts ({context.alerts?.length || 0})</h3>
                {(context.alerts || []).length === 0 ? (
                  <p className="rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-xs text-slate-500">No alerts linked to this event.</p>
                ) : (
                  <div className="space-y-2">
                    {context.alerts.map((alert) => (
                      <div key={alert._id || alert.id} className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge tone={severityTone(alert.severity)}>{alert.severity}</Badge>
                          <Badge tone={statusTone(alert.status)}>{alert.status}</Badge>
                        </div>
                        <p className="mt-1.5 text-xs font-semibold text-slate-200">{alert.title}</p>
                        <p className="mt-0.5 text-[11px] text-slate-500">{alert.reason}</p>
                      </div>
                    ))}
                  </div>
                )}
              </section>

              <section>
                <h3 className="mb-2 text-sm font-bold text-slate-100">Anomaly &amp; PII signal</h3>
                <div className="space-y-2">
                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Behaviour</p>
                    {context.anomaly ? (
                      <>
                        <p className="mt-1 text-xs text-slate-200">{context.anomaly.is_anomaly ? 'Anomalous activity' : 'Within baseline'}</p>
                        <p className="mt-0.5 text-[11px] text-slate-500">{context.anomaly.reason}</p>
                        <p className="mt-1 text-[10px] text-slate-500">Deviation {Number(context.anomaly.deviation || 0).toFixed(2)} · rate {Number(context.anomaly.activity_rate || 0).toFixed(2)}</p>
                      </>
                    ) : (
                      <p className="mt-1 text-[11px] text-slate-500">No behaviour finding linked.</p>
                    )}
                  </div>
                  <div className="rounded-lg border border-slate-800 bg-slate-900/40 p-3">
                    <p className="text-[10px] font-bold uppercase tracking-wider text-slate-500">Privacy</p>
                    {context.pii_finding ? (
                      <>
                        <p className="mt-1 text-xs text-slate-200">{context.pii_finding.category} · score {context.pii_finding.sensitivity_score}</p>
                        <p className="mt-0.5 text-[11px] text-slate-500">
                          {(context.pii_finding.entities || []).map((entity) => `${entity.entity_type} ×${entity.count}`).join(', ') || 'No entities'}
                        </p>
                        <p className="mt-1 text-[10px] text-slate-500">Engine: {context.pii_finding.engine}</p>
                      </>
                    ) : (
                      <p className="mt-1 text-[11px] text-slate-500">No PII finding linked.</p>
                    )}
                  </div>
                </div>
              </section>
            </div>

            <section>
              <h3 className="mb-2 text-sm font-bold text-slate-100">Related events ({context.related_events?.length || 0})</h3>
              {(context.related_events || []).length === 0 ? (
                <p className="rounded-lg border border-slate-800 bg-slate-900/40 p-3 text-xs text-slate-500">No related events share this correlation ID.</p>
              ) : (
                <div className="space-y-1.5">
                  {context.related_events.map((event) => (
                    <div key={event.event_id} className="flex items-start justify-between gap-2 rounded-md border border-slate-800 bg-slate-900/30 px-3 py-2">
                      <div className="min-w-0">
                        <p className="truncate font-mono text-[11px] text-slate-300">{event.event_type} · {event.action}</p>
                        <p className="text-[10px] text-slate-500">{formatDateTime(event.timestamp)}</p>
                      </div>
                      <Badge tone={event.event_id === context.event?.event_id ? 'blue' : 'neutral'}>{event.event_id === context.event?.event_id ? 'current' : event.source}</Badge>
                    </div>
                  ))}
                </div>
              )}
            </section>

            {context.event?.metadata ? (
              <section>
                <h3 className="mb-2 text-sm font-bold text-slate-100">Event metadata</h3>
                <pre className="custom-scrollbar max-h-64 overflow-auto rounded-lg border border-slate-800 bg-slate-950 p-3 text-[10px] leading-relaxed text-slate-400">{JSON.stringify(context.event.metadata, null, 2)}</pre>
              </section>
            ) : null}
          </div>
        ) : null}
      </Drawer>
    </div>
  );
}
