import React, { useEffect, useState } from 'react';
import { attestProviderIdentity, errorMessage, getProviderIdentities, getProviderIdentityObservations, getGraphNotificationStatus, getUsers, revokeProviderIdentity } from '../api';
import { btnSecondary, InlineNotice, inputClass, Panel } from './ui';

const initial = { provider: 'google_drive', account_namespace: '', provider_actor_id: '', user_id: '' };

export default function ProviderIdentityPanel() {
  const [form, setForm] = useState(initial);
  const [attested, setAttested] = useState(false);
  const [mfa, setMfa] = useState('');
  const [mappings, setMappings] = useState([]);
  const [observations, setObservations] = useState([]);
  const [graphStatus, setGraphStatus] = useState(null);
  const [users, setUsers] = useState([]);
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(false);
  const load = async () => {
    try {
      const [mappingResult, observed, graph, directory] = await Promise.all([
        getProviderIdentities(), getProviderIdentityObservations(), getGraphNotificationStatus(),
        getUsers({ include_pending: true, limit: 200 })
      ]);
      setMappings(mappingResult.mappings || []);
      setObservations(observed.observations || []);
      setGraphStatus(graph);
      setUsers(Array.isArray(directory) ? directory : []);
    }
    catch (err) { setNotice({ tone: 'danger', text: errorMessage(err, 'Identity mappings unavailable.') }); }
  };
  useEffect(() => { load(); }, []);
  const run = async (id) => {
    setBusy(true); setNotice(null);
    try {
      if (id) await revokeProviderIdentity(id, mfa.trim());
      else await attestProviderIdentity({ ...form, attested }, mfa.trim());
      setNotice({ tone: 'success', text: id ? 'Mapping revoked for future events.' : 'Identity mapping saved for future events.' });
      setForm(initial); setAttested(false); await load();
    } catch (err) { setNotice({ tone: 'danger', text: errorMessage(err, 'Identity mapping failed.') }); }
    finally { setBusy(false); setMfa(''); }
  };
  return <Panel title="Provider identity mappings" subtitle="Administrator-attested identities for future provider events">
    <div className="space-y-3 text-xs text-slate-400">
      <p>Verify the provider actor and application user against trusted records before mapping. Existing events retain their original identity status.</p>
      {graphStatus && <p>OneDrive notifications · {graphStatus.configured ? graphStatus.state : 'not configured'}
        {graphStatus.expires_at ? ` · expires ${graphStatus.expires_at}` : ''}
        {graphStatus.last_error ? ` · maintenance error: ${graphStatus.last_error}` : ''}</p>}
      {observations.length > 0 && <select className={inputClass} aria-label="Observed provider actors" defaultValue=""
        onChange={e => {
          const observed = observations[Number(e.target.value)];
          if (e.target.value !== '' && observed) {
            setForm({ ...initial, provider: observed.provider, account_namespace: observed.account_namespace,
              provider_actor_id: observed.provider_actor_id });
            setAttested(false);
          }
        }}>
        <option value="">Select an observed actor to review</option>
        {observations.map((o, i) => <option key={i} value={i}>{o.provider} · {o.provider_actor_id}</option>)}
      </select>}
      <form className="space-y-2" onSubmit={e => { e.preventDefault(); if (attested) run(); }}>
        <select className={inputClass} aria-label="Mapping provider" value={form.provider} onChange={e => setForm({ ...form, provider: e.target.value })}>
          {['google_drive', 'onedrive', 'sharepoint', 'slack', 'jira'].map(p => <option key={p}>{p}</option>)}
        </select>
        {[['account_namespace', 'Account namespace (sha256:…)'], ['provider_actor_id', 'Provider actor ID']].map(([key, label]) =>
          <input key={key} className={inputClass} aria-label={label} placeholder={label} required value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value.trim() })} />)}
        <select className={inputClass} aria-label="Application user" required value={form.user_id}
          onChange={e => { setForm({ ...form, user_id: e.target.value }); setAttested(false); }}>
          <option value="">Select a monitoring user</option>
          {users.filter(u => u.is_active !== false).map(u => <option key={u.user_id} value={u.user_id}>
            {u.display_name || u.user_id} ({u.user_id})
          </option>)}
        </select>
        <input className={inputClass} type="password" aria-label="Mapping MFA code" placeholder="MFA code if required" value={mfa} onChange={e => setMfa(e.target.value)} autoComplete="one-time-code" />
        <label className="flex items-center gap-2"><input type="checkbox" checked={attested} onChange={e => setAttested(e.target.checked)} /> I have verified this identity mapping.</label>
        <button type="submit" className={btnSecondary} disabled={busy || !attested}>Save mapping</button>
      </form>
      {mappings.map(m => <div key={m.mapping_id || `${m.provider}:${m.provider_actor_id}`}>
        {m.provider} · {m.provider_actor_id} → {m.user_id}{' '}
        {m.mapping_id && <button type="button" className={btnSecondary} disabled={busy} onClick={() => run(m.mapping_id)}>Revoke</button>}
      </div>)}
      {notice && <InlineNotice tone={notice.tone}>{notice.text}</InlineNotice>}
    </div>
  </Panel>;
}
