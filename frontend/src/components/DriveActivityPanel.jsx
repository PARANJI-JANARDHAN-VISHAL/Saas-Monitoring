import React, { useCallback, useEffect, useState } from 'react';
import { errorMessage, getGoogleDriveActivityStatus, startGoogleDriveActivityOAuth, syncGoogleDriveActivity } from '../api';
import { Badge, btnSecondary, formatDateTime, InlineNotice, inputClass, Panel } from './ui';

export default function DriveActivityPanel() {
  const [status, setStatus] = useState(null);
  const [notice, setNotice] = useState(null);
  const [busy, setBusy] = useState(false);
  const [mfa, setMfa] = useState('');
  const load = useCallback(async () => {
    try { setStatus(await getGoogleDriveActivityStatus()); }
    catch (err) { setNotice({ tone: 'danger', text: errorMessage(err, 'Drive activity status is unavailable.') }); }
  }, []);
  useEffect(() => { load(); }, [load]);
  const run = async (connect) => {
    setBusy(true);
    setNotice(null);
    try {
      const result = connect ? await startGoogleDriveActivityOAuth(mfa.trim()) : await syncGoogleDriveActivity();
      if (result?.authorization_url) { window.location.assign(result.authorization_url); return; }
      setNotice({ tone: result?.status === 'ok' ? 'success' : 'warning',
        text: `Collection ${result?.status || 'finished'}. ${result?.accounts ?? 0} accounts checked.` });
      await load();
    } catch (err) { setNotice({ tone: 'danger', text: errorMessage(err, 'Drive activity collection failed.') }); }
    finally { setBusy(false); setMfa(''); }
  };
  return <Panel title="Google Drive activity monitoring" subtitle="Provider activity and change collection for an authorized account">
    <div className="space-y-3">
      <Badge tone={status?.status === 'healthy' ? 'green' : 'amber'}>{status?.status || 'Loading'}</Badge>
      {status?.folder_monitor && <div className="text-xs text-slate-400">
        Folder observation: {status.folder_monitor.enabled && status.folder_monitor.configured ? 'enabled' : 'inactive'}
        {' · '}every {status.folder_monitor.interval_seconds} seconds
        <br />Last successful observation: {status.folder_monitor.last_successful_collection ? formatDateTime(status.folder_monitor.last_successful_collection) : 'None'}
        {status.folder_monitor.last_error_category && <><br />Last error: {status.folder_monitor.last_error_category}</>}
      </div>}
      {status?.oauth_configured === false && <p className="text-xs text-slate-400">Activity OAuth is not configured. Set the Google Drive OAuth client, redirect URI, account email and HTTPS webhook URL in the backend environment to enable account authorization.</p>}
      {status?.accounts?.map((account, index) => <div key={index} className="text-xs text-slate-400">
        Changes: {account.changes_status || 'unknown'} · Activity: {account.activity_status || 'unknown'} · Channel: {account.channel_status || 'unknown'}
        <br />Last successful collection: {account.last_successful_collection ? formatDateTime(account.last_successful_collection) : 'None'}
        {account.changes_status === 'degraded' && <><br />Changes collector issue: {[account.changes_error_operation, account.changes_http_status && `HTTP ${account.changes_http_status}`, account.changes_error_reason || account.changes_error_category].filter(Boolean).join(' · ') || 'See backend collector logs'}.</>}
        {account.activity_error_reason && <><br />Activity error: {account.activity_error_reason}</>}
      </div>)}
      <p className="text-xs text-slate-400">Drive file sync also records observed metadata changes. File reads and downloads require a provider audit or an observed application action. Provider actors remain unverified until explicitly mapped.</p>
      <input className={inputClass} type="password" placeholder="MFA code if required" value={mfa} onChange={e => setMfa(e.target.value)} autoComplete="one-time-code" />
      <div className="flex flex-wrap gap-2">
        <button type="button" className={btnSecondary} disabled={busy || !status?.oauth_configured} onClick={() => run(true)}>Connect activity account</button>
        <button type="button" className={btnSecondary} disabled={busy || !status?.configured_accounts} onClick={() => run(false)}>Collect Drive activity</button>
        <button type="button" className={btnSecondary} disabled={busy} onClick={load}>Refresh activity status</button>
      </div>
      {notice && <InlineNotice tone={notice.tone}>{notice.text}</InlineNotice>}
    </div>
  </Panel>;
}
