import React from 'react';

const PROVIDERS = {
  jira: 'Jira', slack: 'Slack', google_drive: 'Google Drive',
  onedrive: 'Microsoft OneDrive', sharepoint: 'Microsoft SharePoint',
};

export default function ProviderReportedLabel({ provider, detail = false, identityVerified = false, mappedUserId }) {
  const name = PROVIDERS[provider] || 'Provider';
  const mapped = identityVerified && Boolean(mappedUserId);
  return <span className={`ml-1 text-xs ${mapped ? 'text-emerald-700 dark:text-emerald-400' : 'text-amber-700 dark:text-amber-400'}`}
    title={mapped
      ? `${name} supplied this display name; the provider actor is explicitly mapped to ${mappedUserId}.`
      : 'The provider supplied this name; no verified monitoring user mapping is available.'}>
    · {name} reported{mapped ? ` · mapped to ${mappedUserId}` : detail ? ', name only' : ''}
  </span>;
}
