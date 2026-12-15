import React from 'react';

const PROVIDERS = {
  jira: 'Jira', slack: 'Slack', google_drive: 'Google Drive',
  onedrive: 'Microsoft OneDrive', sharepoint: 'Microsoft SharePoint',
};

export default function ProviderReportedLabel({ provider, detail = false }) {
  const name = PROVIDERS[provider] || 'Provider';
  return <span className="ml-1 text-xs text-amber-700 dark:text-amber-400"
    title="The provider supplied this name. Monitoring identity is verified separately.">
    · {name} reported{detail ? ', name only' : ''}
  </span>;
}
