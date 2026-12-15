import React from 'react';

export default function CaseUserName({ record, fallback = '—' }) {
  return <>
    {record?.user_display_name || record?.user_id || fallback}
    {record?.display_identity_status === 'PROVIDER_REPORTED' &&
      <span className="ml-1 text-xs text-amber-700 dark:text-amber-400">· Jira reported</span>}
  </>;
}
