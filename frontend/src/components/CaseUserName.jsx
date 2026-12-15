import React from 'react';
import ProviderReportedLabel from './ProviderReportedLabel';

export default function CaseUserName({ record, fallback = '—' }) {
  return <>
    {record?.user_display_name || record?.user_id || fallback}
    {record?.display_identity_status === 'PROVIDER_REPORTED' &&
      <ProviderReportedLabel provider={record?.display_identity_provider || record?.saas_app || record?.provider} />}
  </>;
}
