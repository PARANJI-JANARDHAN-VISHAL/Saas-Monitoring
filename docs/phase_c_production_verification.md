# Phase C production verification

Checked on 15 December 2026 against the [production console](https://saas-monitoring.netlify.app/) and [API](https://saas-monitoring.onrender.com/health). This record separates observed production behavior from research and upstream enforcement claims.

| Check | Evidence |
|---|---|
| Deployment | Render reported the backend live. The production console used the new role verification control. |
| OCR and PII | A synthetic scanned PDF returned a visible 20/100 sensitivity score and credit card, email and phone entity types. The background job avoided the previous HTTP timeout. |
| Role profiles | System Health → Synthetic demo → Verify role profiles passed 9/9 combinations for Developer, HR and Finance. These are synthetic policy checks. |
| Risk and incidents | The incident queue displayed a synthetic HR/Finance mismatch with combined risk 92/100. The incident queue loaded successfully. |
| Inline decisions | Two authenticated, synthetic, unattributed requests to the deployed policy API returned ALLOW for access and BLOCK for a download without a resource ID. A separate controlled local TLS proxy test forwarded a real read-only Google Drive metadata request and received HTTP 200. A synthetic DELETE for a nonexistent resource returned HTTP 403 with the proxy's BLOCK header. This does not establish verified end-user attribution. |
| Integrations | Health showed Google Drive, OneDrive and Pinecone connected. The signed-in Slack workspace displayed the [automated alert in security-alerts](https://saassecuritym-czj4041.slack.com/archives/C0CNW3D44F7/p1797327645513959). The signed-in Jira workspace displayed [KAN-11](https://saassecuritymonitor.atlassian.net/browse/KAN-11), also confirmed by a read-only API lookup. |
| Google Drive | The production collector reported healthy changes and activity with an active channel. A real authenticated application-mediated download produced an event for the signed-in application user. Provider actor attribution remains unverified without an attested mapping. |
| Microsoft OneDrive | Personal OAuth was connected and metadata sync returned one file. The Graph scheduler reported eight completed cycles, zero consecutive failures and a healthy checkpoint. A manual delta returned HTTP 200 with zero new changes and a saved cursor. A real sample download returned HTTP 200 and produced an application event. Personal-drive items can include a site ID, so classification was corrected for future events. |
| File details | The live details drawer displayed derived findings and vector matches after the MongoDB ID serialization fix. |
| Cloud analysis | After the memory cleanup and interrupted-job recovery fixes, production completed 220 of 221 files with zero failures and zero pending. One ZIP archive was explicitly unsupported and its extracted files were scanned separately. The console reported 19 sensitive files and 4 high-risk files. |

The backend was observed after deployment and the completed analysis showed no further memory-limit restart during the observation window. Long-term memory stability remains unproven. The latest local test suite reported 652 passed and 8 skipped. The download provenance fix marks the authenticated application session, not an independently verified provider actor. Provider audit reconciliation and verified provider-user attribution require trusted records. Graph delta does not report file reads or downloads. Independent research performance and usability studies remain outside these deployment checks. See [Phase B evidence](phase_b_research_evidence.md) for research limitations.

## Read-only production recheck — 16 December 2026

This additional check used the signed-in production console and made no cloud
sync, analysis, alert, or account changes.

| Area | Observed state | Status / limitation |
|---|---|---|
| Health and capacity | MongoDB, Google Drive, OneDrive and Pinecone reported connected. API memory samples were about 133–148 MiB against the 512 MiB limit (observed high sample: about 186 MiB). | Healthy at observation time; this does not prove long-term memory stability. |
| Cloud content analysis | 237 of 239 records analyzed, 0 pending, 1 failure and 1 unsupported archive; 25 sensitive files and 4 high-risk files. | The Google native Docs record `Cross-Account Monitoring Test 20261215` remains FAILED because its extensionless name and native Docs MIME are rejected by the content extractor. A local fix now infers the PDF export format; it is not live until approved and deployed. |
| Provider event identity | The newest provider activity batch included Google file-modified events with user `unverified`; OneDrive records include mapped and unverified examples. | The label is correct when the provider does not supply an actor or no explicit account-scoped mapping exists. Do not infer an actor from file ownership or the connected account. |
| Behavioral noise | The production dashboard showed open activity-rate alerts, including extremely high event-rate deviations associated with provider activity batches. | This merits a fresh post-deployment review. A local risk-pipeline change excludes Graph/Drive delta state snapshots from EWMA rate learning while preserving role checks for verified actors. Existing production alerts were left untouched. |
| Google Drive activity and identity panels | After the initial `LOADING` state, the panel reported `HEALTHY`; Changes and Activity were healthy, the channel was active, and the last collection was Dec 16 2:36:55 PM. The identity panel loaded observed actor IDs and existing account-scoped mappings. | The status took several seconds to appear. Provider events without a supplied actor or mapping still display as unverified. No provider calls were forced. |

The active local patch set is listed in [the abstract and paper completion audit](abstract_paper_completion_audit.md). Because it has not been deployed, the production behavior above describes the currently deployed revision, not the local fixes.
