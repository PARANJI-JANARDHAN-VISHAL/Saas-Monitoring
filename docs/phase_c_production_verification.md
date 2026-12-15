# Phase C production verification

Checked on 15 December 2026 against the [production console](https://saas-monitoring.netlify.app/) and [API](https://saas-monitoring.onrender.com/health). This record separates observed production behavior from research and upstream enforcement claims.

| Check | Evidence |
|---|---|
| Deployment | Render reported the backend live. The production console used the new role verification control. |
| OCR and PII | A synthetic scanned PDF returned a visible 20/100 sensitivity score and credit card, email and phone entity types. The background job avoided the previous HTTP timeout. |
| Role profiles | System Health → Synthetic demo → Verify role profiles passed 9/9 combinations for Developer, HR and Finance. These are synthetic policy checks. |
| Risk and incidents | The incident queue displayed a synthetic HR/Finance mismatch with combined risk 92/100. The incident queue loaded successfully. |
| Inline decisions | Two authenticated, synthetic, unattributed requests to the deployed policy API returned ALLOW for access and BLOCK for a download without a resource ID. Actual upstream proxy forwarding and TLS were not exercised. |
| Integrations | Health showed Google Drive, OneDrive and Pinecone connected. Render logs recorded successful Slack delivery and Jira issue KAN-11 creation after a synthetic scan. Independent receipt at the destinations was not checked. |
| File details | The live details drawer displayed derived findings and vector matches after the MongoDB ID serialization fix. |
| Cloud analysis | A run reached 131/221 checked with 0 reported failures before Render reported a 512 MB memory-limit restart. The ZIP archive is explicitly unsupported and its extracted files are scanned separately. Final coverage and stability require a successful resumed run. |

The hosted memory cleanup and interrupted-job recovery changes require verification after deployment. Provider audit reconciliation and real identity attribution require trusted provider records. Independent research performance, usability studies and real upstream blocking remain outside the synthetic checks. See [Phase B evidence](phase_b_research_evidence.md) for research limitations.
