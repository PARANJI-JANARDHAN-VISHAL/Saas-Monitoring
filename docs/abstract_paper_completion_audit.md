# Abstract and base-paper completion audit

**Audit date:** 16 December 2026  
**Scope:** source abstract, IEEE Access base paper, current repository, existing
test evidence, and read-only production checks. The attached source PDFs were
used in the earlier requirement breakdown; detailed implementation evidence is
cross-linked below. This audit distinguishes a working prototype from a
scientifically validated reproduction of the paper.

## Current result

The project is a substantial working prototype, but it is **not yet fully
verified as complete against both documents**. Prior source fixes were deployed
to production and the targeted Google Docs scan passed. This audit also found a
misattributed Google service actor and revoked its mapping, and verified that
the monitored Drive folders and two test documents are restricted. The latest
local risk-timing and Presidio compatibility fixes still need an approved
deployment and post-deploy verification. Independent evaluation beyond
synthetic corpora remains open.

## Abstract checklist

| Requirement | Status | Evidence and remaining work |
|---|---|---|
| SaaS API and activity monitoring | **Implemented within the app-mediated prototype; broader paper scope is partial** | Webhooks, provider Activity events, Graph delta, proxy metadata, and authenticated site-mediated downloads are recorded. The base paper describes proxy-level visibility and validated identity for file operations. Provider metadata deltas alone do not prove reads/downloads. The user-selected deployment model is that people access files only through the production site; this is valid only if provider folders remain inaccessible to those users directly and the backend mediates each operation. |
| PII detection | **Implemented; production uses regex fallback** | Text and supported document formats flow through the PII engine. Production health reported the regex engine active; locally, Presidio is also configured. Different engines can yield different findings. |
| Adaptive behavior analysis using EWMA | **Implemented; needs production calibration** | Multi-window EWMA and download burst logic exist. Deployed code excludes Drive/Graph delta snapshots from EWMA. A local fix now uses provider occurrence time for recent activity and excludes delayed provider batches from rate baselines while retaining role checks; it needs deployment and production alert review. |
| Risk assessment | **Implemented as prototype policy** | Privacy, behavior, endpoint, access, role and file context feed risk assessments. The coefficients and policy thresholds are engineering choices, not paper-reported coefficients. |
| Dashboard visualization | **Implemented; one panel has delayed status** | Production displays events, risk, alerts, sensitive files and service status. The Google Drive Activity status panel first showed `LOADING`, then reported `HEALTHY` with healthy changes/activity and an active channel on the subsequent health-page load. It takes several seconds to settle. |
| Automated security alerts | **Implemented; current delivery needs fresh evidence** | Risk findings can create alerts and integrations exist. The live console showed 24 open alerts during prior checks; a current end-to-end Slack/Jira delivery confirmation was not part of this read-only audit. |
| OCR extraction | **Implemented for supported images/PDFs** | OCR and extraction suites pass; synthetic image/PDF metrics are documented in [Phase B evidence](phase_b_research_evidence.md). Synthetic results do not establish performance on representative enterprise scans. |
| PII detection after OCR | **Implemented** | OCR text is passed to PII scoring. Production showed completed cloud scans and derived sensitivity findings. Deployed MIME inference supports Google Docs/Slides PDF exports and Sheets XLSX exports; the targeted Google Doc retry completed successfully. |
| Role-based profiles | **Implemented as heuristics** | Developer, HR and Finance role vocabularies are present and synthetic role cases pass. They are not learned job profiles and have limited labeled coverage. |
| Role-aware anomaly detection | **Implemented for verified actors; evidence is partial** | Verified actor events can receive role checks. Unverified provider events are not assigned to a person. Delta snapshots and delayed provider batches preserve role checks without updating EWMA. |
| Combined risk result | **Implemented as prototype policy** | Multiple available signals combine into risk scores; missing signals are treated as unavailable. Validate thresholds and calibration on independent data. |
| Allow, alert or block responses | **Implemented in app/proxy policy paths** | The app supports policy decisions and role-based responses. Production policy/API checks do not prove that all provider requests are intercepted or blocked upstream. |
| Context-aware SaaS leakage detection | **Partial** | Role, provider, file metadata, sharing and PII findings can be correlated. The feature is heuristic; it is not continuous content inspection or comprehensive provider-side DLP. |

## Base-paper alignment

| Paper area | Project result | Remaining qualification |
|---|---|---|
| SaaS event visibility and identity | Multi-provider collectors, webhooks, mappings, proxy telemetry, and app-authenticated file downloads exist. | The paper specifically describes validated identity mapping for file operations at the proxy. Provider actor coverage varies, and a delta state change is not proof of a human download or view. For this prototype's selected site-only model, all user file access must be mediated by the backend; direct provider access would create an unobserved path. Unmapped provider events correctly remain `unverified`. |
| Privacy-preserving PII processing | Content is processed to derived findings; OCR and extraction are implemented. | Production currently reports regex fallback. Synthetic OCR/type metrics are limited and do not establish robust real-world entity recall. |
| Adaptive behavior model | Eight-window EWMA and burst detection exist. | The live event source is heterogeneous and batched; rate calibration and alert quality need production review. The time-adjusted EWMA is an engineering adaptation, not a literal reproduction of the paper’s discrete update. |
| Multi-signal risk and response | Combined risk, alerts, incidents and allow/block paths exist. | Numeric weights and thresholds are project choices. API policy decisions are not equivalent to blocking arbitrary third-party SaaS traffic. |
| Paper metrics and experiments | Reproducible synthetic benchmarks and reports exist. | The synthetic corpus and in-memory benchmark setup differ from the paper’s environment. Results must not be presented as directly comparable or as external validation. |
| Live integration evidence | Google Drive, OneDrive, Pinecone and other connectors have production history. The latest targeted production run showed 238/238 files analyzed, 0 pending, 0 analysis failures, 0 unsupported files, and 238 metadata vectors. | The Google Doc scan passed after a targeted retry. Drive search found one `SaaS_Security_Monitor_Datasets.zip`, which was moved to Google Drive Trash; OneDrive search found no SaaS dataset archive. Some provider actors remain unverified, and alert quality still needs review. |

## Identity scope and private-drive access

The paper does not say that a person's identity must be recovered from every
activity performed directly in the Google Drive or OneDrive browser. It describes
monitoring file operations with a validated identity, including a MITM proxy
that maps provider credentials to a user. This project can attribute a download
to the authenticated production-site account when the backend performs the
provider operation on that user's behalf. The user's requested scope is to
monitor these app-mediated operations only.

That scope is consistent only if direct provider access is blocked for ordinary
users: keep the source folder private to the owner/service identity, do not share
it with site users, and serve downloads through authenticated backend routes.
Production Google Drive checks confirmed the monitored parent folder is
restricted to its owner, the dataset folder is restricted to its owner and
backend reader, and direct access to both test documents was removed. A
production-site download attribution test and the equivalent OneDrive policy
check remain open. Direct provider access may bypass the site and cannot be
fully attributed from metadata sync alone.

## Previously deployed source fixes

- Infer PDF/XLSX parser formats from Google Workspace native MIME types when
  exported file names have no suffix.
- Capture Google Drive comment activity as an action/actor event without storing
  comment text.
- Prevent Drive/Graph delta metadata snapshots from being interpreted as human
  action-rate samples; verified role mismatches still produce findings.
- Configure Presidio's documented spaCy NER defaults explicitly to avoid
  startup warnings across the installed version.
- Add regression tests for these cases and correct stale README statements
  about provider identity mapping.

Commit `958be4d` was pushed with the user's approval and deployed automatically
by Render. The production site then retried the one failed native Google Doc
and completed an incremental check after Drive sync. The result was 238/238
analyzed, 0 pending, 0 failed, and 0 unsupported. The 238 files were unchanged
in that incremental pass.

## Local source fixes pending deployment

- Use provider occurrence timestamps for recent authenticated provider events;
  keep delayed or future-dated provider events out of EWMA and burst baselines
  while retaining role checks.
- Handle Presidio releases that no longer export `LABELS_TO_IGNORE`.
- Add regression coverage for delayed and recent provider event timing.

## Test evidence and constraints

- Latest full local backend suite: **690 passed, 8 skipped, 3 warnings**. The
  skipped checks need real MongoDB or an OCR environment. The proxy-dependent
  suite ran after adding its dependency to the local virtual environment; no
  dependency manifest was changed. `pip check` still reports a version-range
  conflict between that proxy dependency and the app's `typing_extensions`
  requirement, so a clean reproducible dependency resolution remains open.
- `git diff --check` passed before the source commit; only Windows line ending
  warnings were emitted. The final working-tree diff check also passed with
  only Windows line ending warnings. The audit note was updated locally after
  production verification to capture the current state.

## Remaining steps

1. Deploy the local provider-timing and Presidio compatibility fixes after
   approval, then check future production alert quality; existing alerts were
   not modified.
2. Verify a production-site Google Drive download is attributed to its signed-in
   site user and check OneDrive access policy equivalently.
3. Resolve the local proxy dependency version conflict and rerun the suite in a
   clean, reproducible environment.
4. Update benchmark claims and complete independent data, human usability and
   operational evaluation before claiming research-paper validation.
