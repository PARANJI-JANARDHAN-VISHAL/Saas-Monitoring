# Google Drive Activity Collector

This integration is a separate, user-authorized collector. It does not alter
the service-account Google Drive folder integration in `app.services.google_drive`.
OAuth refresh tokens, Changes API cursors, and webhook channel tokens are stored
as authenticated, versioned ciphertext in the existing MongoDB `system_config`
collection. Events use the existing `events` collection and EventModel.

## Google Cloud configuration

1. Enable **Google Drive API** and **Google Drive Activity API** in the Google
   Cloud project.
2. Configure a Web application OAuth client. Add the exact backend callback URL
   as an authorized redirect URI:
   `https://saas-monitoring.onrender.com/api/google-drive/oauth/callback`.
3. Configure the OAuth consent screen and test/publish status for the intended
   account. Google may require OAuth verification/security assessment for the
   requested Activity API scope, depending on app audience and use.
4. Set the Render variables below. Keep the OAuth client secret in Render's
   secret store; never commit it.
5. After deployment, an authenticated administrator with required MFA can
   `POST /api/google-drive/oauth/start`, follow the returned authorization URL,
   then inspect `GET /api/google-drive/status`.

## Render environment variable names

- `GOOGLE_DRIVE_OAUTH_CLIENT_ID`
- `GOOGLE_DRIVE_OAUTH_CLIENT_SECRET`
- `GOOGLE_DRIVE_OAUTH_REDIRECT_URI`
- `GOOGLE_DRIVE_OAUTH_ACCOUNT_EMAIL` — exact verified-account allowlist; the
  email is not used as an account key or retained as collector identity.
- `GOOGLE_DRIVE_WEBHOOK_URL` — must be the public HTTPS endpoint
  `https://saas-monitoring.onrender.com/api/google-drive/webhooks/changes`.
- `GOOGLE_DRIVE_ACTIVITY_ENABLED=true`
- `GOOGLE_DRIVE_ACTIVITY_INTERVAL_SECONDS=300` (clamped to 60–3600 seconds).

The OAuth scopes are `openid`, `email`,
`https://www.googleapis.com/auth/drive.activity.readonly`, and
`https://www.googleapis.com/auth/drive.metadata.readonly`. The last scope is
the narrowest Drive scope accepted by both `changes.list` and `changes.watch`.
The account namespace is derived from the verified immutable OIDC `sub`; the
email is used only to reject authorization of a different account.

## Notifications and recovery

The scheduler initializes a Drive Changes start page token, commits it under a
fenced account lease, and then creates a UUID `changes.watch` channel. Channel
tokens are random and encrypted. The webhook validates channel ID, resource ID,
and token; an early initial `sync` notification is accepted only for a pending
channel and message number 1. Other notifications are durably recorded as a
poll request and return HTTP 204 quickly. Notification bodies are ignored.

Changes are fetched from `changes.list` in pages. Each page's normalized events
are persisted idempotently before its continuation checkpoint is committed
using the existing lease fencing and revision checks. A restart replays the
last uncommitted page safely. The worker polls on a bounded interval even if a
notification is delayed. Channel replacement begins 24 hours before expiry,
uses a new channel ID, and permits Google's documented overlap; old channels
are accepted until their expiry. They naturally expire and are not explicitly
stopped during replacement.

A rejected/expired cursor (HTTP 410) or decryption failure sets a visible
degraded collector status and does not silently start a fresh cursor. Operator
re-baselining is required because resetting could omit activity. API/network
failures are retried by the scheduler with bounded exponential backoff. MongoDB
leases prevent concurrent instances from committing the same account cursor.

## Event semantics and coverage

- Changes API records use `source=provider_api` and
  `event_origin=delta_metadata_state_change`.
- Drive Activity API records use `source=provider_api` and
  `event_origin=provider_activity`.
- Both appear in the existing Event Stream as `Google Drive`; identity remains
  UNVERIFIED unless an explicit account-scoped provider identity mapping exists.
- Resource titles and identifiers are recorded only when returned by Google.
  No device information is inferred.
- The Changes API reports metadata state changes. It does not report reads,
  opens, previews, or downloads. Those events are never fabricated.
- Activity API results are limited to supported actions actually returned for
  the authorized user. Personal Gmail does not provide Google Workspace Admin
  Reports audit coverage.
- This is not a Google Workspace audit-log integration and does not promise
  enterprise-wide visibility or historical completeness before connection.

The API reference documents that Changes notifications contain no activity
payload and that channels require renewal; see [Drive push notifications](https://developers.google.com/workspace/drive/api/guides/push),
[Changes API scopes](https://developers.google.com/workspace/drive/api/reference/rest/v3/changes/list),
and [Drive Activity query](https://developers.google.com/workspace/drive/activity/v2/reference/rest/v2/activity/query).
