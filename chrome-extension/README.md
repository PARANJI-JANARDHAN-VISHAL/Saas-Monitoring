# SaaS Security Monitor — Chrome MV3 Google Drive Download Sensor

Metadata-only Chrome Manifest V3 extension that detects completed file downloads originating from Google Drive and reports them to `POST /api/agent/events` using a least-privilege enrolled device credential (`X-Device-Token`).

## Security Properties
- Requests only `downloads`, `storage`, and `alarms` permissions.
- Never reads file contents, cookies, browser history, or OAuth tokens.
- Never embeds administrator tokens, OAuth secrets, or service-account keys.
- Emits events **only** when `state === "complete"` and URL/referrer attribution matches a verified Google Drive host.
- Ignores cancelled and interrupted downloads.
- Deduplicates events deterministically and retries queued events safely on transient network errors.

## Setup on Windows Chrome (2 minutes)
1. Sign in to https://saas-monitoring.netlify.app and verify your user has **Monitoring Consent = ALLOWED** (Profile / Consent).
2. Generate a one-time **Enrollment Token** via the Devices page (or `POST /api/agent/enrollment-token`).
3. In Chrome, open `chrome://extensions`, enable **Developer mode**, click **Load unpacked**, and select this `chrome-extension/` folder.
4. Click the extension icon, enter a Device Name (e.g., `Windows-Laptop-Chrome`), paste the one-time Enrollment Token, and click **Enroll Chrome Sensor**.
5. Download any file from Google Drive in Chrome — it will appear in **Live Activity** with `TYPE=google_drive.file_downloaded`, `ACTION=DOWNLOAD`, `SOURCE=Endpoint Agent`, `APPLICATION=Google Drive`, your verified `USER`, and your enrolled `DEVICE`.
