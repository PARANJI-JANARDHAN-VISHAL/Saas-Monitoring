const test = require("node:test");
const assert = require("node:assert/strict");
const { classifyGoogleDriveDownload } = require("./classifier.js");

test("completed Google Drive download produces valid DOWNLOAD event without secrets or local path", () => {
  const item = {
    id: 42,
    state: "complete",
    url: "https://drive.usercontent.google.com/download?id=1AbCdEfGhIjKlMnOpQrStUvWxYz&export=download&authuser=0&token=SECRET_TOKEN_XYZ",
    finalUrl: "https://doc-0k-2g-docs.googleusercontent.com/docs/securesc/abc/file?e=download&auth=SECRET_AUTH",
    referrer: "https://drive.google.com/drive/my-drive",
    filename: "C:\\Users\\alice\\Downloads\\Q4_Board_Report.pdf",
    mime: "application/pdf",
    fileSize: 204800,
    startTime: "2026-12-09T11:30:00.000Z",
    endTime: "2026-12-09T11:30:05.000Z",
  };

  const event = classifyGoogleDriveDownload(item);
  assert.ok(event);
  assert.equal(event.event_type, "google_drive.file_downloaded");
  assert.equal(event.action, "DOWNLOAD");
  assert.equal(event.resource_name, "Q4_Board_Report.pdf");
  assert.equal(event.resource_id, "1AbCdEfGhIjKlMnOpQrStUvWxYz");
  assert.equal(event.timestamp, "2026-12-09T11:30:05.000Z");
  assert.equal(event.metadata.download_origin, "chrome_downloads_api");
  assert.equal(event.metadata.size_bytes, 204800);

  const serialized = JSON.stringify(event);
  assert.ok(!serialized.includes("SECRET_TOKEN_XYZ"));
  assert.ok(!serialized.includes("SECRET_AUTH"));
  assert.ok(!serialized.includes("C:\\Users\\alice"));

  // Deterministic event_id prevents duplicates on retry or repeated onChanged
  const second = classifyGoogleDriveDownload(item);
  assert.equal(event.event_id, second.event_id);
});

test("rejects non-Google-Drive downloads", () => {
  const githubDownload = {
    id: 43,
    state: "complete",
    url: "https://github.com/org/repo/archive/refs/heads/main.zip",
    referrer: "https://github.com/org/repo",
    filename: "C:\\Users\\alice\\Downloads\\main.zip",
    endTime: "2026-12-09T11:31:00.000Z",
  };
  assert.equal(classifyGoogleDriveDownload(githubDownload), null);

  const onedriveDownload = {
    id: 44,
    state: "complete",
    url: "https://onedrive.live.com/download?resid=12345",
    filename: "C:\\Users\\alice\\Downloads\\doc.docx",
    endTime: "2026-12-09T11:31:00.000Z",
  };
  assert.equal(classifyGoogleDriveDownload(onedriveDownload), null);
});

test("ignores interrupted, cancelled, and in_progress downloads", () => {
  const base = {
    id: 45,
    url: "https://drive.usercontent.google.com/download?id=1AbCdEfGhIjKlMnOpQrStUvWxYz&export=download",
    filename: "C:\\Users\\alice\\Downloads\\Draft.pdf",
    startTime: "2026-12-09T11:32:00.000Z",
  };
  assert.equal(classifyGoogleDriveDownload({ ...base, state: "in_progress" }), null);
  assert.equal(classifyGoogleDriveDownload({ ...base, state: "interrupted", error: "USER_CANCELED" }), null);
  assert.equal(classifyGoogleDriveDownload({ ...base, state: "complete", error: "NETWORK_FAILED" }), null);
});
