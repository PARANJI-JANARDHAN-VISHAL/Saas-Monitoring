/**
 * Pure Google Drive download attribution & event-building helpers.
 *
 * Metadata-only: never reads file contents, browser history, cookies, or OAuth tokens.
 * Strips query secrets and full local filesystem paths before constructing events.
 */

const GOOGLE_DRIVE_HOSTS = new Set([
  "drive.google.com",
  "drive.usercontent.google.com",
  "docs.google.com",
  "sheets.google.com",
  "slides.google.com",
  "drive.googleapis.com",
]);

const DRIVE_ID_RE = /^[A-Za-z0-9_-]{10,128}$/;
const DRIVE_PATH_ID_RE = /\/d\/([A-Za-z0-9_-]{10,128})(?:\/|$)/;

function isGoogleDriveHost(hostname) {
  if (!hostname || typeof hostname !== "string") {
    return false;
  }
  const clean = hostname.trim().toLowerCase();
  if (GOOGLE_DRIVE_HOSTS.has(clean)) {
    return true;
  }
  if (clean.endsWith(".googleusercontent.com") && (clean.includes("docs") || clean.includes("drive"))) {
    return true;
  }
  return false;
}

function safeParseUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") {
    return null;
  }
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return null;
    }
    return parsed;
  } catch (_err) {
    return null;
  }
}

function extractDriveFileId(parsedUrl) {
  if (!parsedUrl) {
    return null;
  }
  const pathMatch = DRIVE_PATH_ID_RE.exec(parsedUrl.pathname || "");
  if (pathMatch && pathMatch[1]) {
    return pathMatch[1];
  }
  const idParam = parsedUrl.searchParams.get("id");
  if (idParam && DRIVE_ID_RE.test(idParam.trim())) {
    return idParam.trim();
  }
  return null;
}

function extractBasename(filepath) {
  if (!filepath || typeof filepath !== "string") {
    return null;
  }
  const normalized = filepath.replace(/\\/g, "/").trim();
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length === 0) {
    return null;
  }
  const name = parts[parts.length - 1].replace(/[\x00-\x1f\x7f]/g, "").trim();
  if (!name || name === "." || name === "..") {
    return null;
  }
  return name.slice(0, 256);
}

/**
 * Synchronous deterministic FNV-1a 64-bit hex digest (no external deps, works in SW & Node).
 */
function deterministicHex(input) {
  let h1 = 0x811c9dc5;
  let h2 = 0x01000193;
  const text = String(input || "");
  for (let i = 0; i < text.length; i += 1) {
    const c = text.charCodeAt(i);
    h1 ^= c;
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= c + i;
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
}

function normalizeUtcTimestamp(raw) {
  if (raw) {
    const dt = new Date(raw);
    if (!Number.isNaN(dt.getTime())) {
      return dt.toISOString();
    }
  }
  return new Date().toISOString();
}

/**
 * Verify Google Drive attribution and construct an EndpointEventIn payload.
 * Returns null if the download is not completed or does not genuinely originate from Google Drive.
 */
function classifyGoogleDriveDownload(downloadItem, createdMeta = null) {
  if (!downloadItem || typeof downloadItem !== "object") {
    return null;
  }
  // Only report completed downloads; ignore in_progress, interrupted, or cancelled downloads.
  if (downloadItem.state !== "complete") {
    return null;
  }
  if (downloadItem.error) {
    return null;
  }

  const candidateUrls = [
    downloadItem.finalUrl,
    downloadItem.url,
    downloadItem.referrer,
    createdMeta && createdMeta.url,
    createdMeta && createdMeta.referrer,
  ];

  let matchedHost = null;
  let driveFileId = null;

  for (const rawUrl of candidateUrls) {
    const parsed = safeParseUrl(rawUrl);
    if (!parsed) {
      continue;
    }
    if (isGoogleDriveHost(parsed.hostname)) {
      if (!matchedHost) {
        matchedHost = parsed.hostname.toLowerCase();
      }
      if (!driveFileId) {
        driveFileId = extractDriveFileId(parsed);
      }
    }
  }

  if (!matchedHost) {
    return null;
  }

  const filename = extractBasename(downloadItem.filename);
  if (!filename) {
    return null;
  }

  const timestamp = normalizeUtcTimestamp(downloadItem.endTime || downloadItem.startTime);
  const sizeBytes =
    typeof downloadItem.fileSize === "number" && downloadItem.fileSize >= 0
      ? Math.trunc(downloadItem.fileSize)
      : typeof downloadItem.totalBytes === "number" && downloadItem.totalBytes >= 0
        ? Math.trunc(downloadItem.totalBytes)
        : null;

  const dedupeSeed = [
    downloadItem.id ?? "na",
    driveFileId || filename.toLowerCase(),
    sizeBytes ?? 0,
    timestamp,
  ].join("|");
  const eventId = `chr_gdrive_dl_${deterministicHex(dedupeSeed)}`;
  const resourceId = driveFileId || `file:${deterministicHex(filename.toLowerCase())}`;

  const metadata = {
    download_origin: "chrome_downloads_api",
    origin_host: matchedHost,
    chrome_download_id: typeof downloadItem.id === "number" ? downloadItem.id : null,
    mime_type: typeof downloadItem.mime === "string" && downloadItem.mime ? downloadItem.mime.slice(0, 128) : null,
    size_bytes: sizeBytes,
  };
  Object.keys(metadata).forEach((k) => {
    if (metadata[k] === null || metadata[k] === undefined) {
      delete metadata[k];
    }
  });

  return {
    event_id: eventId,
    event_type: "google_drive.file_downloaded",
    timestamp,
    action: "DOWNLOAD",
    resource_id: resourceId,
    resource_name: filename,
    application: {
      name: "Google Chrome",
      sensor: "chrome_mv3_extension",
    },
    metadata,
  };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    GOOGLE_DRIVE_HOSTS,
    isGoogleDriveHost,
    extractDriveFileId,
    extractBasename,
    classifyGoogleDriveDownload,
  };
}
