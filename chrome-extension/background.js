/* global chrome, importScripts, classifyGoogleDriveDownload */
importScripts("classifier.js");

const DEFAULT_BACKEND_URL = "https://saas-monitoring.onrender.com";
const RETRY_ALARM_NAME = "saas_monitor_retry_queue";
const MAX_QUEUE_SIZE = 100;
const MAX_SENT_IDS = 500;

const STORAGE_KEYS = {
  CONFIG: "sensor_config",
  PENDING: "pending_events",
  SENT_IDS: "sent_event_ids",
  INFLIGHT_META: "inflight_downloads",
  STATUS: "sensor_status",
};

async function getConfig() {
  const data = await chrome.storage.local.get(STORAGE_KEYS.CONFIG);
  return data[STORAGE_KEYS.CONFIG] || null;
}

async function updateStatus(patch) {
  const data = await chrome.storage.local.get(STORAGE_KEYS.STATUS);
  const current = data[STORAGE_KEYS.STATUS] || {};
  await chrome.storage.local.set({
    [STORAGE_KEYS.STATUS]: { ...current, ...patch, updatedAt: new Date().toISOString() },
  });
}

async function rememberCreatedDownload(downloadItem) {
  if (!downloadItem || typeof downloadItem.id !== "number") {
    return;
  }
  const data = await chrome.storage.local.get(STORAGE_KEYS.INFLIGHT_META);
  const inflight = data[STORAGE_KEYS.INFLIGHT_META] || {};
  inflight[String(downloadItem.id)] = {
    url: downloadItem.url || null,
    referrer: downloadItem.referrer || null,
    startTime: downloadItem.startTime || null,
  };
  // Keep inflight map bounded
  const keys = Object.keys(inflight);
  if (keys.length > 200) {
    keys.slice(0, keys.length - 200).forEach((k) => delete inflight[k]);
  }
  await chrome.storage.local.set({ [STORAGE_KEYS.INFLIGHT_META]: inflight });
}

async function consumeCreatedDownload(downloadId) {
  const data = await chrome.storage.local.get(STORAGE_KEYS.INFLIGHT_META);
  const inflight = data[STORAGE_KEYS.INFLIGHT_META] || {};
  const meta = inflight[String(downloadId)] || null;
  if (meta) {
    delete inflight[String(downloadId)];
    await chrome.storage.local.set({ [STORAGE_KEYS.INFLIGHT_META]: inflight });
  }
  return meta;
}

async function enqueueEvent(eventPayload) {
  const data = await chrome.storage.local.get([STORAGE_KEYS.PENDING, STORAGE_KEYS.SENT_IDS]);
  const sentIds = Array.isArray(data[STORAGE_KEYS.SENT_IDS]) ? data[STORAGE_KEYS.SENT_IDS] : [];
  if (sentIds.includes(eventPayload.event_id)) {
    return false;
  }
  const pending = Array.isArray(data[STORAGE_KEYS.PENDING]) ? data[STORAGE_KEYS.PENDING] : [];
  if (pending.some((item) => item.event_id === eventPayload.event_id)) {
    return false;
  }
  pending.push(eventPayload);
  while (pending.length > MAX_QUEUE_SIZE) {
    pending.shift();
  }
  await chrome.storage.local.set({ [STORAGE_KEYS.PENDING]: pending });
  return true;
}

async function flushQueue() {
  const config = await getConfig();
  if (!config || !config.deviceToken || !config.backendUrl) {
    return;
  }
  const data = await chrome.storage.local.get([STORAGE_KEYS.PENDING, STORAGE_KEYS.SENT_IDS]);
  const pending = Array.isArray(data[STORAGE_KEYS.PENDING]) ? data[STORAGE_KEYS.PENDING] : [];
  if (pending.length === 0) {
    return;
  }

  const endpoint = `${config.backendUrl.replace(/\/+$/, "")}/api/agent/events`;
  try {
    const response = await fetch(endpoint, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Device-Token": config.deviceToken,
      },
      body: JSON.stringify(pending),
    });

    if (response.ok) {
      const sentIds = Array.isArray(data[STORAGE_KEYS.SENT_IDS]) ? data[STORAGE_KEYS.SENT_IDS] : [];
      for (const item of pending) {
        if (!sentIds.includes(item.event_id)) {
          sentIds.push(item.event_id);
        }
      }
      while (sentIds.length > MAX_SENT_IDS) {
        sentIds.shift();
      }
      await chrome.storage.local.set({
        [STORAGE_KEYS.PENDING]: [],
        [STORAGE_KEYS.SENT_IDS]: sentIds,
      });
      await updateStatus({
        state: "connected",
        lastSentAt: new Date().toISOString(),
        lastError: null,
        pendingCount: 0,
      });
      return;
    }

    if (response.status === 401 || response.status === 403) {
      await updateStatus({
        state: "auth_required",
        lastError: `HTTP ${response.status}: Device token revoked or monitoring consent required`,
        pendingCount: pending.length,
      });
      return;
    }

    // Transient 5xx or 429: retain queue and schedule retry
    await updateStatus({
      state: "retrying",
      lastError: `HTTP ${response.status}: Will retry automatically`,
      pendingCount: pending.length,
    });
    chrome.alarms.create(RETRY_ALARM_NAME, { delayInMinutes: 1 });
  } catch (_networkErr) {
    await updateStatus({
      state: "retrying",
      lastError: "Network unavailable; queued for retry",
      pendingCount: pending.length,
    });
    chrome.alarms.create(RETRY_ALARM_NAME, { delayInMinutes: 1 });
  }
}

chrome.downloads.onCreated.addListener((downloadItem) => {
  rememberCreatedDownload(downloadItem).catch(() => {});
});

chrome.downloads.onChanged.addListener((delta) => {
  if (!delta || typeof delta.id !== "number" || !delta.state) {
    return;
  }
  const nextState = delta.state.current;
  if (nextState === "interrupted") {
    // Discard cancelled/interrupted downloads — never emit an event.
    consumeCreatedDownload(delta.id).catch(() => {});
    return;
  }
  if (nextState !== "complete") {
    return;
  }

  chrome.downloads.search({ id: delta.id }, async (results) => {
    try {
      const createdMeta = await consumeCreatedDownload(delta.id);
      const item = Array.isArray(results) && results.length > 0 ? results[0] : null;
      if (!item) {
        return;
      }
      const eventPayload = classifyGoogleDriveDownload(item, createdMeta);
      if (!eventPayload) {
        return;
      }
      const added = await enqueueEvent(eventPayload);
      if (added) {
        await flushQueue();
      }
    } catch (_err) {
      // Never throw uncaught errors in service worker listener
    }
  });
});

chrome.alarms.onAlarm.addListener((alarm) => {
  if (alarm && alarm.name === RETRY_ALARM_NAME) {
    flushQueue().catch(() => {});
  }
});

chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (!message || typeof message !== "object") {
    return false;
  }
  if (message.type === "FLUSH_QUEUE") {
    flushQueue()
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  if (message.type === "ENROLL_DEVICE") {
    (async () => {
      const backendUrl = (message.backendUrl || DEFAULT_BACKEND_URL).replace(/\/+$/, "");
      const enrollmentToken = String(message.enrollmentToken || "").trim();
      const hostname = String(message.hostname || "Windows-Chrome").trim().slice(0, 120) || "Windows-Chrome";
      if (!enrollmentToken) {
        sendResponse({ ok: false, error: "Enrollment token is required" });
        return;
      }
      const deviceId = `chrome-${crypto.randomUUID().slice(0, 12)}`;
      try {
        const res = await fetch(`${backendUrl}/api/agent/enroll`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            enrollment_token: enrollmentToken,
            device_id: deviceId,
            hostname,
            os_version: "Windows Chrome MV3",
            agent_version: "1.0.0",
          }),
        });
        if (!res.ok) {
          let detail = `HTTP ${res.status}`;
          try {
            const errJson = await res.json();
            if (errJson && errJson.detail) {
              detail = String(errJson.detail);
            }
          } catch (_e) {
            // ignore
          }
          sendResponse({ ok: false, error: detail });
          return;
        }
        const enrolled = await res.json();
        await chrome.storage.local.set({
          [STORAGE_KEYS.CONFIG]: {
            backendUrl,
            deviceId: enrolled.device_id,
            deviceToken: enrolled.device_token,
            userId: enrolled.user_id,
            hostname,
          },
        });
        await updateStatus({ state: "connected", lastError: null });
        await flushQueue();
        sendResponse({ ok: true, deviceId: enrolled.device_id, userId: enrolled.user_id });
      } catch (_err) {
        sendResponse({ ok: false, error: "Could not reach backend server" });
      }
    })();
    return true;
  }
  if (message.type === "DISCONNECT_DEVICE") {
    chrome.storage.local
      .remove([STORAGE_KEYS.CONFIG, STORAGE_KEYS.PENDING, STORAGE_KEYS.STATUS])
      .then(() => sendResponse({ ok: true }))
      .catch(() => sendResponse({ ok: false }));
    return true;
  }
  return false;
});
