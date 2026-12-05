export const AUTO_REFRESH_INTERVAL_MS = 10000;

/**
 * Deduplicate events by event_id while preserving API sort order.
 */
export function dedupeEvents(items) {
  if (!Array.isArray(items)) return [];
  const seen = new Set();
  const output = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const key = item.event_id;
    if (key !== undefined && key !== null) {
      if (seen.has(key)) continue;
      seen.add(key);
    }
    output.push(item);
  }
  return output;
}

/**
 * Build query parameters for GET /api/events preserving active filters and pagination.
 */
export function buildEventsQueryParams({
  limit,
  skip = 0,
  query = '',
  source = '',
  provider = '',
  action = '',
  userId = '',
  isAdmin = false,
}) {
  return {
    limit,
    skip,
    q: query || undefined,
    source: source || undefined,
    saas_app: provider || undefined,
    action: action || undefined,
    user_id: isAdmin ? userId || undefined : undefined,
  };
}

/**
 * Create a single-flight, interval-based poller with overlap protection,
 * visibility awareness, error retention, and clean teardown.
 */
export function createLiveActivityPoller({
  fetchEvents,
  intervalMs = AUTO_REFRESH_INTERVAL_MS,
  isVisible = () => true,
  setIntervalFn = (fn, ms) => globalThis.setInterval(fn, ms),
  clearIntervalFn = (id) => globalThis.clearInterval(id),
  onSuccess = () => {},
  onError = () => {},
}) {
  let timerId = null;
  let inFlight = false;
  let active = false;
  let requestSeq = 0;

  async function run({ silent = true, force = false } = {}) {
    if (!force && inFlight) {
      return { skipped: true, reason: 'in_flight' };
    }
    if (silent && !force && !isVisible()) {
      return { skipped: true, reason: 'hidden' };
    }
    inFlight = true;
    const seq = ++requestSeq;
    try {
      const raw = await fetchEvents({ silent });
      const deduped = dedupeEvents(raw);
      if (seq === requestSeq) {
        onSuccess(deduped, { silent });
      }
      return { skipped: false, events: deduped };
    } catch (err) {
      if (seq === requestSeq) {
        onError(err, { silent });
      }
      return { skipped: false, error: err };
    } finally {
      if (seq === requestSeq) {
        inFlight = false;
      }
    }
  }

  function start() {
    if (active) return;
    active = true;
    timerId = setIntervalFn(() => {
      if (!active || !isVisible() || inFlight) return;
      void run({ silent: true });
    }, intervalMs);
  }

  function stop() {
    active = false;
    if (timerId !== null) {
      clearIntervalFn(timerId);
      timerId = null;
    }
  }

  return {
    start,
    stop,
    run,
    isActive: () => active,
    isInFlight: () => inFlight,
  };
}
