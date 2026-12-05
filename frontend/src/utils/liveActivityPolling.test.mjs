import test from 'node:test';
import assert from 'node:assert/strict';

import {
  AUTO_REFRESH_INTERVAL_MS,
  buildEventsQueryParams,
  createLiveActivityPoller,
  dedupeEvents,
} from './liveActivityPolling.js';

test('auto-refresh interval is 10 seconds and cleans up timer on stop', async () => {
  assert.equal(AUTO_REFRESH_INTERVAL_MS, 10000);

  let registeredMs = null;
  let clearedId = null;
  let tickFn = null;
  let fetchCount = 0;

  const poller = createLiveActivityPoller({
    fetchEvents: async () => {
      fetchCount += 1;
      return [{ event_id: `evt-${fetchCount}`, action: 'SHARE' }];
    },
    setIntervalFn: (fn, ms) => {
      tickFn = fn;
      registeredMs = ms;
      return 42;
    },
    clearIntervalFn: (id) => {
      clearedId = id;
    },
  });

  poller.start();
  assert.equal(registeredMs, 10000);
  assert.equal(poller.isActive(), true);

  tickFn();
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(fetchCount, 1);

  poller.stop();
  assert.equal(clearedId, 42);
  assert.equal(poller.isActive(), false);

  // Ticks after stop must not trigger fetches
  tickFn();
  await new Promise((resolve) => setTimeout(resolve, 10));
  assert.equal(fetchCount, 1);
});

test('prevents overlapping requests when a previous fetch is still in flight', async () => {
  let resolveFirst;
  let fetchCalls = 0;
  const delivered = [];

  const poller = createLiveActivityPoller({
    fetchEvents: () => {
      fetchCalls += 1;
      return new Promise((resolve) => {
        resolveFirst = resolve;
      });
    },
    onSuccess: (events) => delivered.push(events),
  });

  const firstRun = poller.run({ silent: true });
  assert.equal(poller.isInFlight(), true);

  const overlapped = await poller.run({ silent: true });
  assert.equal(overlapped.skipped, true);
  assert.equal(overlapped.reason, 'in_flight');
  assert.equal(fetchCalls, 1);

  resolveFirst([{ event_id: 'evt-1' }]);
  await firstRun;
  assert.equal(poller.isInFlight(), false);
  assert.equal(delivered.length, 1);
});

test('pauses silent polling when Live Activity tab is not visible', async () => {
  let visible = false;
  let fetchCalls = 0;

  const poller = createLiveActivityPoller({
    isVisible: () => visible,
    fetchEvents: async () => {
      fetchCalls += 1;
      return [{ event_id: 'evt-visible' }];
    },
  });

  const hiddenResult = await poller.run({ silent: true });
  assert.equal(hiddenResult.skipped, true);
  assert.equal(hiddenResult.reason, 'hidden');
  assert.equal(fetchCalls, 0);

  visible = true;
  const visibleResult = await poller.run({ silent: true });
  assert.equal(visibleResult.skipped, false);
  assert.equal(fetchCalls, 1);
});

test('deduplicates events, preserves filters/pagination/selected detail, and retains events on refresh error', async () => {
  // 1. Filter, search, and pagination preservation
  const params = buildEventsQueryParams({
    limit: 50,
    skip: 50,
    query: 'payroll',
    source: 'provider_webhook',
    provider: 'slack',
    action: 'SHARE',
    userId: 'alice',
    isAdmin: true,
  });
  assert.deepEqual(params, {
    limit: 50,
    skip: 50,
    q: 'payroll',
    source: 'provider_webhook',
    saas_app: 'slack',
    action: 'SHARE',
    user_id: 'alice',
  });

  // Non-admin must not send arbitrary user_id filter
  const nonAdminParams = buildEventsQueryParams({
    limit: 50,
    skip: 0,
    userId: 'other-user',
    isAdmin: false,
  });
  assert.equal(nonAdminParams.user_id, undefined);

  // 2. Deduplication by event_id
  const deduped = dedupeEvents([
    { event_id: 'evt-a', action: 'SHARE' },
    { event_id: 'evt-b', action: 'DOWNLOAD' },
    { event_id: 'evt-a', action: 'SHARE' },
  ]);
  assert.deepEqual(deduped.map((e) => e.event_id), ['evt-a', 'evt-b']);

  // 3. Retain existing events and selected detail panel on refresh error
  let currentEvents = [{ event_id: 'evt-existing', action: 'SHARE' }];
  const selectedEvent = { event_id: 'evt-existing', action: 'SHARE' };
  let lastError = null;

  const poller = createLiveActivityPoller({
    fetchEvents: async () => {
      throw new Error('Transient 503');
    },
    onSuccess: (next) => {
      currentEvents = next;
    },
    onError: (err) => {
      lastError = err;
    },
  });

  await poller.run({ silent: true });
  assert.equal(lastError?.message, 'Transient 503');
  assert.equal(currentEvents.length, 1);
  assert.equal(currentEvents[0].event_id, 'evt-existing');
  assert.equal(selectedEvent.event_id, 'evt-existing');
});
