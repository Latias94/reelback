// Run directly with node tests/worker_runtime.mjs or via wt_web_oracles.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { setImmediate as settle } from 'node:timers/promises';
const { createWorkerRuntime } = createRequire(import.meta.url)('../js/reelback_wt_worker.js');
const bytes = hex => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = data => Buffer.from(data).toString('hex');
const ok = '000000080200010200010000';
const request = '0000000a0100010200010000abcd';
const data = '0000000310abcd';
const reject = n => (n + 3).toString(16).padStart(8, '0') + '030193' + '61'.repeat(n);
const golden = [request, ok, data, '20abcd', ...[0, 1, 256].map(reject)];
// Rust supplies independently encoded Web and native vectors in the integration test.
if (process.argv.length > 2) assert.deepEqual(process.argv.slice(2), golden);

function stream() {
  let controller;
  const io = {
    writes: [], cancelled: false, aborted: false,
    feed: hex => controller.enqueue(bytes(hex)),
    readable: new ReadableStream({
      start(c) { controller = c; },
      cancel() { io.cancelled = true; },
    }),
    writable: new WritableStream({
      write(b) { io.writes.push(hex(b)); },
      abort() { io.aborted = true; },
    }),
  };
  return io;
}

function fixture({ response = ok, stall = -1, holdReady = false } = {}) {
  let now = 0, timer, tick, ready, resolveClosed, opened = 0, closes = 0;
  const posted = [], streams = [stream(), stream(), stream()];
  const datagrams = Object.assign(stream(), { maxDatagramSize: 1200 });
  const transport = {
    ready: new Promise(resolve => { ready = resolve; }),
    closed: new Promise(resolve => { resolveClosed = resolve; }), datagrams,
    createBidirectionalStream() {
      const i = opened++;
      return i === stall ? new Promise(() => {}) : streams[i];
    },
    close() { closes++; },
  };
  if (!holdReady) ready();
  if (response) {
    streams[0].feed(response.slice(0, 6));
    streams[0].feed(response.slice(6));
  }
  const { dispatch } = createWorkerRuntime({
    createWebTransport(url, opts) {
      assert.equal(opts.allowPooling, false);
      return transport;
    },
    postMessage(msg, transfer = []) { posted.push(structuredClone(msg, { transfer })); },
    nowMs: () => now,
    setTimeout(fn, delay) { timer = { fn, at: now + delay }; return 1; },
    clearTimeout() { timer = undefined; },
    setInterval(fn) { tick = fn; return 2; },
    clearInterval() { tick = undefined; },
  });
  const connected = dispatch({ type: 'connect', url: 'https://example.test',
    handshakeTimeoutMs: 100, bulkStreams: 2, maxReliable: 65536,
    preferredBulkChunk: 16, initialRxCredits: 1, authPayload: bytes('abcd').buffer });
  return { dispatch, streams, ready, resolveClosed, connected, datagrams, posted,
    get closes() { return closes; }, get opened() { return opened; },
    of: type => posted.filter(m => m.type === type), tick: () => tick(),
    advance(ms) { now += ms; if (timer && now >= timer.at) timer.fn(); },
  };
}

test('Ordered + two Bulk readers share exactly one credit and preserve each stream FIFO', async () => {
  const f = fixture();
  await f.connected;
  assert.equal(f.opened, 3);
  assert.deepEqual(f.streams.map(s => s.writes), [['01', request], ['02'], ['03']]);
  assert.equal(f.of('connected')[0].maxReliable, 65536);
  f.advance(101);
  for (const [i, s] of f.streams.entries()) {
    s.feed('00000002100' + i + '00000002101' + i);
  }
  for (let granted = 0; granted < 6; granted++) {
    if (granted) f.dispatch({ type: 'rx_credit', count: 1 });
    await settle();
    const msgs = f.of('message');
    assert.equal(msgs.length - granted, 1);
    assert.equal(f.closes, 0);
  }
  const messages = f.of('message');
  assert.deepEqual(messages.map(m => hex(m.payload)).sort(), ['00','01','02','10','11','12']);
  for (const [i, s] of f.streams.entries()) {
    const pair = messages.filter(m => hex(m.payload).endsWith(String(i)));
    assert.deepEqual(pair.map(m => m.lane), i ? [1,1] : [2,2]);
    assert.deepEqual(pair.map(m => hex(m.payload)), ['0' + i, '1' + i]);
  }
  for (const lane of [0, 1, 2]) await f.dispatch({ type: 'send', lane, payload: bytes('abcd').buffer });
  assert.equal(f.datagrams.writes[0], '20abcd');
  assert.equal(f.streams[0].writes.at(-1), data);
  assert.equal(f.streams[1].writes.at(-1), data);
  f.dispatch({ type: 'disconnect', code: 0 });
  await settle();
  assert.ok(f.streams.every(s => s.aborted && s.cancelled));
});

for (const [phase, stall, response] of [['ready', -1, ok], ['ordered open', 0, ok],
  ['response', -1, null], ['last bulk open', 2, ok]]) {
  test('one cumulative deadline through ' + phase, async () => {
    const f = fixture({ holdReady: true, stall, response });
    f.advance(70);
    if (phase !== 'ready') f.ready();
    await settle();
    f.advance(29);
    assert.equal(f.closes, 0);
    f.advance(1);
    await f.connected;
    f.ready();
    await settle();
    assert.equal(f.closes, 1);
    assert.deepEqual(f.posted, [{ type: 'disconnected', kind: 'timed_out', code: 0 }]);
    for (const s of f.streams.filter(s => s.writes.length)) assert.ok(s.cancelled && s.aborted);
  });
}

for (const n of [0, 1, 256, 257]) {
  test('reject reason bytes ' + n, async () => {
    const f = fixture({ response: reject(n) });
    await f.connected;
    assert.deepEqual(f.posted, [{ type: 'disconnected', kind: n > 256 ? 'transport_fault' : 'auth_rejected', code: n > 256 ? 6 : 403 }]);
    assert.equal(f.closes, 1);
  });
}

test('a paused main thread bounds Fast and MTU messages independently', async () => {
  const f = fixture();
  await f.connected;
  for (let i = 0; i < 100; ++i) {
    f.datagrams.feed('20' + i.toString(16).padStart(2, '0'));
    f.datagrams.maxDatagramSize = 100 - i;
    f.tick();
  }
  await settle();
  assert.equal(f.of('message').length, 1);
  assert.equal(f.of('payload_limits_changed').length, 1);
  f.dispatch('fast_ack');
  f.dispatch('mtu_ack');
  assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['00', '63']);
  assert.deepEqual(f.of('payload_limits_changed').map(m => m.maxUnreliable), [99, 0]);
  f.dispatch({ type: 'disconnect', code: 0 });
});

test('remote close preserves WebTransport closeCode', async () => {
  const f = fixture();
  await f.connected;
  f.resolveClosed({ closeCode: 0x5343, reason: 'kick' });
  await settle();
  assert.deepEqual(f.of('disconnected'), [
    { type: 'disconnected', kind: 'remote_close', code: 0x5343 },
  ]);
});
