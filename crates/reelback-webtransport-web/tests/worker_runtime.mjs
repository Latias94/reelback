// Run directly with node tests/worker_runtime.mjs or via wt_web_oracles.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { setImmediate as settle } from 'node:timers/promises';
const { createWorkerRuntime } = createRequire(import.meta.url)('../js/reelback_wt_worker.js');
const terminal = (kind, code) => kind === 'server_full'
  ? {type:'disconnected',kind,code,marker:'FULL:503'} : {type:'disconnected',kind,code};
const bytes = hex => Uint8Array.from(Buffer.from(hex, 'hex'));
const hex = data => Buffer.from(data).toString('hex');
const ok = '000000080200010200010000';
const request = '0000000a0100010200010000abcd';
const data = '0000000310abcd';
const reject = n => (n + 3).toString(16).padStart(8, '0') + '030193' + '61'.repeat(n);
const golden = [request, ok, data, '20abcd', ...[0, 1, 256].map(reject)];
const wsRequest = '01000100010000000004b0abcd';
const oversizedWsOk = '0200010002000000000400';
const wsOk = '0200010001000000000400';
const wsReject = '035343' + '61'.repeat(256);
const wsFrames = ['100101abcd', '100300abcd', '100400abcd'];
golden.push(wsRequest, oversizedWsOk, wsReject, ...wsFrames);
// Rust supplies independently encoded Web and native vectors in the integration test.
if (process.argv.length > 2) assert.deepEqual(process.argv.slice(2), golden);

function stream() {
  let controller;
  const io = {
    writes: [], cancelled: false, aborted: false,
    feed: hex => controller.enqueue(bytes(hex)),
    end: () => controller.close(),
    reset: () => controller.error(new Error('stream reset')),
    readable: new ReadableStream({
      start(c) { controller = c; },
      cancel() { io.cancelled = true; },
    }),
    writable: new WritableStream({
      write(b) { io.writes.push(hex(b)); return io.write?.(); },
      abort() { io.aborted = true; },
    }),
  };
  return io;
}

function fixture({ bulkStreams = 2, writeStallTimeoutMs, response = ok, stall = -1, holdReady = false, handshakeTimeoutMs = 100, wallOrigin = 5000 } = {}) {
  let now = 0, selfCloses = 0, tick, ready, failReady, resumeOpen, resolveClosed, opened = 0, closes = 0;
  const timers = new Set();
  const posted = [], streams = Array.from({ length: bulkStreams + 2 }, stream);
  const datagrams = Object.assign(stream(), { maxDatagramSize: 1200 });
  const transport = {
    ready: new Promise((resolve, reject) => { ready = resolve; failReady = reject; }),
    closed: new Promise(resolve => { resolveClosed = resolve; }), datagrams,
    createBidirectionalStream() {
      const i = opened++;
      return i === stall ? new Promise(resolve => { resumeOpen = () => resolve(streams[i]); }) : streams[i];
    },
    close() { closes++; },
  };
  if (!holdReady) ready();
  if (response) {
    streams[0].feed(response.slice(0, 6));
    streams[0].feed(response.slice(6));
  }
  const { dispatch } = createWorkerRuntime({
    closeSelf() { selfCloses++; },
    createWebTransport(url, opts) {
      assert.equal(opts.allowPooling, false);
      return transport;
    },
    postMessage(msg, transfer = []) { posted.push(structuredClone(msg, { transfer })); },
    nowMs: () => now,
    wallNowMs: () => wallOrigin + now,
    setTimeout(fn, delay) { const timer = { fn, at: now + delay }; timers.add(timer); return timer; },
    clearTimeout(timer) { timers.delete(timer); },
    setInterval(fn) { tick = fn; return 2; },
    clearInterval() { tick = undefined; },
  });
  const connected = dispatch({ type: 'connect', url: 'https://example.test',
    handshakeTimeoutMs, bulkStreams, writeStallTimeoutMs, maxReliable: 65536,
    preferredBulkChunk: 16, initialRxCredits: 1, authPayload: bytes('abcd').buffer });
  return { dispatch, streams, ready, failReady, resolveClosed, connected, datagrams, posted,
    resumeOpen: () => resumeOpen(), get selfCloses() { return selfCloses; },
    get closes() { return closes; }, get opened() { return opened; },
    of: type => posted.filter(m => m.type === type), tick: () => tick(),
    advance(ms) { now += ms; for (const t of timers) if (now >= t.at) { timers.delete(t); t.fn(); } },
  };
}

test('Ordered + Gameplay + two Bulk readers share exactly one credit and preserve each stream FIFO', async () => {
  const f = fixture();
  await f.connected;
  assert.equal(f.opened, 4);
  assert.deepEqual(f.streams.map(s => s.writes), [['01', request], ['06'], ['02'], ['03']]);
  assert.equal(f.of('connected')[0].maxReliable, 65536);
  f.advance(101);
  for (const [i, s] of f.streams.entries()) {
    s.feed('00000002100' + i + '00000002101' + i);
  }
  for (let granted = 0; granted < 8; granted++) {
    if (granted) f.dispatch({ type: 'rx_credit', count: 1 });
    await settle();
    const msgs = f.of('message');
    assert.equal(msgs.length - granted, 1);
    assert.equal(f.closes, 0);
  }
  const messages = f.of('message');
  assert.deepEqual(messages.map(m => hex(m.payload)).sort(), ['00','01','02','03','10','11','12','13']);
  for (const [i, s] of f.streams.entries()) {
    const pair = messages.filter(m => hex(m.payload).endsWith(String(i)));
    const expectedLane = i === 0 ? 4 : i === 1 ? 5 : 3;
    assert.deepEqual(pair.map(m => m.lane), [expectedLane, expectedLane]);
    assert.deepEqual(pair.map(m => hex(m.payload)), ['0' + i, '1' + i]);
  }
  for (const lane of [0, 3, 4, 5]) await f.dispatch({ type: 'send', lane, payload: bytes('abcd').buffer });
  assert.equal(f.datagrams.writes[0], '20abcd');
  assert.equal(f.streams[0].writes.at(-1), data);
  assert.equal(f.streams[1].writes.at(-1), data);
  assert.equal(f.streams[3].writes.at(-1), data);
  f.dispatch({ type: 'disconnect', code: 0 });
  await settle();
  assert.ok(f.streams.every(s => s.aborted && s.cancelled));
});

for (const [phase, stall, response] of [['ready', -1, ok], ['ordered open', 0, ok],
  ['response', -1, null], ['gameplay open', 1, ok], ['last bulk open', 3, ok]]) {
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
  for (let i = 0; i < 3; ++i) f.dispatch('fast_ack');
  assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['00','01','02','03','04']);
  assert.deepEqual(f.of('app_drop'), [{type:'app_drop',count:95}]);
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

test('WT post-connect rejection is a typed ordered control frame independent of data credits', async () => {
  for (const reason of ['', 'c3a9', '61'.repeat(256)]) {
    const f = fixture();
    await f.connected;
    f.streams[0].feed(data);
    const length = (3 + reason.length / 2).toString(16).padStart(8, '0');
    f.streams[0].feed(length + '035343' + reason);
    await settle();
    assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['abcd']);
    assert.deepEqual(f.of('disconnected'), [{ type: 'disconnected', kind: 'auth_rejected', code: 0x5343 }]);
  }
});

test('WT rejects malformed and wrong-lane post-connect rejection frames', async () => {
  for (const [index, frame] of [[0, '000000020353'], [0, '00000004035343ff'],
    [0, reject(257)], [1, '00000003035343']]) {
    const f = fixture();
    await f.connected;
    f.streams[index].feed(frame);
    await settle();
    assert.deepEqual(f.of('disconnected').map(m => m.kind), ['transport_fault']);
  }
});

test('WT stream EOF and reset let the transport close reason win for up to 300 ms', async () => {
  for (const [action, info, kind, code, fallback, faultCode] of [
    ['end', { reason: 'AUTH:409' }, 'auth_rejected', 409, 'remote_close', 0],
    ['reset', { closeCode: 7 }, 'remote_close', 7, 'transport_fault', 12],
  ]) {
    for (const timeout of [false, true]) {
      const f = fixture();
      await f.connected;
      f.streams[1][action]();
      await settle();
      f.advance(299);
      assert.equal(f.of('disconnected').length, 0);
      if (timeout) f.advance(1);
      f.resolveClosed(info);
      await settle();
      f.advance(100);
      assert.deepEqual(f.of('disconnected'), [{ type: 'disconnected',
        kind: timeout ? fallback : kind, code: timeout ? faultCode : code }]);
    }
  }
});

function socketFixture({ url = 'ws://example.test', transport, openAt = 0, wsWriteStallTimeoutMs, maxOutboundCommands, wsBackpressureBytes = 1024 } = {}) {
  const posted = [], writes = [], closes = [];
  const ws = {
    bufferedAmount: 0,
    send(frame) { writes.push(hex(frame)); },
    close(code) { closes.push(code); },
  };
  let expire, tick, delayMs, now = 0, selfCloses = 0;
  const { dispatch } = createWorkerRuntime({
    closeSelf() { selfCloses++; },
    nowMs: () => now,
    createWebSocket(target) { assert.equal(target, url); return ws; },
    postMessage(msg, transfer = []) {
      if (msg.type === 'message') assert.equal(transfer[0], msg.payload);
      posted.push(structuredClone(msg, { transfer }));
    },
    setTimeout(fn, delay) { expire = fn; delayMs = delay; return 1; },
    clearTimeout() { expire = undefined; },
    setInterval(fn, delay) { assert.equal(delay, 10); tick = fn; return 2; },
    clearInterval() { tick = undefined; },
  });
  dispatch({ type: 'connect', url, transport, wsWriteStallTimeoutMs, maxOutboundCommands,
    handshakeTimeoutMs: 100, initialRxCredits: 1, preferredBulkChunk: 16,
    maxReliable: 65536, maxUnreliable: 1200, wsBackpressureBytes, authPayload: bytes('abcd').buffer });
  assert.equal(ws.binaryType, 'arraybuffer');
  now = openAt;
  ws.onopen();
  assert.deepEqual(writes, openAt >= 100 ? [] : [wsRequest]);
  return { ws, posted, writes, closes, dispatch, expire: () => expire?.(),
    setNow(ms) { now = ms; }, get tick() { return tick; }, get delayMs() { return delayMs; },
    get selfCloses() { return selfCloses; },
    feed: frame => ws.onmessage({ data: bytes(frame).buffer }),
    send: lane => dispatch({ type: 'send', lane, payload: bytes('abcd').buffer }),
    of: type => posted.filter(m => m.type === type) };
}

test('WS native binary frames, bounded negotiation and shared reliable FIFO', async () => {
  const f = socketFixture({ url: 'wss://example.test' });
  f.feed(wsOk);
  f.expire();
  assert.deepEqual(f.posted, [{ type: 'connected', bulkStreams: 1, maxReliable: 65536,
    maxUnreliable: 1024, preferredBulkChunk: 16 }]);
  for (const [i, lane] of [1, 3, 4].entries()) {
    await f.send(lane);
    f.feed(wsFrames[i]);
  }
  assert.deepEqual(f.writes, [wsRequest, ...wsFrames]);
  assert.deepEqual(f.of('tx_ack').map(m => m.delivered), [true, true, true]);
  assert.deepEqual(f.of('message').map(m => m.lane), [1]);
  f.dispatch({ type: 'rx_credit', count: 1 });
  f.dispatch({ type: 'rx_credit', count: 1 });
  assert.deepEqual(f.of('message').map(m => [m.lane, hex(m.payload)]), [[1, 'abcd'], [3, 'abcd'], [4, 'abcd']]);
  for (let i = 0; i < 4; ++i) f.feed(wsFrames[1]);
  assert.equal(f.closes.length, 0);
  f.feed(wsFrames[2]);
  assert.equal(f.posted.at(-1).kind, 'transport_fault');
  f.dispatch({ type: 'rx_credit', count: 5 });
  assert.equal(f.of('message').length, 3);
});

test('WS sheds only replaceable fast snapshots and flushes the latest hidden payload', async () => {
  const f = socketFixture();
  f.feed(wsOk);
  f.ws.bufferedAmount = 1024;
  await f.send(1);
  await f.send(0);
  await f.send(3);
  f.ws.bufferedAmount = 0;
  f.dispatch({ type: 'visibility', hidden: true });
  await f.send(1);
  for (const n of ['01','02','03']) f.feed('100101' + n);
  assert.equal(f.of('hidden_coalesced').length, 1);
  assert.equal(f.of('message').length, 0);
  f.dispatch({ type: 'visibility', hidden: false });
  assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['03']);
  assert.deepEqual(f.writes, [wsRequest, '100000abcd', '100300abcd']);
  assert.equal(f.of('app_drop').length, 2);
  assert.deepEqual(f.of('tx_ack').map(m => m.delivered), [true, true, false, false]);
});

test('WS graceful close drains ordered messages with one credit before disconnecting', async () => {
  for (const [close, kind, code] of [[{ code: 1000 }, 'remote_close', 0],
    [{ code: 4900, reason: 'AUTH:409' }, 'auth_rejected', 409]]) {
    const f = socketFixture();
    f.feed(wsOk);
    f.feed('10040001');
    f.feed('10040002');
    f.ws.onclose(close);
    assert.deepEqual(f.posted.map(m => m.type), ['connected', 'message', 'ws_closing']);
    await f.send(4);
    assert.deepEqual(f.of('tx_ack').map(m => m.delivered), [false]);
    f.dispatch({ type: 'rx_credit', count: 1 });
    f.expire();
    assert.deepEqual(f.of('message').map(m => [m.lane, hex(m.payload)]), [[4, '01'], [4, '02']]);
    assert.deepEqual(f.of('disconnected'), [{ type: 'disconnected', kind, code }]);
    assert.equal(f.posted.at(-1).type, 'disconnected');
  }
});

test('WS drain is bounded and faults or local disconnect terminate immediately', () => {
  for (const mode of ['timeout', 'fault', 'local']) {
    const f = socketFixture();
    f.feed(wsOk);
    f.feed(wsFrames[2]);
    f.feed(wsFrames[1]);
    f.ws.onclose({ code: mode === 'fault' ? 1006 : 1000 });
    if (mode === 'timeout') {
      assert.equal(f.delayMs, 5000);
      f.expire();
    }
    if (mode === 'local') f.dispatch({ type: 'disconnect', code: 7 });
    f.dispatch({ type: 'rx_credit', count: 1 });
    assert.equal(f.of('message').length, 1);
    assert.deepEqual(f.of('disconnected').map(m => m.kind),
      [{ timeout: 'remote_close', fault: 'transport_fault', local: 'local_close' }[mode]]);
  }
});

test('WS saturated sends hold credits until handed to the socket in rotating lane order', async () => {
  const f = socketFixture();
  f.feed(wsOk);
  const limit = 256 * 1024;
  f.ws.bufferedAmount = limit;
  await f.send(4);
  await f.send(3);
  assert.deepEqual(f.of('tx_ack'), []);
  f.tick();
  assert.deepEqual(f.writes, [wsRequest]);
  f.ws.bufferedAmount = 0;
  await f.send(0);
  await f.send(1);
  assert.deepEqual(f.of('app_drop'), []);
  assert.deepEqual(f.of('tx_ack'), []);
  const send = f.ws.send;
  f.ws.send = frame => { send(frame); f.ws.bufferedAmount += frame.length; };
  f.ws.bufferedAmount = limit - 1;
  f.tick();
  assert.deepEqual(f.writes, [wsRequest, wsFrames[2]]);
  assert.equal(f.of('tx_ack').length, 1);
  f.ws.bufferedAmount = 0;
  f.tick();
  assert.deepEqual(f.writes, [wsRequest, wsFrames[2], '100000abcd', wsFrames[1], wsFrames[0]]);
  assert.deepEqual(f.of('tx_ack').map(m => [m.lane, m.delivered]), [[4,true],[0,true],[3,true],[1,true]]);
  assert.ok(f.tick);
  f.ws.bufferedAmount = 0; f.tick();
  assert.equal(f.tick, undefined);
  f.ws.bufferedAmount = limit;
  await f.send(3);
  f.ws.onclose({ code: 1000 });
  assert.equal(f.tick, undefined);
  assert.equal(f.of('tx_ack').at(-1).delivered, false);
});

test('WS never confirms unsent frames on queue overflow, send failure or socket shutdown', async () => {
  for (const mode of ['overflow', 'error', 'closing']) {
    const f = socketFixture({ maxOutboundCommands: 2 });
    f.feed(wsOk);
    f.ws.bufferedAmount = 256 * 1024;
    await f.send(4);
    await f.send(3);
    assert.equal(f.of('tx_ack').length, 0);
    if (mode === 'overflow') {
      await f.send(4);
    } else {
      if (mode === 'closing') f.ws.readyState = 2;
      else f.ws.send = () => { throw new Error('send failed'); };
      f.ws.bufferedAmount = 0;
      f.tick();
    }
    assert.equal(f.tick, undefined);
    assert.deepEqual(f.writes, [wsRequest]);
    assert.equal(f.of('tx_ack').length, mode === 'overflow' ? 3 : 2);
    assert.ok(f.of('tx_ack').every(m => m.delivered === false));
    if (mode === 'closing') f.ws.onclose({ code: 1000 });
    assert.deepEqual(f.of('disconnected').map(m => m.code),
      [{ overflow: 22, error: 10, closing: 0 }[mode]]);
  }
});

test('WS hidden inputs wait for host consumption and stay FIFO across thaw', () => {
  const f = socketFixture();
  f.feed(wsOk);
  f.dispatch({ type: 'visibility', hidden: true });
  for (let i = 0; i < 5; ++i) f.feed('1000000' + i);
  f.feed('10010109');
  f.dispatch('fast_ack');
  assert.equal(f.of('message').length, 1);
  for (let i = 1; i <= 5; ++i) {
    if (i === 3) f.dispatch({ type: 'visibility', hidden: false });
    f.dispatch({ type: 'rx_credit', count: 1 });
    assert.equal(f.of('message').length, i + 1);
  }
  assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['00','01','02','03','04','09']);
});

test('WS input overflow requires resync', () => {
  const f = socketFixture();
  f.feed(wsOk);
  f.dispatch({ type: 'visibility', hidden: true });
  for (let i = 0; i < 6; ++i) f.feed('1000000' + i);
  assert.deepEqual(f.posted.at(-1), { type: 'disconnected', kind: 'transport_fault', code: 22 });
  assert.equal(f.of('app_drop').length, 0);
});

test('WS draining bytes and writable boundary both precede stall timeout', async () => {
  const f = socketFixture({ wsWriteStallTimeoutMs: 75 });
  f.feed(wsOk);
  f.ws.bufferedAmount = 1 << 20;
  await f.send(0);
  for (const ms of [75, 150, 225]) {
    f.setNow(ms);
    f.ws.bufferedAmount--;
    f.tick();
    assert.equal(f.of('disconnected').length, 0);
  }
  f.setNow(300);
  f.ws.bufferedAmount = 0;
  f.tick();
  assert.equal(f.of('tx_ack')[0].delivered, true);
});

test('WS absolute handshake deadline wins even when timer callback is delayed', () => {
  const lateOpen = socketFixture({ openAt: 100 });
  assert.deepEqual(lateOpen.posted, [{ type: 'disconnected', kind: 'timed_out', code: 0 }]);
  const f = socketFixture();
  f.setNow(101);
  f.feed(wsOk);
  assert.deepEqual(f.posted, [{ type: 'disconnected', kind: 'timed_out', code: 0 }]);
});

test('WS local close preserves code and self-terminates once on close or timeout', () => {
  for (const timeout of [true, false]) {
    const f = socketFixture();
    f.feed(wsOk);
    f.dispatch({ type: 'disconnect', code: 7 });
    assert.deepEqual(f.closes, [4007]);
    assert.equal(f.selfCloses, 0);
    assert.equal(f.delayMs, 250);
    if (timeout) f.expire();
    else f.ws.onclose({ code: 4007 });
    assert.equal(f.selfCloses, 1);
    f.ws.onclose({ code: 4007 });
    f.expire();
    assert.equal(f.selfCloses, 1);
    assert.deepEqual(f.of('disconnected'), [{ type: 'disconnected', kind: 'local_close', code: 7 }]);
  }
});

test('WS rejection, deadline and invalid wire messages terminate exactly once', () => {
  for (const frame of [wsReject, '035343']) {
    const f = socketFixture();
    f.feed(frame);
    f.ws.onclose({ code: 1000 });
    assert.deepEqual(f.posted, [{ type: 'disconnected', kind: 'auth_rejected', code: 21315 }]);
  }
  const stalled = socketFixture();
  stalled.expire();
  stalled.feed(wsOk);
  assert.deepEqual(stalled.posted, [{ type: 'disconnected', kind: 'timed_out', code: 0 }]);
  for (const frame of ['', '0300', '030001ff', wsReject + '61', wsOk + '00', wsOk.slice(0, -2),
    '0200020000000100000001', '0200010000000000000001', '0200010000000100000000', wsFrames[1]]) {
    const f = socketFixture();
    f.feed(frame);
    assert.equal(f.posted.at(-1).kind, 'transport_fault');
  }
  for (const frame of [null, '10', '100600', '100108', wsOk, '100000' + '00'.repeat(1025), '100200' + '00'.repeat(65537)]) {
    const f = socketFixture();
    f.feed(wsOk);
    if (frame === null) f.ws.onmessage({ data: 'text' });
    else f.feed(frame);
    assert.equal(f.posted.at(-1).kind, 'transport_fault');
  }
});

test('WT and WS post-connect AUTH reason preserves the full u16 and rejects malformed numbers', async () => {
  for (const [reason, auth] of [['AUTH:0', 0], ['AUTH:21315', 21315], ['AUTH:65535', 65535],
    ['AUTH:65536'], ['AUTH:-1'], ['AUTH:'], ['AUTH:12x'], ['AUTH:1.2'], ['AUTH: 1'], [undefined]]) {
    const wt = fixture(), ws = socketFixture();
    await wt.connected;
    ws.feed(wsOk);
    wt.resolveClosed({ closeCode: 900, reason });
    ws.ws.onclose({ code: 4900, reason });
    await settle();
    wt.advance(0);
    for (const f of [wt, ws]) {
      assert.deepEqual(f.of('disconnected'), [{ type: 'disconnected',
        kind: auth === undefined ? 'remote_close' : 'auth_rejected', code: auth ?? 900 }]);
    }
  }
});

test('WS RFC 6455 and application close mapping', () => {
  for (const [code, kind, expected, reason] of [[1000,'remote_close',0,'AUTH:1'], [4000,'remote_close',0],
    [4000,'auth_rejected',409,'AUTH:409'], [4001,'remote_close',1], [4999,'remote_close',999],
    [1002,'transport_fault',15], [1006,'transport_fault',1], [5000,'transport_fault',1,'AUTH:409']]) {
    const f = socketFixture();
    f.ws.onclose({ code, reason });
    assert.deepEqual(f.posted, [{ type: 'disconnected', kind, code: expected }]);
  }
  for (const [code, expected] of [[0,1000], [1,4001], [999,4999], [1000,1000]]) {
    const f = socketFixture({ url: 'https://example.test', transport: 'websocket' });
    f.feed(wsOk);
    f.dispatch({ type: 'disconnect', code });
    assert.deepEqual(f.closes, [expected]);
  }
});

test('WT ready failure is immediately distinct from handshake timeout', async () => {
  const f = fixture({ holdReady: true });
  f.failReady(new Error('certificate mismatch'));
  await f.connected;
  assert.deepEqual(f.of('disconnected').map(m => m.kind), ['transport_fault']);
});

test('thaw and visibility changes invalidate delayed pongs and retain at most 32 probes', async () => {
  const f = fixture();
  await f.connected;
  for (let i = 0; i < 33; ++i) { f.tick(); await settle(); }
  const pong = n => f.datagrams.feed('22' + n.toString(16).padStart(2, '0') + '00'.repeat(7));
  f.advance(10);
  pong(1); pong(2); await settle();
  f.advance(5000);
  pong(3);
  await settle();
  assert.deepEqual(f.of('rtt').map(m => m.rttUs), [10000]);
  f.tick();
  f.dispatch({type:'visibility', hidden:true});
  f.dispatch({type:'visibility', hidden:false});
  pong(34); await settle();
  f.tick(); f.advance(20); pong(35);
  await settle();
  assert.deepEqual(f.of('rtt').map(m => m.rttUs), [10000,20000]);
});

test('WS write deadline returns each queued credit before timeout', async () => {
  for (const timeout of [undefined, 75]) {
    const f = socketFixture({ wsWriteStallTimeoutMs: timeout });
    f.feed(wsOk);
    f.ws.bufferedAmount = 1 << 20;
    await f.send(4); await f.send(3);
    f.setNow((timeout ?? 5000) - 1); f.tick();
    assert.equal(f.of('tx_ack').length, 0);
    f.setNow(timeout ?? 5000); f.tick();
    assert.deepEqual(f.of('tx_ack').map(m => [m.lane,m.delivered]), [[4,false],[3,false]]);
    assert.equal(f.posted.at(-1).kind, 'timed_out');
    assert.equal(f.tick, undefined);
  }
});

test('WT datagram size shrink and rejected write each release a credit', async () => {
  const f = fixture(); await f.connected;
  const send = lane => f.dispatch({type:'send', lane, payload:bytes('abcd').buffer});
  f.datagrams.maxDatagramSize = 2;
  await send(0);
  f.datagrams.maxDatagramSize = 1200;
  f.datagrams.write = () => Promise.reject(new Error('stale MTU'));
  await send(0); await send(2);
  assert.equal(f.of('payload_limits_changed')[0].maxUnreliable, 1);
  assert.deepEqual(f.of('tx_ack').map(m => m.delivered), [false,false,true]);
  assert.equal(f.of('disconnected').length, 0);
});

test('WT suspended writes and WS backlog racing remote and local close terminate once', async () => {
  for (const [i, lane] of [0,3,4,5].entries()) {
    const f = fixture(); await f.connected;
    let finish;
    const io = [f.datagrams,f.streams[3],f.streams[0],f.streams[1]][i];
    io.write = () => new Promise((resolve,reject) => { finish = lane ? resolve : reject; });
    const send = f.dispatch({ type:'send',lane,payload:bytes('ab').buffer });
    await settle();
    f.dispatch({type:'disconnect',code:7});
    f.resolveClosed({closeCode:8}); finish(); await send; await settle();
    assert.equal(f.of('disconnected').length,1);
    assert.equal(f.of('tx_ack').length,0);
    assert.equal(f.selfCloses,1);
  }
  const f = socketFixture(); f.feed(wsOk); f.ws.bufferedAmount = 1 << 20;
  await f.send(4); const tick = f.tick;
  f.dispatch({type:'disconnect',code:7}); f.ws.onclose({code:4008}); tick();
  assert.deepEqual(f.posted.slice(1).map(m => m.type), ['tx_ack','disconnected']);
  assert.equal(f.selfCloses,1);
});

test('late stream creation after cancellation closes both halves without notifications', async () => {
  const f = fixture({ stall: 1 });
  await settle();
  assert.equal(f.opened, 2);
  f.dispatch({type: 'disconnect', code: 7});
  f.resumeOpen();
  f.resolveClosed({closeCode: 8});
  await f.connected;
  await settle();
  assert.ok(f.streams[1].cancelled && f.streams[1].aborted);
  assert.deepEqual(f.posted, [{type: 'disconnected', kind: 'local_close', code: 7}]);
  assert.equal(f.selfCloses, 1);
});


test('Fast budget expires behind real WT writer pressure and queued socket writes', async () => {
  const f = fixture(); await f.connected;
  let release;
  f.datagrams.write = () => new Promise(resolve => { release = resolve; });
  const send = () => f.dispatch({type:'send', lane:0, remainingMs:5, payload:bytes('aa').buffer});
  const first = send(); await settle();
  const second = send(); f.advance(6); release();
  await Promise.all([first, second]);
  assert.deepEqual(f.datagrams.writes, ['20aa']);
  assert.deepEqual(f.of('tx_ack').map(m => m.delivered).sort(), [false, true]);
  assert.deepEqual(f.of('app_drop'), [{type:'app_drop', count:1}]);
  const ws = socketFixture(); ws.feed(wsOk); ws.ws.bufferedAmount = 1 << 20;
  await ws.dispatch({type:'send', lane:0, remainingMs:5, payload:bytes('aa').buffer});
  ws.setNow(6); ws.ws.bufferedAmount = 0; ws.tick();
  assert.deepEqual(ws.writes, [wsRequest]);
  assert.deepEqual(ws.of('tx_ack'), [{type:'tx_ack',lane:0,bytes:1,delivered:false}]);
  assert.deepEqual(ws.of('app_drop'), [{type:'app_drop',count:1}]);
});

test('Latest coalesces only while hidden and respects time spent in IPC', async () => {
  const f = fixture(); await f.connected;
  f.dispatch({type:'visibility', hidden:true});
  f.datagrams.feed('2301'); f.datagrams.feed('2302'); await settle();
  f.dispatch({type:'visibility', hidden:false});
  assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['02']);
  assert.equal(f.of('hidden_coalesced').length, 1);
  await f.dispatch({type:'send', lane:0, remainingMs:10, postedAtMs:4500, payload:bytes('01').buffer});
  assert.deepEqual(f.datagrams.writes, []);
  assert.deepEqual(f.of('tx_ack'), [{type:'tx_ack',lane:0,bytes:1,delivered:false}]);
  assert.equal(f.of('app_drop').length, 1);
});

test('PING and PONG skip a saturated writer and Fast waits through negative pressure', async () => {
  const f = fixture();
  let release;
  const writer = f.datagrams.writable.getWriter();
  f.datagrams.writable.getWriter = () => writer;
  await f.connected;
  f.datagrams.write = () => new Promise(resolve => { release = resolve; });
  f.tick();
  await settle();
  assert.equal(writer.desiredSize, 0);
  f.tick();
  f.datagrams.feed('210100000000000000');
  await settle();
  assert.equal(writer.desiredSize, 0);
  // Model a PONG already queued by the time Fast checks the writer.
  const pong = writer.write(bytes('220100000000000000'));
  assert.equal(writer.desiredSize, -1);
  const fast = f.dispatch({ type:'send', lane:0, remainingMs:0.5, payload:bytes('aa').buffer });
  f.advance(0.501);
  f.datagrams.write = undefined;
  release();
  await Promise.all([pong, fast]);
  assert.deepEqual(f.datagrams.writes.map(x => x.slice(0, 2)), ['21', '22']);
  assert.deepEqual(f.of('tx_ack'), [{type:'tx_ack', lane:0, bytes:1, delivered:false}]);
});

for (const shrink of [false, true]) {
  test('Fast rechecks MTU and preserves fractional deadlines after ready, shrink=' + shrink, async () => {
    const f = fixture(); await f.connected;
    let release;
    f.datagrams.write = () => new Promise(resolve => { release = resolve; });
    const first = f.dispatch({type:'send', lane:0, payload:bytes('01').buffer});
    await settle();
    const next = f.dispatch({type:'send', lane:0, remainingMs:0.75, payload:bytes('abcd').buffer});
    f.advance(0.5);
    if (shrink) f.datagrams.maxDatagramSize = 2;
    f.datagrams.write = undefined;
    release();
    await Promise.all([first, next]);
    assert.deepEqual(f.datagrams.writes, shrink ? ['2001'] : ['2001', '20abcd']);
    assert.deepEqual(f.of('tx_ack').find(m => m.bytes === 2).delivered, !shrink);
    assert.equal(f.of('app_drop').length, Number(shrink));
    if (shrink) assert.equal(f.of('payload_limits_changed').at(-1).maxUnreliable, 1);
  });
}

test('a terminal datagram writer releases Fast credit without waiting for ready', async () => {
  const f = fixture();
  const writer = f.datagrams.writable.getWriter();
  f.datagrams.writable.getWriter = () => writer;
  await f.connected;
  await writer.abort();
  assert.equal(writer.desiredSize, null);
  await f.dispatch({type:'send', lane:0, payload:bytes('01').buffer});
  assert.deepEqual(f.datagrams.writes, []);
  assert.deepEqual(f.of('app_drop'), [{type:'app_drop', count:1}]);
  assert.deepEqual(f.of('tx_ack'), [{type:'tx_ack', lane:0, bytes:1, delivered:false}]);
});


test('WT uses the configured handshake timeout across stream setup', async () => {
  const f = fixture({ stall: 2, handshakeTimeoutMs: 37 });
  await settle();
  f.advance(36);
  assert.equal(f.closes, 0);
  f.advance(1);
  await f.connected;
  assert.deepEqual(f.posted, [{ type: 'disconnected', kind: 'timed_out', code: 0 }]);
});

test('injected wall time charges only IPC transit and keeps the inclusive deadline', async () => {
  const f = fixture({ wallOrigin: 12345 });
  await f.connected;
  f.advance(10);
  const send = postedAtMs => f.dispatch({ type: 'send', lane: 0, remainingMs: 2,
    postedAtMs, payload: bytes('01').buffer });
  await send(12353);
  await send(12352.999);
  assert.deepEqual(f.datagrams.writes, ['2001']);
  assert.deepEqual(f.of('tx_ack').map(m => m.delivered), [true, false]);
});

test('one Fast sender owns ready and write even when desiredSize stays one', async () => {
  const f = fixture();
  let wake, finish, waiters = 0;
  const ready = new Promise(resolve => { wake = resolve; });
  const writes = [];
  const writer = {
    desiredSize: 0,
    get ready() { waiters++; return ready; },
    write(data) {
      writes.push(hex(data));
      if (writes.length === 1) return new Promise(resolve => { finish = resolve; });
      return Promise.resolve();
    },
  };
  f.datagrams.writable.getWriter = () => writer;
  await f.connected;
  const send = data => f.dispatch({ type: 'send', lane: 0, payload: bytes(data).buffer });
  const first = send('aa'), second = send('bbbb');
  await settle();
  assert.equal(waiters, 1);
  writer.desiredSize = 1;
  wake();
  await settle();
  assert.deepEqual(writes, ['20aa']);
  assert.deepEqual(f.of('tx_ack'), []);
  finish();
  await Promise.all([first, second]);
  assert.deepEqual(writes, ['20aa', '20bbbb']);
  assert.deepEqual(f.of('tx_ack').map(m => m.bytes), [1, 2]);
});

test('reserved and non-integer lanes never produce a successful send', async () => {
  for (const lane of [6, 2 ** 32, -1, 0.5]) {
    const wt = fixture();
    await wt.connected;
    await wt.dispatch({ type: 'send', lane, payload: bytes('abcd').buffer });
    assert.equal(wt.of('disconnected').at(-1).kind, 'transport_fault');
    assert.deepEqual(wt.of('tx_ack'), []);
  }
});

test('All six lanes retain their identity on the fixed WT pool and WS fallback', async () => {
  const wt = fixture(); await wt.connected;
  const ws = socketFixture(); ws.feed(wsOk);
  const frames = ['20abcd', '23abcd', '0000000311abcd', data, data, data];
  for (const [lane, frame] of frames.entries()) {
    await wt.dispatch({ type: 'send', lane, payload: bytes('abcd').buffer });
    const io = lane < 2 ? wt.datagrams : lane < 4 ? wt.streams[lane] : lane === 4 ? wt.streams[0] : wt.streams[1];
    assert.equal(io.writes.at(-1), frame);
    io.feed(frame);
    await ws.send(lane);
    ws.feed(ws.writes.at(-1));
    await settle();
    wt.advance(0);
    for (const f of [wt, ws]) {
      const msg = f.of('message').at(-1);
      assert.deepEqual([msg.lane, hex(msg.payload)], [lane, 'abcd']);
      f.dispatch(f === wt && lane < 2 ? 'fast_ack' : { type: 'rx_credit', count: 1 });
    }
  }
  assert.equal(wt.opened, 4);
});


test('WT Fast wins the last credit, survives hidden state and reports hidden overflow once', async () => {
  const f = fixture(); await f.connected;
  for (let i = 0; i < 5; i++) f.datagrams.feed('230' + i);
  f.datagrams.feed('20aa'); await settle(); f.advance(0);
  assert.deepEqual(f.of('message').map(m => hex(m.payload)), ['aa']);
  const h = fixture(); await h.connected;
  h.dispatch({ type: 'visibility', hidden: true });
  for (let i = 0; i < 9; ++i) h.datagrams.feed('200' + i);
  await settle(); h.dispatch('fast_ack');
  assert.deepEqual(h.of('message').map(m => hex(m.payload)), ['00','01']);
  assert.equal(h.of('hidden_coalesced').length, 1);
  assert.equal(h.of('app_drop')[0].count, 4);
});

test('WT rejects enlarged limits and reserves slot zero for unordered', async () => {
  const pool3 = '000000080200010300010000';
  for (const response of [pool3, '000000080200010200010001']) {
    const f = fixture({ response }); await f.connected;
    assert.deepEqual(f.of('disconnected'), [{ type:'disconnected',kind:'transport_fault',code:6 }]);
  }
  const f = fixture({ response: pool3, bulkStreams: 3 }); await f.connected;
  for (const lane of [3,3,2,3]) await f.dispatch({type:'send', lane, payload:bytes('abcd').buffer});
  assert.deepEqual(f.streams.slice(2).map(s => s.writes.slice(1)), [['0000000311abcd'],[data,data],[data]]);
});

test('WT exchanges cumulative payload watermarks without losing u64 precision', async () => {
  const f = fixture(); await f.connected;
  f.datagrams.feed('24feffffffffffffff'); f.datagrams.feed('2001'); f.streams[1].feed(data);
  await settle(); f.tick(); await settle();
  assert.deepEqual(f.of('rx_bytes_ack'), [{type:'rx_bytes_ack',tsUs:0,bytes:0xfffffffffffffffen}]);
  assert.ok(f.datagrams.writes.includes('240300000000000000'));
});

test('WT and WS preserve server full across handshake and close', async () => {
  const response = '0000000b0301f746554c4c3a353033';
  const a = fixture({response}), b = fixture(), c = socketFixture(), d = socketFixture();
  await a.connected; await b.connected; b.resolveClosed({closeCode:503,reason:'FULL:503'});
  c.feed(response.slice(8)); d.feed(wsOk); d.ws.onclose({code:4503,reason:'FULL:503'}); await settle();
  for (const f of [a,b,c,d]) assert.deepEqual(f.of('disconnected'), [{type:'disconnected',kind:'server_full',code:503,marker:'FULL:503'}]);
});

test('WT replaces queued Latest, prioritizes Fast and expires both behind a stuck writer', async () => {
  const f = fixture(); let wake;
  const writes = [];
  const writer = { desiredSize:0, ready:new Promise(resolve => { wake = resolve; }), write(b) { writes.push(hex(b)); } };
  f.datagrams.writable.getWriter = () => writer; await f.connected;
  const send = (lane, b, remainingMs) => f.dispatch({type:'send', lane, remainingMs, payload:bytes(b).buffer});
  const pending = [send(1,'aa'),send(1,'bb'),send(0,'cc')];
  writer.desiredSize = 1; wake(); await Promise.all(pending);
  assert.deepEqual(writes,['20cc','23bb']);
  writer.desiredSize = 0; writer.ready = new Promise(() => {});
  const stalled = [send(1,'aa',5),send(0,'bb',4)]; f.advance(6); await Promise.all(stalled);
  assert.deepEqual(f.of('tx_ack').map(m=>m.delivered),[false,true,true,false,false]);
});

test('WT times out each reliable stream independently of other lane activity', async () => {
  for (const lane of [2,3,4,5]) {
    const f = fixture({writeStallTimeoutMs:50}); await f.connected;
    f.streams[lane % 4].write = () => new Promise(() => {});
    const pending = f.dispatch({type:'send',lane,payload:bytes('aa').buffer}); await settle();
    f.advance(49); assert.equal(f.closes,0); f.advance(1); await pending;
    assert.equal(f.of('disconnected')[0].kind,'timed_out');
  }
});

test('WS rotates interactive lanes ahead of queued bulk', async () => {
  const f = socketFixture(); f.feed(wsOk); f.ws.bufferedAmount = 1 << 20;
  for (const lane of [3,3,3,0,5,4,2]) await f.send(lane);
  f.ws.bufferedAmount = 0; f.tick();
  assert.deepEqual(f.of('tx_ack').map(m=>m.lane),[4,5,0,2,3,3,3]);
});


test('WT reliable progress extends the timer only for the stream that advanced', async () => {
  const f = fixture({writeStallTimeoutMs: 50}); await f.connected;
  let release;
  f.streams[3].write = () => new Promise(resolve => { release = resolve; });
  const send = () => f.dispatch({type:'send', lane:3, payload:bytes('ab').buffer});
  const first = send(), second = send(); await settle();
  f.advance(40); release(); await first; await settle();
  f.advance(49); assert.equal(f.closes,0);
  f.advance(1); await second;
  assert.equal(f.of('disconnected')[0].kind,'timed_out');
  assert.deepEqual(f.of('tx_ack').map(m => m.delivered), [true]);
});

test('WT handshake FIN/reset allow a delayed application close to win', async () => {
  for (const action of ['end', 'reset']) {
    for (const [info, kind, code] of [[{ closeCode: 503, reason: 'FULL:503' },'server_full',503], [{ reason: 'AUTH:403' },'auth_rejected',403]]) {
      const f = fixture({ response: null });
      await settle(); f.streams[0][action](); await settle(); f.advance(24);
      assert.equal(f.closes, 0);
      f.resolveClosed(info); await settle(); f.advance(1);
      assert.deepEqual(f.of('disconnected'), [terminal(kind, code)]);
    }
    const f = fixture({ response: null }); await settle(); f.streams[0][action]();
    await settle(); f.advance(25); assert.equal(f.closes, 1);
  }
});

test('sibling FIN waits for Ordered credit and the delayed AUTH reason', async () => {
  for (const grant of [true,false]) {
    const f = fixture(); await f.connected;
    f.streams[0].feed(data + data + reject(0)); await settle();
    f.streams[1].end(); await settle(); f.advance(75);
    assert.equal(f.closes, 0); assert.equal(f.of('message').length,1);
    if (grant) {
      f.dispatch({type:'rx_credit', count:1}); await settle();
      assert.equal(f.of('message').length,2); assert.equal(f.closes,1);
    }
    f.resolveClosed({reason:'AUTH:403'}); await settle(); f.advance(5000);
    assert.deepEqual(f.of('disconnected'), [{type:'disconnected',kind:'auth_rejected',code:403}]);
  }
});

test('WS closes TX immediately and retains the parsed reason on drain timeout', async () => {
  for (const [wire, reason, kind, code] of [[1000,'','remote_close',0],[4999,'','remote_close',999],
    [4403,'AUTH:403','auth_rejected',403],[4409,'AUTH:409','auth_rejected',409],
    [4503,'AUTH:503','auth_rejected',503],[4503,'FULL:503','server_full',503]]) {
    const f = socketFixture(); f.feed(wsOk); f.feed(wsFrames[2]); f.feed(wsFrames[2]);
    f.ws.onclose({code:wire, reason}); assert.equal(f.posted.at(-1).type,'ws_closing');
    await f.send(4); assert.equal(f.posted.at(-1).delivered,false);
    f.expire(); f.dispatch({type:'rx_credit',count:1});
    assert.deepEqual(f.of('disconnected'), [terminal(kind, code)]);
    assert.equal(f.of('message').length,1);
  }
});

test('WT active datagram stall aborts and returns exactly one credit', async () => {
  const f = fixture({writeStallTimeoutMs:50}); let finish, aborts = 0;
  f.datagrams.writable.getWriter = () => ({ desiredSize:1, abort(){ aborts++; },
    write: () => new Promise(resolve => { finish = resolve; }) });
  await f.connected;
  const pending = f.dispatch({type:'send',lane:0,payload:bytes('aa').buffer});
  f.advance(49); assert.equal(f.closes,0); f.advance(1); await pending;
  finish(); await settle(); f.advance(1000);
  assert.equal(aborts,1);
  assert.deepEqual(f.of('tx_ack'), [{type:'tx_ack',lane:0,bytes:1,delivered:false}]);
  assert.deepEqual(f.of('disconnected'), [{type:'disconnected',kind:'timed_out',code:0}]);
});

test('WT bounds hidden feedback and preserves the latest arrival time', async () => {
  const f = fixture(); await f.connected; f.dispatch({type:'visibility',hidden:true});
  for (let n=0; n<256; n++) {
    f.advance(1); f.datagrams.feed('24'+n.toString(16).padStart(2,'0')+'00'.repeat(7)); await settle();
  }
  assert.deepEqual(f.of('rx_bytes_ack'), [{type:'rx_bytes_ack',bytes:0n,tsUs:1000}]);
  f.advance(5000); f.dispatch('feedback_ack'); f.dispatch('feedback_ack');
  assert.deepEqual(f.of('rx_bytes_ack').slice(1), [{type:'rx_bytes_ack',bytes:255n,tsUs:256000}]);
});

test('WT and WS require exact full status and bounded negotiated limits', async () => {
  for (const [code,reason,kind] of [[403,'FULL:503','auth_rejected'],[403,'FULL:maintenance','auth_rejected'],
    [503,'AUTH:503','auth_rejected'],[503,'\uFEFFFULL:503','auth_rejected'],[503,'FULL:503','server_full']]) {
    const frame = '03'+code.toString(16).padStart(4,'0')+hex(Buffer.from(reason));
    const f = fixture({response:(frame.length/2).toString(16).padStart(8,'0')+frame}); await f.connected;
    const ws = socketFixture(); ws.feed(frame);
    for (const x of [f,ws]) assert.deepEqual(x.of('disconnected'), [terminal(kind, code)]);
  }
  for (const frame of [oversizedWsOk, '02000100010000000004b1']) {
    const f = socketFixture(); f.feed(frame); assert.equal(f.posted[0].kind,'transport_fault');
  }
  const wt = fixture({response:'000000080200010200010001'}); await wt.connected;
  assert.equal(wt.posted[0].kind,'transport_fault');
  const ws = socketFixture(); ws.ws.onclose({code:4503,reason:'FULL:maintenance'});
  assert.equal(ws.posted[0].kind,'remote_close');
});

test('WT Gameplay gets the next returned credit ahead of saturated Bulk', async () => {
  const f = fixture(); await f.connected;
  for (const stream of f.streams.slice(2)) stream.feed(data.repeat(4));
  await settle(); f.streams[1].feed(data); await settle();
  f.dispatch({type:'rx_credit',count:1}); await settle();
  assert.deepEqual(f.of('message').map(m=>m.lane), [3,5]);
});

test('WS Latest replaces in place, rotates and checks expiry at write time', async () => {
  for (const expired of [true,false]) {
    const f = socketFixture(); f.feed(wsOk); f.ws.bufferedAmount = 1<<20;
    for (const lane of [3,3,1,4,5,2,0]) await f.send(lane);
    await f.dispatch({type:'send',lane:1,payload:bytes('fa').buffer,remainingMs:10});
    assert.deepEqual(f.of('tx_ack').map(m=>m.delivered),[false]);
    f.setNow(expired ? 11 : 10); f.ws.bufferedAmount = 0; f.tick();
    assert.deepEqual(f.of('tx_ack').map(m=>m.lane), [1,4,5,0,2,3,1,3]);
    assert.equal(f.writes.includes('100101fa'), !expired);
    assert.equal(f.of('tx_ack').at(-2).delivered,!expired);
  }
});

test('WS final browser-buffered write still has a progress deadline', async () => {
  const f = socketFixture({wsWriteStallTimeoutMs:50}); f.feed(wsOk);
  f.ws.send = () => { f.ws.bufferedAmount = 20; }; await f.send(4);
  f.setNow(49); f.tick(); assert.equal(f.closes.length,0);
  f.setNow(50); f.tick(); assert.equal(f.posted.at(-1).kind,'timed_out'); assert.equal(f.tick,undefined);
});

test('delayed WT close code supersedes a sibling FIN even if Ordered stays blocked', async () => {
  const f = fixture(); await f.connected;
  f.streams[0].feed(data + data); await settle(); f.streams[2].end(); await settle();
  f.advance(30); f.resolveClosed({closeCode:17}); await settle();
  assert.equal(f.closes,0); f.advance(5000);
  assert.deepEqual(f.of('disconnected'),[terminal('remote_close',17)]);
});

test('WT and WS close events require matching 503/4503 code alongside FULL:503 marker', async () => {
  for (const [info, expected] of [
    [{ closeCode: 403, reason: 'FULL:503' }, terminal('remote_close', 403)],
    [{ closeCode: 0, reason: 'FULL:503' }, terminal('remote_close', 0)],
    [{ reason: 'FULL:503' }, terminal('remote_close', 0)],
    [{ closeCode: 503, reason: 'FULL:503' }, terminal('server_full', 503)],
  ]) {
    const f = fixture(); await f.connected;
    f.resolveClosed(info); await settle();
    assert.deepEqual(f.of('disconnected'), [expected]);
  }
  for (const [code, expected] of [
    [4403, terminal('remote_close', 403)],
    [1000, terminal('remote_close', 0)],
    [1006, terminal('transport_fault', 1)],
    [4503, terminal('server_full', 503)],
  ]) {
    const ws = socketFixture(); ws.feed(wsOk);
    ws.ws.onclose({ code, reason: 'FULL:503' });
    assert.deepEqual(ws.of('disconnected'), [expected]);
  }
});

test('WS zero backpressure drops Latest cleanly without timing out idle session', async () => {
  const f = socketFixture({ wsBackpressureBytes: 0, wsWriteStallTimeoutMs: 50 });
  f.feed(wsOk);
  await f.send(1);
  assert.deepEqual(f.of('tx_ack'), [{ type: 'tx_ack', lane: 1, bytes: 2, delivered: false }]);
  assert.equal(f.of('app_drop').length, 1);
  assert.equal(f.tick, undefined);
  f.setNow(1000);
  assert.deepEqual(f.of('disconnected'), []);
  await f.send(4);
  assert.equal(f.of('tx_ack').at(-1).delivered, true);
});

test('WT writeStallTimeoutMs bounds datagramWriter.ready wait and clears on item expiry', async () => {
  // 1. Deadline-free Fast waiting on never-resolving ready times out at 50ms with one tx_ack.
  const f = fixture({ writeStallTimeoutMs: 50 });
  const writer1 = { desiredSize: 0, ready: new Promise(() => {}), write() {}, abort() {} };
  f.datagrams.writable.getWriter = () => writer1;
  await f.connected;
  f.dispatch({ type: 'send', lane: 0, payload: bytes('aa').buffer });
  await settle();
  f.advance(49); assert.deepEqual(f.of('disconnected'), []);
  f.advance(1); await settle();
  assert.deepEqual(f.of('tx_ack'), [{ type: 'tx_ack', lane: 0, bytes: 1, delivered: false }]);
  assert.deepEqual(f.of('disconnected'), [terminal('timed_out', 0)]);

  // 2. Expiring the only queued Fast cancels the ready wait so no spurious stall timeout fires.
  const f2 = fixture({ writeStallTimeoutMs: 50 });
  const writer2 = { desiredSize: 0, ready: new Promise(() => {}), write() {}, abort() {} };
  f2.datagrams.writable.getWriter = () => writer2;
  await f2.connected;
  f2.dispatch({ type: 'send', lane: 0, payload: bytes('bb').buffer, remainingMs: 5 });
  await settle();
  f2.advance(6); await settle();
  assert.deepEqual(f2.of('tx_ack'), [{ type: 'tx_ack', lane: 0, bytes: 1, delivered: false }]);
  f2.advance(200); await settle();
  assert.deepEqual(f2.of('disconnected'), []);
});

test('WT sibling FIN waits 300ms for delayed APPLICATION_CLOSE even when Ordered is idle', async () => {
  const f = fixture(); await f.connected;
  f.streams[2].end(); await settle();
  f.advance(120);
  assert.deepEqual(f.of('disconnected'), []);
  f.resolveClosed({ closeCode: 403, reason: 'AUTH:403' }); await settle();
  assert.deepEqual(f.of('disconnected'), [terminal('auth_rejected', 403)]);
});

test('WT and WS report protocol mismatch code 426 on unsupported wire versions', async () => {
  const wtBadVer = '000000080200020200010000';
  const f = fixture({ response: wtBadVer });
  await f.connected;
  assert.deepEqual(f.of('disconnected'), [terminal('transport_fault', 426)]);

  const wsBadVer = '0200020001000000000400';
  const ws = socketFixture();
  ws.feed(wsBadVer);
  assert.deepEqual(ws.of('disconnected'), [terminal('transport_fault', 426)]);
});
