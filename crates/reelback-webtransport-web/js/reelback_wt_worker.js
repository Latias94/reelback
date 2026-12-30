// Reelback Dedicated Web Worker for WebTransport and WebSocket fallback (ADR-0003).
//
// Zero-COOP/COEP design:
// - Uses Transferable ArrayBuffer postMessage (no shared-memory cross-origin isolation needed).
// - Always forces `{ allowPooling: false }` on `new WebTransport(url, opts)`.
// - Opens a single Lane 4 ordered stream (`0x01`) plus a fixed `2..=4` pool of long-lived
//   Lane 3 bulk streams (`0x02..=0x05`) ONCE per connection, avoiding Safari 26.4 WebKit #317084
//   16 MiB dynamic-stream stalls.
// - Wire format is byte-for-byte identical to `reelback-webtransport-native`, including symmetric
//   `max_reliable_message` negotiation.
// - O(N) chunk-queued StreamFrameReader, credit-based reliable RX backpressure, explicit zero-MTU
//   propagation, and background-tab keepalive pings + inbound LANE_LATEST coalescing.

"use strict";

const WT_PROTOCOL_VERSION = 1;
const WS_PROTOCOL_VERSION = 1;
const MIN_BULK_STREAMS = 2;
const MAX_BULK_STREAMS = 4;
const MAX_AUTH_PAYLOAD_BYTES = 16 * 1024;

const STREAM_ROLE_ORDERED = 0x01;
const STREAM_ROLE_BULK_BASE = 0x02;
const STREAM_ROLE_GAMEPLAY = 0x06;

const FRAME_TAG_HANDSHAKE_REQ = 0x01;
const FRAME_TAG_HANDSHAKE_OK = 0x02;
const FRAME_TAG_HANDSHAKE_REJECT = 0x03;
const MAX_REJECT_BYTES = 2 + 256;
const SERVER_FULL_CODE = 503;
const SERVER_FULL_MARKER = "FULL:503";
const FRAME_TAG_DATA = 0x10;

const DATAGRAM_TAG_DATA = 0x20;
const DATAGRAM_TAG_PING = 0x21;
const DATAGRAM_TAG_PONG = 0x22;
const DATAGRAM_TAG_RECEIVED_BYTES = 0x24;

const LANE_FAST = 0;
const LANE_LATEST = 1;
const LANE_UNORDERED = 2;
const LANE_BULK = 3;
const LANE_ORDERED = 4;
const LANE_GAMEPLAY = 5;
const FRAME_TAG_UNORDERED = 0x11;
const DATAGRAM_TAG_LATEST = 0x23;
const unreliable = lane => lane === LANE_FAST || lane === LANE_LATEST;

function authCloseCode(reason) {
  if (typeof reason !== "string" || !/^AUTH:[0-9]+$/.test(reason)) return null;
  const code = Number(reason.slice(5));
  return code <= 0xffff ? code : null;
}

function clampBulkStreams(n) {
  const u = n >>> 0;
  if (u < MIN_BULK_STREAMS) return MIN_BULK_STREAMS;
  if (u > MAX_BULK_STREAMS) return MAX_BULK_STREAMS;
  return u;
}

function encodeStreamFrame(tag, bodyBytes, maxBody) {
  if (bodyBytes.byteLength > maxBody) {
    throw new Error("frame exceeded max_reliable_message");
  }
  const frameLen = 1 + bodyBytes.byteLength;
  const out = new Uint8Array(4 + frameLen);
  const view = new DataView(out.buffer);
  view.setUint32(0, frameLen, false);
  out[4] = tag;
  out.set(bodyBytes, 5);
  return out;
}

function encodeHandshakeRequest(bulkStreams, maxReliableMsg, authBytes) {
  if (maxReliableMsg === 0 || authBytes.byteLength > MAX_AUTH_PAYLOAD_BYTES) {
    throw new Error("invalid handshake request parameters");
  }
  const clamped = clampBulkStreams(bulkStreams);
  const body = new Uint8Array(7 + authBytes.byteLength);
  const view = new DataView(body.buffer);
  view.setUint16(0, WT_PROTOCOL_VERSION, false);
  body[2] = clamped;
  view.setUint32(3, maxReliableMsg >>> 0, false);
  body.set(authBytes, 7);
  return encodeStreamFrame(FRAME_TAG_HANDSHAKE_REQ, body, 7 + MAX_AUTH_PAYLOAD_BYTES);
}

function encodeDatagramData(lane, payloadBytes) {
  const out = new Uint8Array(1 + payloadBytes.byteLength);
  out[0] = lane === LANE_LATEST ? DATAGRAM_TAG_LATEST : DATAGRAM_TAG_DATA;
  out.set(payloadBytes, 1);
  return out;
}

function encodeKeepaliveDatagram(tag, seqBigInt) {
  const out = new Uint8Array(9);
  out[0] = tag;
  const view = new DataView(out.buffer);
  view.setBigUint64(1, seqBigInt, true);
  return out;
}

// O(N) chunk-queued reader: avoids quadratic Uint8Array realloc/copy on large bulk transfers.
class StreamFrameReader {
  constructor(readable) {
    this.reader = readable.getReader();
    this.chunks = [];
    this.headIdx = 0;
    this.headOffset = 0;
    this.availableBytes = 0;
  }

  async ensure(needed) {
    while (this.availableBytes < needed) {
      const { value, done } = await this.reader.read();
      if (done || !value) {
        return false;
      }
      if (value.byteLength > 0) {
        this.chunks.push(value);
        this.availableBytes += value.byteLength;
      }
    }
    return true;
  }

  async readExact(n) {
    if (n === 0) {
      return new Uint8Array(0);
    }
    if (!(await this.ensure(n))) {
      return null;
    }
    const out = new Uint8Array(n);
    let written = 0;
    while (written < n) {
      const chunk = this.chunks[this.headIdx];
      const availInChunk = chunk.byteLength - this.headOffset;
      const take = Math.min(n - written, availInChunk);
      out.set(chunk.subarray(this.headOffset, this.headOffset + take), written);
      written += take;
      this.headOffset += take;
      this.availableBytes -= take;
      if (this.headOffset === chunk.byteLength) {
        this.chunks[this.headIdx] = null;
        this.headIdx += 1;
        this.headOffset = 0;
      }
    }
    if (this.headIdx >= this.chunks.length) {
      this.chunks = [];
      this.headIdx = 0;
      this.headOffset = 0;
    } else if (this.headIdx > 64 && this.headIdx * 2 >= this.chunks.length) {
      this.chunks = this.chunks.slice(this.headIdx);
      this.headIdx = 0;
    }
    return out;
  }

  async readFrame(maxPayload) {
    const hdr = await this.readExact(4);
    if (!hdr) {
      return null;
    }
    const frameLen = new DataView(hdr.buffer, hdr.byteOffset, 4).getUint32(0, false);
    if (frameLen === 0 || frameLen - 1 > maxPayload) {
      throw new Error("invalid frame length");
    }
    const tagBuf = await this.readExact(1);
    if (!tagBuf) {
      return null;
    }
    const tag = tagBuf[0];
    const body = await this.readExact(frameLen - 1);
    if (!body) {
      return null;
    }
    return { tag, body };
  }
}

function createWorkerRuntime({
  postMessage,
  closeSelf = () => typeof self !== "undefined" && typeof self.close === "function" && self.close(),
  createWebTransport = (url, options) => new WebTransport(url, options),
  createWebSocket = (url) => new WebSocket(url),
  nowMs = () => performance.now(),
  wallNowMs = () => performance.timeOrigin + performance.now(),
  setTimeout = globalThis.setTimeout.bind(globalThis),
  clearTimeout = globalThis.clearTimeout.bind(globalThis),
  setInterval = globalThis.setInterval.bind(globalThis),
  clearInterval = globalThis.clearInterval.bind(globalThis),
}) {
  let session;
  let handshakeTimer = null;
  let closeTimer = null;
  let workerStopped = false;
  const pendingFastInputs = [];
  const pendingLatest = [];
  let latestTimer = null;
  let fastPressureDrops = 0;
  let closed = false;
  let hidden = false;
  let hiddenLatestDatagram = null;
  let hiddenCoalescedNotified = false;
  let maxReliable = 256 * 1024;
  let lastMaxUnreliable = 1199;
  let preferredBulkChunk = 16 * 1024;
  let rxCreditLimit = 256;
  let rxInFlight = 0;

  // Aggregate overflow until a credit returns so a stalled port stays bounded.
  function reportFastDrops() {
    if (fastPressureDrops) postMessage({ type: "app_drop", count: fastPressureDrops });
    fastPressureDrops = 0;
  }

  function reportHiddenLoss() {
    if (hiddenCoalescedNotified) return;
    hiddenCoalescedNotified = true;
    postMessage({ type: "hidden_coalesced" });
  }

  function receiveFast(item, drainFast, batchLatest = false) {
    if (hidden && item.lane === LANE_LATEST) {
      if (hiddenLatestDatagram) reportHiddenLoss();
      hiddenLatestDatagram = item;
      return true;
    }
    if (pendingFastInputs.length + pendingLatest.length >= rxCreditLimit * 4) {
      fastPressureDrops++;
      if (!pendingLatest.length) {
        if (hidden) reportHiddenLoss();
        return false;
      }
      pendingLatest.shift();
    }
    if (item.lane === LANE_FAST) {
      pendingFastInputs.push(item);
      drainFast();
    } else {
      pendingLatest.push(item);
      // Let inputs from this datagram burst claim even the last free port credit.
      if (!batchLatest) drainFast();
      else if (latestTimer === null) latestTimer = setTimeout(() => {
        latestTimer = null;
        if (!closed) drainFast();
      }, 0);
    }
    return true;
  }

  function updateVisibility(next, drainFast) {
    hidden = next;
    if (hidden) {
      for (const item of pendingLatest.splice(0)) receiveFast(item, drainFast);
    } else {
      if (hiddenLatestDatagram !== null) {
        if (!receiveFast(hiddenLatestDatagram, drainFast)) reportHiddenLoss();
        hiddenLatestDatagram = null;
      }
      hiddenCoalescedNotified = false;
    }
    drainFast();
  }

  function closeWorker() {
    if (workerStopped) return;
    workerStopped = true;
    if (closeTimer !== null) clearTimeout(closeTimer);
    closeSelf();
  }

  function deferClose(kind, code, delay, marker) {
    if (closed || closeTimer !== null) return;
    closeTimer = setTimeout(() => cleanupAndNotify(kind, code, marker), delay);
  }

  function cleanupAndNotify(kind, code, marker) {
    if (closed) return;
    closed = true;
    if (closeTimer !== null) clearTimeout(closeTimer);
    closeTimer = null;
    if (kind === "local_close") {
      // Drop leaves the Worker alive to flush the application close code.
      closeTimer = setTimeout(closeWorker, 250);
    }
    if (handshakeTimer !== null) clearTimeout(handshakeTimer);
    handshakeTimer = null;
    if (latestTimer !== null) clearTimeout(latestTimer);
    pendingFastInputs.length = pendingLatest.length = 0;
    reportFastDrops();
    hiddenLatestDatagram = null;
    session?.close(kind, code);
    const terminal = { type: "disconnected", kind, code: (code >>> 0) & 0xffff };
    // Forward only the canonical marker for independent validation at the Wasm boundary.
    if (kind === "server_full") terminal.marker = marker;
    postMessage(terminal);
  }

  function handleRejection(body, faultCode) {
    if (body.byteLength < 2 || body.byteLength > MAX_REJECT_BYTES) {
      return cleanupAndNotify("transport_fault", faultCode);
    }
    let reason;
    try {
      reason = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body.subarray(2));
    } catch (_) {
      return cleanupAndNotify("transport_fault", faultCode);
    }
    const code = new DataView(body.buffer, body.byteOffset, 2).getUint16(0, false);
    const full = code === SERVER_FULL_CODE && reason === SERVER_FULL_MARKER;
    cleanupAndNotify(full ? "server_full" : "auth_rejected", code, reason);
  }

  function createWtSession() {
    const readers = new Set();
    const writers = new Set();
    let finishHandshake;
    let fastInFlight = 0;
    let mtuInFlight = false;
    let reportedMtu = null;
    let transport = null;
    let orderedWriter = null;
    let gameplayWriter = null;
    let bulkWriters = [];
    let datagramWriter = null;
    let keepaliveTimer = null;
    let bulkRrCursor = 0;
    let pingSeq = 1n;
    let rxBytes = 0n;
    let writeStallTimeoutMs;
    const writeProgress = new Map();
    const pendingPings = new Map();
    // Reserve only after decoding one frame. Idle streams consume no credits.
    // In-flight includes slots transferred to waiters before their microtasks resume.
    let rxCreditWaiters = [];
    let lastGranted = LANE_BULK;
    const rxOrder = [LANE_ORDERED, LANE_GAMEPLAY, LANE_UNORDERED, LANE_BULK];
    let orderedBlocked = false;
    let orderedReader;
    let transportClose;
    let connectedAt;
    let feedbackBusy = false;
    let feedbackPending;

    function publishFeedback(sample) {
      if (feedbackBusy) {
        feedbackPending = sample;
        return;
      }
      feedbackBusy = true;
      postMessage(sample);
    }

    // A sibling FIN can race the Ordered reader while it is parked on host credit, or arrive ahead
    // of a server's rejection flush + APPLICATION_CLOSE (align initial grace with Native 300ms).
    const STREAM_CLOSE_GRACE_MS = 300;
    function streamClosed(kind, code) {
      if (closed || closeTimer !== null) return;
      const deadline = nowMs() + 5000;
      function check() {
        if ((orderedBlocked || orderedReader?.availableBytes) && nowMs() < deadline) {
          closeTimer = setTimeout(check, Math.min(25, deadline - nowMs()));
        } else if (transportClose) {
          cleanupAndNotify(transportClose.kind, transportClose.code, transportClose.marker);
        } else cleanupAndNotify(kind, code);
      }
      closeTimer = setTimeout(check, STREAM_CLOSE_GRACE_MS);
    }

    function transportEnded(kind, code, marker) {
      if (orderedBlocked || orderedReader?.availableBytes) {
        transportClose = { kind, code, marker };
        return streamClosed(kind, code);
      }
      cleanupAndNotify(kind, code, marker);
    }

    function reserveRxSlot(lane) {
      if (closed) {
        return Promise.resolve(false);
      }
      if (rxInFlight < rxCreditLimit) {
        rxInFlight += 1;
        lastGranted = lane;
        return Promise.resolve(true);
      }
      return new Promise((resolve) => {
        rxCreditWaiters.push({ lane, resolve });
      });
    }

    function grantStreamCredits(count) {
      const n = count >>> 0;
      if (closed || n === 0) return;
      rxInFlight = Math.max(0, rxInFlight - n);
      while (rxInFlight < rxCreditLimit && rxCreditWaiters.length) {
        // Transfer ownership synchronously, before a resumed reader can run.
        rxInFlight += 1;
        for (let i = 1; i <= rxOrder.length; i++) {
          const lane = rxOrder[(rxOrder.indexOf(lastGranted) + i) % rxOrder.length];
          const index = rxCreditWaiters.findIndex(w => w.lane === lane);
          if (index < 0) continue;
          lastGranted = lane;
          rxCreditWaiters.splice(index, 1)[0].resolve(true);
          break;
        }
      }
    }

    function releaseAllRxWaiters() {
      const waiters = rxCreditWaiters;
      rxCreditWaiters = [];
      for (const { resolve: wake } of waiters) {
        wake(false);
      }
    }

    // Distinguishes unavailable API (`null`) from explicit zero datagram capacity (`0`).
    function readMaxUnreliableFromTransport(t) {
      if (!t || !t.datagrams || typeof t.datagrams.maxDatagramSize !== "number") {
        return null;
      }
      const raw = t.datagrams.maxDatagramSize;
      if (!Number.isFinite(raw) || raw <= 1) {
        return 0;
      }
      return (raw >>> 0) - 1;
    }

    function syncMaxDatagramSize() {
      if (closed || !transport) return;
      const current = readMaxUnreliableFromTransport(transport);
      if (current !== null && current !== lastMaxUnreliable) {
        lastMaxUnreliable = current;
        publishMtu();
      }
    }

    function publishMtu() {
      if (closed || mtuInFlight || reportedMtu === lastMaxUnreliable) return;
      mtuInFlight = true;
      reportedMtu = lastMaxUnreliable;
      postMessage({ type: "payload_limits_changed", maxUnreliable: reportedMtu });
    }

    // Bound the browser message port even while the main thread is suspended.
    function forwardFast({ lane, payload }) {
      fastInFlight += 1;
      postMessage({ type: "message", lane, payload: payload.buffer }, [payload.buffer]);
    }

    function drainFast() {
      while (fastInFlight < rxCreditLimit && (pendingFastInputs.length || pendingLatest.length)) {
        forwardFast(pendingFastInputs.shift() ?? pendingLatest.shift());
      }
    }

    function stopStream(stream, method) {
      try { Promise.resolve(stream[method]()).catch(() => {}); } catch (_) { /* already closed */ }
    }

    async function openStream(t) {
      const stream = await t.createBidirectionalStream();
      if (closed) {
        stopStream(stream.readable, "cancel");
        stopStream(stream.writable, "abort");
        return null;
      }
      const writer = stream.writable.getWriter();
      writers.add(writer);
      const reader = new StreamFrameReader(stream.readable);
      readers.add(reader.reader);
      return { reader, writer };
    }

    async function pumpStreamReads(reader, lane) {
      const limit = lane === LANE_ORDERED ? Math.max(maxReliable, MAX_REJECT_BYTES) : maxReliable;
      try {
        while (!closed) {
          const frame = await reader.readFrame(limit);
          if (closed) return;
          // A FIN or reset can precede the session's more specific closed notification.
          if (!frame) return streamClosed("remote_close", 0);
          if (lane === LANE_ORDERED && frame.tag === FRAME_TAG_HANDSHAKE_REJECT) {
            return handleRejection(frame.body, 11);
          }
          const semantic = frame.tag === FRAME_TAG_DATA ? lane :
            lane === LANE_BULK && frame.tag === FRAME_TAG_UNORDERED ? LANE_UNORDERED : null;
          if (semantic === null || frame.body.byteLength > maxReliable) {
            cleanupAndNotify("transport_fault", 11);
            return;
          }
          if (lane === LANE_ORDERED) orderedBlocked = true;
          const granted = await reserveRxSlot(semantic);
          if (lane === LANE_ORDERED) orderedBlocked = false;
          if (!granted || closed) return;
          rxBytes += BigInt(frame.body.byteLength);
          // `frame.body` already owns an exact-sized ArrayBuffer; transfer directly (zero extra copy!).
          postMessage(
            { type: "message", lane: semantic, payload: frame.body.buffer },
            [frame.body.buffer]
          );
        }
      } catch (_) {
        streamClosed("transport_fault", 12);
      } finally {
        if (lane === LANE_ORDERED) orderedReader = null;
      }
    }

    async function pumpDatagramReads(readable) {
      const reader = readable.getReader();
      readers.add(reader);
      try {
        while (!closed) {
          const { value, done } = await reader.read();
          if (done || !value || closed) {
            return;
          }
          syncMaxDatagramSize();
          if (value.byteLength === 0) continue;
          const tag = value[0];
          if (tag === DATAGRAM_TAG_DATA || tag === DATAGRAM_TAG_LATEST) {
            const payload = new Uint8Array(value.byteLength - 1);
            payload.set(value.subarray(1));
            const size = BigInt(payload.byteLength);
            if (receiveFast({ lane: tag === DATAGRAM_TAG_DATA ? LANE_FAST : LANE_LATEST, payload }, drainFast, true)) {
              rxBytes += size;
            }
          } else if (tag === DATAGRAM_TAG_PING && value.byteLength === 9) {
            const view = new DataView(value.buffer, value.byteOffset, 9);
            const seq = view.getBigUint64(1, true);
            if (!fastTail && datagramWriter && datagramWriter.desiredSize > 0) {
              writeWithProgress(datagramWriter, encodeKeepaliveDatagram(DATAGRAM_TAG_PONG, seq))
                .catch(() => {});
            }
          } else if (tag === DATAGRAM_TAG_PONG && value.byteLength === 9) {
            const view = new DataView(value.buffer, value.byteOffset, 9);
            const seq = view.getBigUint64(1, true);
            const sentMs = pendingPings.get(seq);
            if (sentMs !== undefined) {
              pendingPings.delete(seq);
              const rttUs = Math.max(0, Math.round((nowMs() - sentMs) * 1000));
              if (!hidden && rttUs < 5000000) postMessage({ type: "rtt", rttUs });
            }
          } else if (tag === DATAGRAM_TAG_RECEIVED_BYTES && value.byteLength === 9) {
            const bytes = new DataView(value.buffer, value.byteOffset, 9).getBigUint64(1, true);
            publishFeedback({ type: "rx_bytes_ack", bytes, tsUs: Math.round((nowMs() - connectedAt) * 1000) });
          }
        }
      } catch (_) {
        streamClosed("transport_fault", 13);
      }
    }

    function close(kind, code) {
      if (kind === "local_close" && transport) transport.closed.then(closeWorker, closeWorker);
      finishHandshake?.();
      for (const reader of readers) stopStream(reader, "cancel");
      for (const writer of writers) stopStream(writer, "abort");
      readers.clear();
      writers.clear();
      if (keepaliveTimer !== null) {
        clearInterval(keepaliveTimer);
        keepaliveTimer = null;
      }
      const t = transport;
      transport = null;
      orderedWriter = null;
      gameplayWriter = null;
      for (const progress of writeProgress.values()) {
        clearTimeout(progress.timer);
        for (const stop of progress.pending) stop();
      }
      writeProgress.clear();
      if (activeDatagram && kind === "timed_out") {
        postMessage({ type: "tx_ack", lane: activeDatagram.lane, bytes: activeDatagram.bytes, delivered: false });
      }
      activeDatagram = null;
      if (cancelReadyWait) {
        const wake = cancelReadyWait;
        cancelReadyWait = null;
        wake();
      }
      for (const item of outboundFast.splice(0)) {
        if (kind === "timed_out") {
          postMessage({ type: "tx_ack", lane: item.lane, bytes: item.bytes, delivered: false });
        }
        finishPending(item);
      }
      if (pendingOutboundLatest) {
        const latest = pendingOutboundLatest;
        pendingOutboundLatest = null;
        if (kind === "timed_out") {
          postMessage({ type: "tx_ack", lane: latest.lane, bytes: latest.bytes, delivered: false });
        }
        finishPending(latest);
      }
      bulkWriters = [];
      datagramWriter = null;
      pendingPings.clear();
      releaseAllRxWaiters();
      if (t) {
        try {
          t.close({ closeCode: (code >>> 0) & 0xffff, reason: kind });
        } catch (_) {
          // ignore close errors on already-closed transport
        }
      }
    }

    function connect(cmd, deadline) {
      const stopped = new Promise(resolve => { finishHandshake = resolve; });
      return Promise.race([open(cmd, deadline), stopped]);
    }

    async function open(cmd, deadline) {
      writeStallTimeoutMs = Math.min(0x7fffffff, cmd.writeStallTimeoutMs >>> 0 || 5000);
      const reqPool = clampBulkStreams(cmd.bulkStreams);
      const keepaliveMs = Math.min(0x7fffffff, Math.max(250, cmd.keepaliveIntervalMs >>> 0));

      // Timer callbacks may be delayed by a long chain of stream microtasks.
      function expired() {
        if (!closed && nowMs() >= deadline) cleanupAndNotify("timed_out", 0);
        return closed;
      }
      const opts = { allowPooling: false };
      if (Array.isArray(cmd.serverCertificateHashes) && cmd.serverCertificateHashes.length > 0) {
        opts.serverCertificateHashes = cmd.serverCertificateHashes.map((buf) => ({
          algorithm: "sha-256",
          value: new Uint8Array(buf),
        }));
      }

      let localTransport = null;
      try {
        localTransport = createWebTransport(cmd.url, opts);
        transport = localTransport;
        localTransport.closed.then(
          (info) => {
            const hasCode =
              info && typeof info.closeCode === "number" && Number.isFinite(info.closeCode);
            const code = hasCode
              ? Math.max(0, Math.min(0xffff, info.closeCode >>> 0))
              : 0;
            if (hasCode && code === SERVER_FULL_CODE && info?.reason === SERVER_FULL_MARKER) {
              return cleanupAndNotify("server_full", code, info.reason);
            }
            const auth = authCloseCode(info?.reason);
            if (auth !== null) return cleanupAndNotify("auth_rejected", auth);
            transportEnded("remote_close", code);
          },
          () => transportEnded("transport_fault", 1)
        );
        await localTransport.ready;
        if (expired()) return;
      } catch (_) {
        if (!expired()) cleanupAndNotify("transport_fault", 1);
        return;
      }

      try {
        // 1. Open Lane 4 ordered stream (`0x01`) and perform symmetric AuthHook handshake.
        const ordStream = await openStream(localTransport);
        if (expired()) return;
        orderedWriter = ordStream.writer;
        const ordReader = ordStream.reader;

        await orderedWriter.write(new Uint8Array([STREAM_ROLE_ORDERED]));
        if (expired()) return;
        const authBytes = new Uint8Array(cmd.authPayload);
        await orderedWriter.write(encodeHandshakeRequest(reqPool, maxReliable, authBytes));
        if (expired()) return;

        const resp = await ordReader.readFrame(4096);
        if (expired()) return;
        if (!resp) {
          deferClose("timed_out", 0, 25);
          return;
        }
        if (resp.tag === FRAME_TAG_HANDSHAKE_REJECT) {
          return handleRejection(resp.body, 6);
        }
        if (resp.tag !== FRAME_TAG_HANDSHAKE_OK || resp.body.byteLength !== 7) {
          cleanupAndNotify("transport_fault", 6);
          return;
        }
        const respView = new DataView(resp.body.buffer, resp.body.byteOffset, 7);
        const ver = respView.getUint16(0, false);
        const negotiatedPool = resp.body[2];
        const negotiatedMaxRel = respView.getUint32(3, false);
        if (ver !== WT_PROTOCOL_VERSION) {
          cleanupAndNotify("transport_fault", 426);
          return;
        }
        if (
          negotiatedPool < MIN_BULK_STREAMS ||
          negotiatedPool > reqPool || negotiatedMaxRel > maxReliable ||
          negotiatedMaxRel === 0
        ) {
          cleanupAndNotify("transport_fault", 6);
          return;
        }
        maxReliable = Math.min(maxReliable, negotiatedMaxRel);

        // 2. Open dedicated Lane 5 gameplay stream (`0x06`) + fixed 2..=4 bulk stream pool ONCE
        // (total 4..=6 long-lived bidirectional streams; zero dynamic stream opens!).
        const gpStream = await openStream(localTransport);
        if (expired()) return;
        gameplayWriter = gpStream.writer;
        const gameplayReader = gpStream.reader;
        await gameplayWriter.write(new Uint8Array([STREAM_ROLE_GAMEPLAY]));
        if (expired()) return;

        bulkWriters = [];
        const bulkReaders = [];
        for (let slot = 0; slot < negotiatedPool; slot++) {
          const bStream = await openStream(localTransport);
          if (expired()) return;
          const bWriter = bStream.writer;
          await bWriter.write(new Uint8Array([STREAM_ROLE_BULK_BASE + slot]));
          if (expired()) return;
          bulkWriters.push(bWriter);
          bulkReaders.push(bStream.reader);
        }

        clearTimeout(handshakeTimer);
        handshakeTimer = null;
        datagramWriter = localTransport.datagrams.writable.getWriter();
        writers.add(datagramWriter);
        const detectedUnreliable = readMaxUnreliableFromTransport(localTransport);
        lastMaxUnreliable = detectedUnreliable === null ? 1199 : detectedUnreliable;

        reportedMtu = lastMaxUnreliable;
        connectedAt = nowMs();
        orderedReader = ordReader;
        postMessage({
          type: "connected",
          bulkStreams: negotiatedPool,
          maxReliable,
          maxUnreliable: lastMaxUnreliable,
          preferredBulkChunk,
        });

        // 3. Start background pumps + independent Worker keepalive ping & MTU poll loop.
        pumpStreamReads(ordReader, LANE_ORDERED);
        pumpStreamReads(gameplayReader, LANE_GAMEPLAY);
        for (const br of bulkReaders) {
          pumpStreamReads(br, LANE_BULK);
        }
        pumpDatagramReads(localTransport.datagrams.readable);

        keepaliveTimer = setInterval(() => {
          if (closed || !datagramWriter || transport !== localTransport) return;
          syncMaxDatagramSize();
          if (fastTail || lastMaxUnreliable === 0 || !(datagramWriter.desiredSize > 0)) return;
          const seq = pingSeq;
          pingSeq += 1n;
          if (pendingPings.size >= 32) pendingPings.delete(pendingPings.keys().next().value);
          pendingPings.set(seq, nowMs());
          const epoch = fastEpoch;
          writeWithProgress(datagramWriter, encodeKeepaliveDatagram(DATAGRAM_TAG_PING, seq))
            .then(() => {
              if (!closed && !fastTail && epoch === fastEpoch && datagramWriter.desiredSize > 0) {
                return writeWithProgress(datagramWriter, encodeKeepaliveDatagram(DATAGRAM_TAG_RECEIVED_BYTES, rxBytes));
              }
            })
            .catch(() => {});
        }, keepaliveMs);
      } catch (_) {
        deferClose("transport_fault", 7, 25);
      }
    }

    // A single pump owns ready/write. Keep items replaceable until write actually starts.
    const outboundFast = [];
    let pendingOutboundLatest = null;
    let fastTail = false;
    let fastEpoch = 0;
    let activeDatagram;
    let cancelReadyWait = null;
    function finishPending(item) {
      if (item.timer != null) clearTimeout(item.timer);
      if (!closed) dropFast(item.lane, item.bytes);
      item.resolve();
    }

    function armDeadline(item) {
      const remaining = item.deadline - nowMs();
      if (remaining >= 0) {
        item.timer = setTimeout(() => armDeadline(item), Math.min(0x7fffffff, Math.floor(remaining) + 1));
        return;
      }
      if (item === pendingOutboundLatest) pendingOutboundLatest = null;
      else {
        const index = outboundFast.indexOf(item);
        if (index < 0) return;
        outboundFast.splice(index, 1);
      }
      finishPending(item);
      if (!outboundFast.length && !pendingOutboundLatest && cancelReadyWait) {
        const wake = cancelReadyWait;
        cancelReadyWait = null;
        wake();
      }
    }

    async function pumpFast() {
      if (fastTail) return;
      fastTail = true;
      fastEpoch++;
      while (!closed && (outboundFast.length || pendingOutboundLatest)) {
        syncMaxDatagramSize();
        const item = outboundFast[0] ?? pendingOutboundLatest;
        const { lane, bytes, payload, deadline } = item;
        const capacity = datagramWriter?.desiredSize;
        let valid = capacity != null && lastMaxUnreliable > 0 && bytes <= lastMaxUnreliable &&
          (deadline === undefined || nowMs() <= deadline);
        if (valid && capacity <= 0) {
          // Bound waiting on `datagramWriter.ready` under `writeStallTimeoutMs` even when the
          // queued item has no message deadline; cancel immediately if all queued items expire.
          let wakeIdle;
          const idle = new Promise(resolve => { wakeIdle = resolve; });
          cancelReadyWait = wakeIdle;
          try {
            await awaitWriterProgress(datagramWriter, Promise.race([datagramWriter.ready, idle]));
            if (cancelReadyWait === wakeIdle) cancelReadyWait = null;
            if (closed) break;
            continue;
          } catch (_) {
            if (cancelReadyWait === wakeIdle) cancelReadyWait = null;
            valid = false;
          }
          if (closed || item !== (outboundFast[0] ?? pendingOutboundLatest)) continue;
        }
        if (lane === LANE_FAST) outboundFast.shift();
        else pendingOutboundLatest = null;
        if (item.timer != null) clearTimeout(item.timer);
        if (!valid) {
          finishPending(item);
          continue;
        }
        try {
          activeDatagram = item;
          await writeWithProgress(datagramWriter, encodeDatagramData(lane, payload));
          if (!closed) postMessage({ type: "tx_ack", lane, bytes, delivered: true });
        } catch (_) {
          syncMaxDatagramSize();
          if (!closed) dropFast(lane, bytes);
        }
        activeDatagram = null;
        item.resolve();
      }
      fastTail = false;
    }

    // Reset the stall deadline only on completion, never on enqueue behind a stuck write.
    async function awaitWriterProgress(writer, promise) {
      let progress = writeProgress.get(writer);
      const arm = () => setTimeout(() => cleanupAndNotify("timed_out", 0), writeStallTimeoutMs);
      if (!progress) {
        progress = { pending: new Set(), timer: arm() };
        writeProgress.set(writer, progress);
      }
      let stop;
      const stopped = new Promise(resolve => { stop = resolve; });
      progress.pending.add(stop);
      try {
        await Promise.race([promise, stopped]);
      } finally {
        progress.pending.delete(stop);
        if (!closed) {
          clearTimeout(progress.timer);
          if (progress.pending.size) progress.timer = arm();
          else writeProgress.delete(writer);
        }
      }
    }

    function writeWithProgress(writer, frame) {
      return awaitWriterProgress(writer, writer.write(frame));
    }

    async function send(item) {
      const { lane, bytes, payload } = item;
      if (unreliable(lane)) {
        return new Promise(resolve => {
          item.resolve = resolve;
          if (lane === LANE_FAST) outboundFast.push(item);
          else {
            if (pendingOutboundLatest) finishPending(pendingOutboundLatest);
            pendingOutboundLatest = item;
          }
          if (item.deadline !== undefined) armDeadline(item);
          pumpFast();
        });
      }

      try {
        if (lane === LANE_ORDERED) {
          if (!orderedWriter) {
            postMessage({ type: "tx_ack", lane, bytes, delivered: false });
            return;
          }
          await writeWithProgress(orderedWriter, encodeStreamFrame(FRAME_TAG_DATA, payload, maxReliable));
        } else if (lane === LANE_GAMEPLAY) {
          if (!gameplayWriter) {
            postMessage({ type: "tx_ack", lane, bytes, delivered: false });
            return;
          }
          await writeWithProgress(gameplayWriter, encodeStreamFrame(FRAME_TAG_DATA, payload, maxReliable));
        } else if (lane === LANE_BULK || lane === LANE_UNORDERED) {
          if (bulkWriters.length === 0) {
            postMessage({ type: "tx_ack", lane, bytes, delivered: false });
            return;
          }
          let slot = 0;
          if (lane === LANE_BULK && bulkWriters.length > 1) {
            const lowCount = bulkWriters.length - 1;
            slot = 1 + (bulkRrCursor % lowCount);
            bulkRrCursor = (bulkRrCursor + 1) >>> 0;
          }
          await writeWithProgress(bulkWriters[slot], encodeStreamFrame(lane === LANE_UNORDERED ? FRAME_TAG_UNORDERED : FRAME_TAG_DATA, payload, maxReliable));
        }
        if (!closed) postMessage({ type: "tx_ack", lane, bytes, delivered: true });
      } catch (_) {
        if (closed) return;
        postMessage({ type: "tx_ack", lane, bytes, delivered: false });
        cleanupAndNotify("transport_fault", 10);
      }
    }

    function grantRxCredits(cmd) {
      if (cmd === "feedback_ack") {
        feedbackBusy = false;
        if (feedbackPending) publishFeedback(feedbackPending);
        feedbackPending = undefined;
        return;
      }
      if (cmd === "mtu_ack") {
        mtuInFlight = false;
        return publishMtu();
      }
      if (cmd === "fast_ack") {
        reportFastDrops();
        fastInFlight = Math.max(0, fastInFlight - 1);
        return drainFast();
      }
      grantStreamCredits(cmd.count);
    }

    function setVisibility(next) {
      if (hidden !== next) pendingPings.clear();
      updateVisibility(next, drainFast);
    }

    return { connect, send, grantRxCredits, setVisibility, close };
  }

  function createWsSession() {
    let socket = null;
    let wsReady = false;
    let wsBackpressureBytes = 64 * 1024;
    let wsMaxReliableBufferedBytes;
    let wsTxLimit;
    let wsTxTimer = null;
    let wsWriteStallTimeoutMs = 5000;
    let wsWriteDeadline = 0;
    let wsLastBufferedAmount = 0;
    let wsClosingReason = null;
    const wsPending = [];
    const wsLanes = [LANE_ORDERED, LANE_GAMEPLAY, LANE_FAST, LANE_UNORDERED, LANE_BULK, LANE_LATEST];
    const wsQueues = new Map(wsLanes.map(lane => [lane, []]));
    let wsCursor = 0;
    let wsQueued = 0;

    function nextWsTx(writing = false) {
      for (let i = 0; i < wsLanes.length; i++) {
        const queue = wsQueues.get(wsLanes[wsCursor]);
        wsCursor = (wsCursor + 1) % wsLanes.length;
        if (writing && queue[0]?.lane === LANE_LATEST && socket.bufferedAmount >= wsBackpressureBytes) continue;
        if (queue.length) {
          wsQueued--;
          return queue.shift();
        }
      }
    }

    function socketClosed({ code, reason }) {
      if (closed || wsClosingReason) return;
      socket = null;
      wsReady = false;
      const full = code === 4000 + SERVER_FULL_CODE && reason === SERVER_FULL_MARKER;
      if (!full && code !== 1000 && !(code >= 4000 && code <= 4999)) {
        return cleanupAndNotify("transport_fault", code === 1002 ? 15 : 1);
      }
      const auth = code === 1000 ? null : authCloseCode(reason);
      const kind = full ? "server_full" : auth === null ? "remote_close" : "auth_rejected";
      const appCode = full ? SERVER_FULL_CODE : auth ?? (code === 1000 ? 0 : code - 4000);
      const marker = full ? reason : undefined;
      if (!wsPending.length) return cleanupAndNotify(kind, appCode, marker);
      wsClosingReason = { kind, code: appCode, marker };
      postMessage({ type: "ws_closing" });
      stopSocketSends();
      deferClose(kind, appCode, 5000, marker);
    }

    function drainSocketMessages() {
      while (rxInFlight < rxCreditLimit && wsPending.length) {
        rxInFlight++;
        const msg = wsPending.shift();
        postMessage(msg, [msg.payload]);
      }
      while (wsReady && !hidden && pendingLatest.length && rxInFlight < rxCreditLimit) {
        const { lane, payload: { buffer: payload } } = pendingLatest.shift();
        rxInFlight++;
        postMessage({ type: "message", lane, payload }, [payload]);
      }
      if (wsClosingReason && !wsPending.length) {
        cleanupAndNotify(wsClosingReason.kind, wsClosingReason.code, wsClosingReason.marker);
      }
    }

    function socketHandshake(frame, deadline) {
      if (nowMs() >= deadline) return cleanupAndNotify("timed_out", 0);
      const view = new DataView(frame.buffer);
      if (frame[0] === FRAME_TAG_HANDSHAKE_REJECT) {
        return handleRejection(frame.subarray(1), 6);
      }
      if (frame[0] === FRAME_TAG_HANDSHAKE_OK && frame.length === 11 &&
          view.getUint16(1) !== WS_PROTOCOL_VERSION) {
        return cleanupAndNotify("transport_fault", 426);
      }
      if (frame[0] !== FRAME_TAG_HANDSHAKE_OK || frame.length !== 11 ||
          !view.getUint32(3) || !view.getUint32(7) ||
          view.getUint32(3) > maxReliable || view.getUint32(7) > lastMaxUnreliable) {
        return cleanupAndNotify("transport_fault", 6);
      }
      maxReliable = view.getUint32(3);
      wsMaxReliableBufferedBytes = Math.max(wsBackpressureBytes * 4, maxReliable, 256 * 1024);
      lastMaxUnreliable = view.getUint32(7);
      clearTimeout(handshakeTimer);
      handshakeTimer = null;
      wsReady = true;
      if (socket.bufferedAmount > 0) monitorSocketWrites();
      postMessage({ type: "connected", bulkStreams: 1, maxReliable,
        maxUnreliable: lastMaxUnreliable, preferredBulkChunk });
    }

    function validSocketPayload(lane, bytes) {
      return (lane >= LANE_FAST && lane <= LANE_GAMEPLAY) &&
        bytes <= (unreliable(lane) ? lastMaxUnreliable : maxReliable);
    }

    function socketMessage({ data }, deadline) {
      if (closed || wsClosingReason) return;
      if (!(data instanceof ArrayBuffer)) return cleanupAndNotify("transport_fault", 15);
      const frame = new Uint8Array(data);
      if (!wsReady) return socketHandshake(frame, deadline);
      const lane = frame[1];
      if (frame.length < 3 || frame[0] !== FRAME_TAG_DATA || frame[2] !== Number(lane === LANE_LATEST) ||
          !validSocketPayload(lane, frame.length - 3)) {
        return cleanupAndNotify("transport_fault", 15);
      }
      if (lane === LANE_LATEST) return receiveFast({ lane, payload: frame.slice(3) }, drainSocketMessages);
      // All one-shot frames share host-consumption credits, including Lane 0 while hidden.
      if (wsPending.length >= rxCreditLimit * 4) return cleanupAndNotify("transport_fault", 22);
      wsPending.push({ type: "message", lane, payload: data.slice(3) });
      drainSocketMessages();
    }

    function connectSocket(cmd, deadline) {
      const auth = new Uint8Array(cmd.authPayload);
      lastMaxUnreliable = (cmd.maxUnreliable ?? 1200) >>> 0;
      wsBackpressureBytes = cmd.wsBackpressureBytes ?? wsBackpressureBytes;
      wsWriteStallTimeoutMs = (cmd.wsWriteStallTimeoutMs >>> 0) || 5000;
      wsTxLimit = Math.max(1, (cmd.maxOutboundCommands ?? 256) >>> 0);
      if (!lastMaxUnreliable || auth.length > MAX_AUTH_PAYLOAD_BYTES) {
        return cleanupAndNotify("transport_fault", 6);
      }
      try {
        const ws = createWebSocket(cmd.url);
        socket = ws;
        ws.binaryType = "arraybuffer";
        ws.onopen = () => {
          if (closed) return;
          if (nowMs() >= deadline) return cleanupAndNotify("timed_out", 0);
          const request = new Uint8Array(11 + auth.length);
          const view = new DataView(request.buffer);
          request[0] = FRAME_TAG_HANDSHAKE_REQ;
          view.setUint16(1, WS_PROTOCOL_VERSION);
          view.setUint32(3, maxReliable);
          view.setUint32(7, lastMaxUnreliable);
          request.set(auth, 11);
          try { ws.send(request); } catch (_) { cleanupAndNotify("transport_fault", 1); }
        };
        ws.onmessage = event => socketMessage(event, deadline);
        // A browser error is followed by close, which carries the actual status and reason.
        ws.onclose = socketClosed;
      } catch (_) {
        cleanupAndNotify("transport_fault", 1);
      }
    }

    function stopSocketSends() {
      if (wsTxTimer !== null) clearInterval(wsTxTimer);
      wsTxTimer = null;
      while (wsQueued) {
        const { lane, bytes } = nextWsTx();
        postMessage({ type: "tx_ack", lane, bytes, delivered: false });
      }
    }

    function sendSocketFrame({ lane, bytes, frame, deadline }) {
      if (expired(lane, bytes, deadline)) return;
      // WebSocket.send silently discards data in CLOSING and CLOSED states.
      if (socket.readyState >= 2) {
        postMessage({ type: "tx_ack", lane, bytes, delivered: false });
        return stopSocketSends();
      }
      try {
        socket.send(frame);
      } catch (_) {
        postMessage({ type: "tx_ack", lane, bytes, delivered: false });
        return cleanupAndNotify("transport_fault", 10);
      }
      postMessage({ type: "tx_ack", lane, bytes, delivered: true });
    }

    function drainSocketSends() {
      if (closed || !socket) return;
      if (socket.bufferedAmount < wsLastBufferedAmount) wsWriteDeadline = nowMs() + wsWriteStallTimeoutMs;
      while (wsQueued && socket.bufferedAmount < wsMaxReliableBufferedBytes) {
        const item = nextWsTx(true);
        if (!item) break;
        sendSocketFrame(item);
        if (closed || !socket || wsTxTimer === null) return;
      }
      wsLastBufferedAmount = socket.bufferedAmount;
      if (!wsQueued && !wsLastBufferedAmount) stopSocketSends();
      else if (nowMs() >= wsWriteDeadline) cleanupAndNotify("timed_out", 0);
    }

    function send({ lane, bytes, payload, deadline }) {
      if (!wsReady) return postMessage({ type: "tx_ack", lane, bytes, delivered: false });
      if (!validSocketPayload(lane, bytes)) return cleanupAndNotify("transport_fault", 15);
      // Zero backpressure threshold disables Latest snapshots without arming a stall timeout.
      if (lane === LANE_LATEST && wsBackpressureBytes === 0) {
        dropFast(lane, bytes);
        return;
      }
      const queue = wsQueues.get(lane);
      if (lane === LANE_LATEST && queue.length) {
        dropFast(lane, queue.shift().bytes);
        wsQueued--;
      }
      // Withholding tx_ack keeps each queued frame charged against BrowserCore's send window.
      if (wsQueued >= wsTxLimit) {
        postMessage({ type: "tx_ack", lane, bytes, delivered: false });
        return cleanupAndNotify("transport_fault", 22);
      }
      const frame = new Uint8Array(3 + bytes);
      frame.set([FRAME_TAG_DATA, lane, Number(lane === LANE_LATEST)]);
      frame.set(payload, 3);
      const item = { lane, bytes, frame, deadline };
      const immediate = wsQueued === wsQueues.get(LANE_LATEST).length &&
        socket.bufferedAmount < wsMaxReliableBufferedBytes &&
        (lane !== LANE_LATEST || socket.bufferedAmount < wsBackpressureBytes);
      queue.push(item);
      wsQueued++;
      monitorSocketWrites();
      if (immediate) drainSocketSends();
    }

    function monitorSocketWrites() {
      if (wsTxTimer === null || socket.bufferedAmount < wsLastBufferedAmount) {
        wsWriteDeadline = nowMs() + wsWriteStallTimeoutMs;
      }
      if (wsTxTimer === null) wsTxTimer = setInterval(drainSocketSends, 10);
      wsLastBufferedAmount = socket.bufferedAmount;
    }

    function grantRxCredits(cmd) {
      if (cmd.type !== "rx_credit") return;
      rxInFlight = Math.max(0, rxInFlight - (cmd.count >>> 0));
      reportFastDrops();
      drainSocketMessages();
    }

    function close(kind, code) {
      if (kind === "local_close" && socket) socket.onclose = closeWorker;
      stopSocketSends();
      wsClosingReason = null;
      wsPending.length = 0;
      if (socket) {
        const ws = socket;
        socket = null;
        const appClose = kind === "local_close" && code >= 1 && code <= 999;
        try { ws.close(appClose ? 4000 + code : 1000); } catch (_) { /* already closed */ }
      }
    }

    function setVisibility(next) {
      const latest = wsQueues.get(LANE_LATEST);
      if (next && latest.length) {
        dropFast(LANE_LATEST, latest.shift().bytes);
        wsQueued--;
      }
      updateVisibility(next, drainSocketMessages);
    }

    return { connect: connectSocket, send, grantRxCredits, setVisibility, close };
  }

  function handleConnect(cmd) {
    if (session) return;
    const websocket = cmd.transport === "websocket" || /^wss?:\/\//.test(cmd.url);
    session = websocket ? createWsSession() : createWtSession();
    const timeout = cmd.handshakeTimeoutMs;
    if (!Number.isInteger(timeout) || timeout <= 0 || timeout > 0x7fffffff) {
      return cleanupAndNotify("transport_fault", 6);
    }
    const deadline = nowMs() + timeout;
    handshakeTimer = setTimeout(() => cleanupAndNotify("timed_out", 0), timeout);
    maxReliable = (cmd.maxReliable ?? 256 * 1024) >>> 0;
    if (!maxReliable) return cleanupAndNotify("transport_fault", 6);
    preferredBulkChunk = Math.max(1, (cmd.preferredBulkChunk ?? 16 * 1024) >>> 0);
    rxCreditLimit = Math.min(256, (cmd.initialRxCredits >>> 0) || 256);
    return session.connect(cmd, deadline);
  }

  function dropFast(lane, bytes) {
    postMessage({ type: "app_drop", count: 1 });
    postMessage({ type: "tx_ack", lane, bytes, delivered: false });
  }

  function expired(lane, bytes, deadline) {
    if (deadline === undefined || nowMs() <= deadline) return false;
    dropFast(lane, bytes);
    return true;
  }

  async function handleSend(cmd) {
    const lane = cmd.lane;
    if (!Number.isInteger(lane) || lane < LANE_FAST || lane > LANE_GAMEPLAY) {
      return cleanupAndNotify("transport_fault", 15);
    }
    const payload = new Uint8Array(cmd.payload);
    const bytes = payload.byteLength;
    if (!session) return postMessage({ type: "tx_ack", lane, bytes, delivered: false });
    // Include time spent in IPC, then use the Worker's monotonic clock for local queues.
    let deadline;
    if (unreliable(lane) && cmd.remainingMs != null) {
      const transit = cmd.postedAtMs == null ? 0 : Math.max(0, wallNowMs() - cmd.postedAtMs);
      deadline = nowMs() + cmd.remainingMs - transit;
      if (expired(lane, bytes, deadline)) return;
    }
    if (hidden && lane === LANE_LATEST) return dropFast(lane, bytes);
    return session.send({ lane, payload, bytes, deadline });
  }

  function dispatch(cmd) {
    if (closed) {
      // A local disconnect can cross a remote close already posted to the main thread.
      if (cmd?.type === "disconnect" && closeTimer === null) closeWorker();
      return;
    }
    if (cmd === "feedback_ack" || cmd === "mtu_ack" || cmd === "fast_ack" || cmd?.type === "rx_credit") {
      return session?.grantRxCredits(cmd);
    }
    switch (cmd?.type) {
      case "connect": return handleConnect(cmd);
      case "send": return handleSend(cmd);
      case "visibility": return session?.setVisibility(!!cmd.hidden);
      case "disconnect": return cleanupAndNotify("local_close", cmd.code >>> 0);
    }
  }
  return { dispatch };
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = { createWorkerRuntime };
} else {
  const runtime = createWorkerRuntime({
    postMessage: (msg, transferList) => self.postMessage(msg, transferList),
  });
  self.onmessage = event => runtime.dispatch(event.data);
}
