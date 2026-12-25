// Reelback Dedicated Web Worker for browser WebTransport (ADR-0003).
//
// Zero-COOP/COEP design:
// - Uses Transferable ArrayBuffer postMessage (no shared-memory cross-origin isolation needed).
// - Always forces `{ allowPooling: false }` on `new WebTransport(url, opts)`.
// - Opens a single Lane 2 ordered stream (`0x01`) plus a fixed `2..=4` pool of long-lived
//   Lane 1 bulk streams (`0x02..=0x05`) ONCE per connection, avoiding Safari 26.4 WebKit #317084
//   16 MiB dynamic-stream stalls.
// - Wire format is byte-for-byte identical to `reelback-webtransport-native`, including symmetric
//   `max_reliable_message` negotiation.
// - O(N) chunk-queued StreamFrameReader, credit-based reliable RX backpressure, explicit zero-MTU
//   propagation, and background-tab keepalive pings + inbound LANE_FAST coalescing.

"use strict";

const WT_PROTOCOL_VERSION = 1;
const MIN_BULK_STREAMS = 2;
const MAX_BULK_STREAMS = 4;
const MAX_AUTH_PAYLOAD_BYTES = 16 * 1024;

const STREAM_ROLE_ORDERED = 0x01;
const STREAM_ROLE_BULK_BASE = 0x02;

const FRAME_TAG_HANDSHAKE_REQ = 0x01;
const FRAME_TAG_HANDSHAKE_OK = 0x02;
const FRAME_TAG_HANDSHAKE_REJECT = 0x03;
const FRAME_TAG_DATA = 0x10;

const DATAGRAM_TAG_DATA = 0x20;
const DATAGRAM_TAG_PING = 0x21;
const DATAGRAM_TAG_PONG = 0x22;

const LANE_FAST = 0;
const LANE_BULK = 1;
const LANE_ORDERED = 2;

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

function encodeDatagramData(payloadBytes) {
  const out = new Uint8Array(1 + payloadBytes.byteLength);
  out[0] = DATAGRAM_TAG_DATA;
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

let transport = null;
let orderedWriter = null;
let bulkWriters = [];
let datagramWriter = null;
let keepaliveTimer = null;
let closed = false;
let hidden = false;
let hiddenLatestDatagram = null;
let hiddenCoalescedNotified = false;
let maxReliable = 256 * 1024;
let lastMaxUnreliable = 1199;
let preferredBulkChunk = 16 * 1024;
let bulkRrCursor = 0;
let pingSeq = 1n;
const pendingPings = new Map();

// Reliable RX backpressure window: tracks actual forwarded reliable frames in flight (`rxInFlight`)
// rather than pre-consuming credits on idle streams, so idle Bulk streams can NEVER starve
// `LANE_ORDERED` even when `rxCreditLimit === 1`!
let rxCreditLimit = 256;
let rxInFlight = 0;
let rxCreditWaiters = [];

function waitForRxSlot() {
  if (closed) {
    return Promise.resolve(false);
  }
  if (rxInFlight < rxCreditLimit) {
    return Promise.resolve(true);
  }
  return new Promise((resolve) => {
    rxCreditWaiters.push(resolve);
  });
}

function grantRxCredits(count) {
  const n = count >>> 0;
  if (closed || n === 0) return;
  rxInFlight = Math.max(0, rxInFlight - n);
  if (rxInFlight < rxCreditLimit && rxCreditWaiters.length > 0) {
    const waiters = rxCreditWaiters;
    rxCreditWaiters = [];
    for (const wake of waiters) {
      wake(true);
    }
  }
}

function releaseAllRxWaiters() {
  const waiters = rxCreditWaiters;
  rxCreditWaiters = [];
  for (const wake of waiters) {
    wake(false);
  }
}

function postTransfer(msg, transferList) {
  self.postMessage(msg, transferList);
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
    self.postMessage({
      type: "payload_limits_changed",
      maxUnreliable: current,
    });
  }
}

function cleanupAndNotify(kind, code) {
  if (closed) return;
  closed = true;
  if (keepaliveTimer !== null) {
    clearInterval(keepaliveTimer);
    keepaliveTimer = null;
  }
  const t = transport;
  transport = null;
  orderedWriter = null;
  bulkWriters = [];
  datagramWriter = null;
  hiddenLatestDatagram = null;
  pendingPings.clear();
  rxInFlight = 0;
  releaseAllRxWaiters();
  if (t) {
    try {
      t.close({ closeCode: (code >>> 0) & 0xffff, reason: kind });
    } catch (_) {
      // ignore close errors on already-closed transport
    }
  }
  self.postMessage({ type: "disconnected", kind, code: (code >>> 0) & 0xffff });
}

async function pumpStreamReads(reader, lane) {
  try {
    while (!closed) {
      if (!(await waitForRxSlot())) {
        return;
      }
      if (closed) return;
      const frame = await reader.readFrame(maxReliable);
      if (closed) return;
      if (!frame) {
        cleanupAndNotify("remote_close", 0);
        return;
      }
      if (frame.tag !== FRAME_TAG_DATA) {
        cleanupAndNotify("transport_fault", 11);
        return;
      }
      rxInFlight += 1;
      // `frame.body` already owns an exact-sized ArrayBuffer; transfer directly (zero extra copy!).
      postTransfer(
        { type: "message", lane, payload: frame.body.buffer },
        [frame.body.buffer]
      );
    }
  } catch (_) {
    cleanupAndNotify("transport_fault", 12);
  }
}

async function pumpDatagramReads(readable) {
  const reader = readable.getReader();
  try {
    while (!closed) {
      const { value, done } = await reader.read();
      if (done || !value || closed) {
        return;
      }
      syncMaxDatagramSize();
      if (value.byteLength === 0) continue;
      const tag = value[0];
      if (tag === DATAGRAM_TAG_DATA) {
        const payload = new Uint8Array(value.byteLength - 1);
        payload.set(value.subarray(1));
        if (hidden) {
          if (hiddenLatestDatagram !== null && !hiddenCoalescedNotified) {
            hiddenCoalescedNotified = true;
            self.postMessage({ type: "hidden_coalesced" });
          }
          hiddenLatestDatagram = payload;
          continue;
        }
        postTransfer(
          { type: "message", lane: LANE_FAST, payload: payload.buffer },
          [payload.buffer]
        );
      } else if (tag === DATAGRAM_TAG_PING && value.byteLength === 9) {
        const view = new DataView(value.buffer, value.byteOffset, 9);
        const seq = view.getBigUint64(1, true);
        if (datagramWriter) {
          datagramWriter
            .write(encodeKeepaliveDatagram(DATAGRAM_TAG_PONG, seq))
            .catch(() => {});
        }
      } else if (tag === DATAGRAM_TAG_PONG && value.byteLength === 9) {
        const view = new DataView(value.buffer, value.byteOffset, 9);
        const seq = view.getBigUint64(1, true);
        const sentMs = pendingPings.get(seq);
        if (sentMs !== undefined) {
          pendingPings.delete(seq);
          const rttUs = Math.max(0, Math.round((performance.now() - sentMs) * 1000));
          self.postMessage({ type: "rtt", rttUs });
        }
      }
    }
  } catch (_) {
    cleanupAndNotify("transport_fault", 13);
  }
}

async function handleConnect(cmd) {
  closed = false;
  hidden = false;
  hiddenLatestDatagram = null;
  hiddenCoalescedNotified = false;
  maxReliable = Math.max(1, cmd.maxReliable >>> 0);
  preferredBulkChunk = Math.max(1, cmd.preferredBulkChunk >>> 0);
  const reqPool = clampBulkStreams(cmd.bulkStreams);
  const keepaliveMs = Math.max(250, cmd.keepaliveIntervalMs >>> 0);
  rxCreditLimit = Math.max(1, (cmd.initialRxCredits >>> 0) || 256);
  rxInFlight = 0;
  rxCreditWaiters = [];

  const opts = { allowPooling: false };
  if (Array.isArray(cmd.serverCertificateHashes) && cmd.serverCertificateHashes.length > 0) {
    opts.serverCertificateHashes = cmd.serverCertificateHashes.map((buf) => ({
      algorithm: "sha-256",
      value: new Uint8Array(buf),
    }));
  }

  let localTransport = null;
  try {
    localTransport = new WebTransport(cmd.url, opts);
    transport = localTransport;
    await localTransport.ready;
    if (closed || transport !== localTransport) {
      return;
    }
    localTransport.closed.then(
      () => cleanupAndNotify("remote_close", 0),
      () => cleanupAndNotify("transport_fault", 1)
    );
  } catch (_) {
    cleanupAndNotify("timed_out", 0);
    return;
  }

  try {
    // 1. Open Lane 2 ordered stream (`0x01`) and perform symmetric AuthHook handshake.
    const ordStream = await localTransport.createBidirectionalStream();
    if (closed || transport !== localTransport) return;
    orderedWriter = ordStream.writable.getWriter();
    const ordReader = new StreamFrameReader(ordStream.readable);

    await orderedWriter.write(new Uint8Array([STREAM_ROLE_ORDERED]));
    if (closed || transport !== localTransport) return;
    const authBytes = new Uint8Array(cmd.authPayload);
    await orderedWriter.write(encodeHandshakeRequest(reqPool, maxReliable, authBytes));
    if (closed || transport !== localTransport) return;

    const resp = await ordReader.readFrame(4096);
    if (closed || transport !== localTransport) return;
    if (!resp) {
      cleanupAndNotify("timed_out", 0);
      return;
    }
    if (resp.tag === FRAME_TAG_HANDSHAKE_REJECT) {
      if (resp.body.byteLength < 2) {
        cleanupAndNotify("transport_fault", 6);
        return;
      }
      const code = new DataView(resp.body.buffer, resp.body.byteOffset, 2).getUint16(0, false);
      cleanupAndNotify("auth_rejected", code);
      return;
    }
    if (resp.tag !== FRAME_TAG_HANDSHAKE_OK || resp.body.byteLength !== 7) {
      cleanupAndNotify("transport_fault", 6);
      return;
    }
    const respView = new DataView(resp.body.buffer, resp.body.byteOffset, 7);
    const ver = respView.getUint16(0, false);
    const negotiatedPool = resp.body[2];
    const negotiatedMaxRel = respView.getUint32(3, false);
    if (
      ver !== WT_PROTOCOL_VERSION ||
      negotiatedPool < MIN_BULK_STREAMS ||
      negotiatedPool > MAX_BULK_STREAMS ||
      negotiatedMaxRel === 0
    ) {
      cleanupAndNotify("transport_fault", 6);
      return;
    }
    maxReliable = Math.min(maxReliable, negotiatedMaxRel);

    // 2. Open fixed 2..=4 long-lived bulk stream pool ONCE (zero dynamic opens!).
    bulkWriters = [];
    const bulkReaders = [];
    for (let slot = 0; slot < negotiatedPool; slot++) {
      const bStream = await localTransport.createBidirectionalStream();
      if (closed || transport !== localTransport) return;
      const bWriter = bStream.writable.getWriter();
      await bWriter.write(new Uint8Array([STREAM_ROLE_BULK_BASE + slot]));
      if (closed || transport !== localTransport) return;
      bulkWriters.push(bWriter);
      bulkReaders.push(new StreamFrameReader(bStream.readable));
    }

    if (closed || transport !== localTransport) return;

    datagramWriter = localTransport.datagrams.writable.getWriter();
    const detectedUnreliable = readMaxUnreliableFromTransport(localTransport);
    lastMaxUnreliable = detectedUnreliable === null ? 1199 : detectedUnreliable;

    self.postMessage({
      type: "connected",
      bulkStreams: negotiatedPool,
      maxReliable,
      maxUnreliable: lastMaxUnreliable,
      preferredBulkChunk,
    });

    // 3. Start background pumps + independent Worker keepalive ping & MTU poll loop.
    pumpStreamReads(ordReader, LANE_ORDERED);
    for (const br of bulkReaders) {
      pumpStreamReads(br, LANE_BULK);
    }
    pumpDatagramReads(localTransport.datagrams.readable);

    keepaliveTimer = setInterval(() => {
      if (closed || !datagramWriter || transport !== localTransport) return;
      syncMaxDatagramSize();
      if (lastMaxUnreliable === 0) return;
      const seq = pingSeq;
      pingSeq += 1n;
      if (pendingPings.size > 32) {
        pendingPings.clear();
      }
      pendingPings.set(seq, performance.now());
      datagramWriter
        .write(encodeKeepaliveDatagram(DATAGRAM_TAG_PING, seq))
        .catch(() => {});
    }, keepaliveMs);
  } catch (_) {
    cleanupAndNotify("transport_fault", 7);
  }
}

async function handleSend(cmd) {
  const lane = cmd.lane >>> 0;
  const payload = new Uint8Array(cmd.payload);
  const bytes = payload.byteLength;
  if (closed || !transport) {
    self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
    return;
  }

  if (hidden && lane === LANE_FAST && cmd.isReplaceableSnapshot) {
    self.postMessage({ type: "app_drop", count: 1 });
    self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
    return;
  }

  if (lane === LANE_FAST) {
    syncMaxDatagramSize();
    if (!datagramWriter || lastMaxUnreliable === 0 || bytes > lastMaxUnreliable) {
      self.postMessage({ type: "app_drop", count: 1 });
      self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
      return;
    }
    try {
      await datagramWriter.write(encodeDatagramData(payload));
      self.postMessage({ type: "tx_ack", lane, bytes, delivered: true });
    } catch (_) {
      syncMaxDatagramSize();
      self.postMessage({ type: "app_drop", count: 1 });
      self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
    }
    return;
  }

  try {
    if (lane === LANE_ORDERED) {
      if (!orderedWriter) {
        self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
        return;
      }
      await orderedWriter.write(encodeStreamFrame(FRAME_TAG_DATA, payload, maxReliable));
    } else if (lane === LANE_BULK) {
      if (bulkWriters.length === 0) {
        self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
        return;
      }
      let slot = 0;
      if (bulkWriters.length > 1 && bytes > preferredBulkChunk) {
        const lowCount = bulkWriters.length - 1;
        slot = 1 + (bulkRrCursor % lowCount);
        bulkRrCursor = (bulkRrCursor + 1) >>> 0;
      }
      await bulkWriters[slot].write(encodeStreamFrame(FRAME_TAG_DATA, payload, maxReliable));
    }
    self.postMessage({ type: "tx_ack", lane, bytes, delivered: true });
  } catch (_) {
    self.postMessage({ type: "tx_ack", lane, bytes, delivered: false });
    cleanupAndNotify("transport_fault", 10);
  }
}

self.onmessage = (event) => {
  const cmd = event.data;
  if (!cmd || typeof cmd.type !== "string") return;
  if (cmd.type === "connect") {
    handleConnect(cmd);
  } else if (cmd.type === "send") {
    handleSend(cmd);
  } else if (cmd.type === "rx_credit") {
    grantRxCredits(cmd.count);
  } else if (cmd.type === "visibility") {
    hidden = !!cmd.hidden;
    if (!hidden) {
      hiddenCoalescedNotified = false;
      if (hiddenLatestDatagram !== null) {
        const latest = hiddenLatestDatagram;
        hiddenLatestDatagram = null;
        postTransfer(
          { type: "message", lane: LANE_FAST, payload: latest.buffer },
          [latest.buffer]
        );
      }
    }
  } else if (cmd.type === "disconnect") {
    cleanupAndNotify("local_close", cmd.code >>> 0);
  }
};
