// The browser and the Rust reader share RBTRC01. Decimal strings preserve wide integers.
export type Wide = number | string;
export interface Header {
  session_label: string;
  tick_hz: number;
  components: { id: string; name: string; field_names: string[] }[];
}
export interface Sample {
  component: string;
  record_count: number;
  full_count: number;
  delta_count: number;
  total_bits: number;
  max_record_bits: number;
  field_bits: [number, number][];
}
const categories = ['Transport', 'Bandwidth', 'Rollback', 'Reconcile', 'Scope', 'Clock', 'Custom'];
export interface Frame {
  tick: Wide;
  timestamp_us: Wide;
  total_bits: Wide;
  rollback_steps: number;
  reconcile_wakes: number;
  budget_drops: number;
  rtt_us: Wide | null;
  jitter_us: Wide | null;
  packet_loss_ppm: number | null;
  queue_delay_us: Wide | null;
  estimated_bandwidth_bps: Wide | null;
  acked_bandwidth_bps: Wide | null;
  clock_speed_permille: number;
  input_delay_ticks: number;
  components: Sample[];
  events: { category: string; kind: number; a: Wide; b: Wide }[];
}
export interface Trace { header: Header; frames: Frame[] }
export const maxBytes = 32 * 1024 * 1024;

function requireValue(ok: boolean, message = 'Invalid trace data'): asserts ok {
  if (!ok) throw new Error(message);
}
function uint(n: unknown, max = 0xffffffff) {
  return typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= max;
}
function wide(n: unknown) {
  return uint(n, Number.MAX_SAFE_INTEGER) || (typeof n === 'string' && /^\d{1,20}$/.test(n) && BigInt(n) <= 0xffffffffffffffffn);
}
function id(n: unknown) { return typeof n === 'string' && wide(n); }

export function validateHeader(h: Header): Header {
  requireValue(typeof h.session_label === 'string' && uint(h.tick_hz, 65535) && Array.isArray(h.components));
  for (const c of h.components) {
    requireValue(id(c.id) && typeof c.name === 'string' && Array.isArray(c.field_names) && c.field_names.every(s => typeof s === 'string'));
  }
  return h;
}
export function validateFrame(f: Frame): Frame {
  requireValue(wide(f.tick) && wide(f.timestamp_us) && wide(f.total_bits) &&
    uint(f.rollback_steps) && uint(f.reconcile_wakes) && uint(f.budget_drops) &&
    uint(f.clock_speed_permille, 65535) && uint(f.input_delay_ticks, 255) &&
    [f.rtt_us, f.jitter_us, f.queue_delay_us, f.estimated_bandwidth_bps, f.acked_bandwidth_bps].every(x => x === null || wide(x)) &&
    (f.packet_loss_ppm === null || uint(f.packet_loss_ppm)) && Array.isArray(f.components) && Array.isArray(f.events));
  for (const c of f.components) {
    requireValue(id(c.component) && uint(c.record_count) && uint(c.full_count) && uint(c.delta_count) &&
      uint(c.total_bits) && uint(c.max_record_bits) && Array.isArray(c.field_bits));
    for (const p of c.field_bits) requireValue(Array.isArray(p) && p.length === 2 && uint(p[0], 65535) && uint(p[1]));
  }
  for (const e of f.events) requireValue(categories.includes(e.category) && uint(e.kind, 255) && wide(e.a) && wide(e.b));
  return f;
}
export function parseJson(text: string): Trace {
  const doc: Trace = JSON.parse(text);
  validateHeader(doc.header);
  requireValue(Array.isArray(doc.frames));
  doc.frames.forEach(validateFrame);
  return doc;
}

export interface HashApi {
  memory: WebAssembly.Memory;
  trace_begin(): number;
  trace_update(length: number): number;
  trace_verify(): number;
}
export function decodeTrace(bytes: Uint8Array, api: HashApi): Trace {
  requireValue(bytes.length <= maxBytes && bytes.length >= 56, 'Invalid RBTRC01 length');
  const body = bytes.subarray(0, -32);
  const ptr = api.trace_begin();
  const window = new Uint8Array(api.memory.buffer, ptr, 16384);
  for (let i = 0; i < body.length; i += window.length) {
    const chunk = body.subarray(i, i + window.length);
    window.set(chunk);
    requireValue(!!api.trace_update(chunk.length));
  }
  window.set(bytes.subarray(-32));
  requireValue(!!api.trace_verify(), 'BLAKE3 integrity check failed');

  const data = new DataView(body.buffer, body.byteOffset, body.length);
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let cursor = 0;
  function take(n: number) {
    const pos = cursor;
    cursor += n;
    requireValue(cursor <= body.length, 'Truncated RBTRC01');
    return pos;
  }
  const u8 = () => data.getUint8(take(1));
  const u16 = () => data.getUint16(take(2), true);
  const u32 = () => data.getUint32(take(4), true);
  const u64 = (): Wide => {
    const value = data.getBigUint64(take(8), true);
    return value > Number.MAX_SAFE_INTEGER ? value.toString() : Number(value);
  };
  const text = (length = u32()) => utf8.decode(body.subarray(take(length), cursor));
  function list<T>(minimum: number, read: () => T): T[] {
    const count = u32();
    requireValue(count * minimum <= body.length - cursor, 'Invalid RBTRC01 count');
    const items: T[] = [];
    for (let i = 0; i < count; ++i) items.push(read());
    return items;
  }
  requireValue(text(8) === 'RBTRC01\0' && u16() === 1, 'Unsupported trace format');
  const tick_hz = u16();
  const session_label = text();
  const components = list(16, () => ({ id: String(u64()), name: text(), field_names: list(4, () => text()) }));
  const frames = list<Frame>(48, () => {
    const tick = u64(), timestamp_us = u64(), total_bits = u64();
    const rollback_steps = u32(), reconcile_wakes = u32(), budget_drops = u32();
    const mask = u8();
    requireValue(mask < 64);
    return {
      tick, timestamp_us, total_bits, rollback_steps, reconcile_wakes, budget_drops,
      rtt_us: mask & 1 ? u64() : null, jitter_us: mask & 2 ? u64() : null,
      packet_loss_ppm: mask & 4 ? u32() : null, queue_delay_us: mask & 8 ? u64() : null,
      estimated_bandwidth_bps: mask & 16 ? u64() : null, acked_bandwidth_bps: mask & 32 ? u64() : null,
      clock_speed_permille: u16(), input_delay_ticks: u8(),
      components: list<Sample>(32, () => ({
        component: String(u64()), record_count: u32(), full_count: u32(), delta_count: u32(),
        total_bits: u32(), max_record_bits: u32(), field_bits: list<[number, number]>(6, () => [u16(), u32()]),
      })),
      events: list(18, () => {
        const category = categories[u8()];
        requireValue(!!category);
        return { category, kind: u8(), a: u64(), b: u64() };
      }),
    };
  });
  requireValue(cursor === body.length, 'Unexpected trailing data');
  return { header: { tick_hz, session_label, components }, frames };
}
