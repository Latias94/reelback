// The browser and the Rust reader share RBTRC01. Decimal strings preserve wide integers.
export type Wide = string;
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
type Marker = { a: Wide; b: Wide } & (
  | { type: 'Custom'; category: string; kind: number }
  | { type: 'RollbackExecuted' | 'RollbackAborted' | 'DesyncDetected'; category: 'Rollback' }
  | { type: 'BudgetDrop'; category: 'Bandwidth' }
  | {
      type: 'OversizedUnit';
      category: 'Bandwidth';
      packing_group: number;
      apply_group: number;
      entity_id: Wide;
      spawn_incarnation: number;
      record_count: number;
    }
);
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
  events: Marker[];
}
export interface Trace { header: Header; frames: Frame[] }
export const maxBytes = 32 * 1024 * 1024;

function requireValue(ok: boolean, message = 'Invalid trace data'): asserts ok {
  if (!ok) throw new Error(message);
}
function uint(n: unknown, max = 0xffffffff) {
  return typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= max;
}
function wide(n: unknown): n is Wide {
  return typeof n === 'string' && /^(0|[1-9]\d{0,19})$/.test(n) && BigInt(n) <= 0xffffffffffffffffn;
}

function requireObject(value: unknown, label: string): asserts value is Record<string, unknown> {
  requireValue(value !== null && typeof value === 'object' && !Array.isArray(value),
    'Invalid ' + label + ' (expected an object)');
}

export function validateHeader(h: unknown): Header {
  requireObject(h, 'trace header');
  requireValue(typeof h.session_label === 'string' && uint(h.tick_hz, 65535) && Array.isArray(h.components),
    'Invalid trace header');
  for (const c of h.components) {
    requireObject(c, 'header component');
    requireValue(wide(c.id) && typeof c.name === 'string' && Array.isArray(c.field_names) &&
      c.field_names.every(s => typeof s === 'string'), 'Invalid header component');
  }
  return h as unknown as Header;
}
export function validateFrame(f: unknown): Frame {
  requireObject(f, 'trace frame');
  requireValue(wide(f.tick) && wide(f.timestamp_us) && wide(f.total_bits) &&
    uint(f.rollback_steps) && uint(f.reconcile_wakes) && uint(f.budget_drops) &&
    uint(f.clock_speed_permille, 65535) && uint(f.input_delay_ticks, 255) &&
    [f.rtt_us, f.jitter_us, f.queue_delay_us, f.estimated_bandwidth_bps, f.acked_bandwidth_bps].every(x => x === null || wide(x)) &&
    (f.packet_loss_ppm === null || uint(f.packet_loss_ppm)) && Array.isArray(f.components) && Array.isArray(f.events),
    'Invalid trace frame');
  for (const c of f.components) {
    requireObject(c, 'frame component');
    requireValue(wide(c.component) && uint(c.record_count) && uint(c.full_count) && uint(c.delta_count) &&
      uint(c.total_bits) && uint(c.max_record_bits) && Array.isArray(c.field_bits), 'Invalid frame component');
    for (const p of c.field_bits) {
      requireValue(Array.isArray(p) && p.length === 2 && uint(p[0], 65535) && uint(p[1]), 'Invalid field counter');
    }
  }
  for (const e of f.events) {
    requireObject(e, 'frame event');
    requireValue(wide(e.a) && wide(e.b), 'Invalid event arguments');
    switch (e.type) {
      case 'Custom':
        requireValue(typeof e.category === 'string' && categories.includes(e.category) && uint(e.kind, 65535));
        break;
      case 'RollbackExecuted':
        requireValue(e.category === 'Rollback' && BigInt(e.b) <= 0xffffffffn);
        break;
      case 'RollbackAborted':
        requireValue(e.category === 'Rollback' && BigInt(e.a) <= 1n && e.b === '0');
        break;
      case 'DesyncDetected':
        requireValue(e.category === 'Rollback' && BigInt(e.a) <= 0xffffffffn);
        break;
      case 'BudgetDrop':
        requireValue(e.category === 'Bandwidth' && BigInt(e.a) <= 5n);
        break;
      case 'OversizedUnit':
        requireValue(
          e.category === 'Bandwidth' &&
            uint(e.packing_group) &&
            uint(e.apply_group, 65535) &&
            wide(e.entity_id) &&
            e.entity_id !== '0' &&
            uint(e.spawn_incarnation) &&
            uint(e.record_count) &&
            e.a === e.entity_id &&
            e.b === String(e.record_count),
        );
        break;
      default: throw new Error('Invalid event type');
    }
  }
  return f as unknown as Frame;
}
export function parseJson(text: string): Trace {
  const doc: unknown = JSON.parse(text);
  requireObject(doc, 'trace document');
  const header = validateHeader(doc.header);
  requireValue(Array.isArray(doc.frames), 'Invalid trace frames (expected an array)');
  doc.frames.forEach(validateFrame);
  return { header, frames: doc.frames };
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
  const ptr = api.trace_begin() >>> 0;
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
  const u64 = (): Wide => data.getBigUint64(take(8), true).toString();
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
  const components = list(16, () => ({ id: u64(), name: text(), field_names: list(4, () => text()) }));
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
        component: u64(), record_count: u32(), full_count: u32(), delta_count: u32(),
        total_bits: u32(), max_record_bits: u32(), field_bits: list<[number, number]>(6, () => [u16(), u32()]),
      })),
      events: list<Marker>(2, () => {
        switch (u8()) {
          case 0: {
            const category = categories[u8()];
            requireValue(!!category);
            return { type: 'Custom', category, kind: u16(), a: u64(), b: u64() };
          }
          case 1: return { type: 'RollbackExecuted', category: 'Rollback', a: u64(), b: String(u32()) };
          case 2: {
            const rescued = u8();
            requireValue(rescued <= 1);
            return { type: 'RollbackAborted', category: 'Rollback', a: String(rescued), b: '0' };
          }
          case 3: return { type: 'DesyncDetected', category: 'Rollback', a: String(u32()), b: u64() };
          case 4: {
            const lane = u8();
            requireValue(lane <= 5);
            return { type: 'BudgetDrop', category: 'Bandwidth', a: String(lane), b: u64() };
          }
          case 5: {
            const packing_group = u32();
            const apply_group = u16();
            const entity_id = u64();
            requireValue(entity_id !== '0', 'Invalid OversizedUnit entity_id');
            const spawn_incarnation = u32();
            const record_count = u32();
            return {
              type: 'OversizedUnit',
              category: 'Bandwidth',
              packing_group,
              apply_group,
              entity_id,
              spawn_incarnation,
              record_count,
              a: entity_id,
              b: String(record_count),
            };
          }
          default: throw new Error('Invalid event tag');
        }
      }),
    };
  });
  requireValue(cursor === body.length, 'Unexpected trailing data');
  return { header: { tick_hz, session_label, components }, frames };
}
