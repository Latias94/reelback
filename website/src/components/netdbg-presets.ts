import { demoText } from './demo-text';
import type { Frame, Sample, Trace } from './rbtrace';

// Reproducible synthetic captures. A bulk enqueue drives a queue that drains over 48 ticks.
export function preset(rollback: boolean, lang = 'en'): Trace {
  const components = (rollback ? [
    ['Input', 'move', 'aim', 'buttons'], ['Checksum', 'basis', 'digest'],
  ] : [
    ['Transform', 'position', 'rotation', 'velocity'], ['Animator', 'state', 'phase'],
    ['Vitals', 'health', 'stamina'], ['Bulk', 'fragment'],
  ]).map(([name, ...field_names], i) => ({ id: String(i), name, field_names }));
  const t = demoText(lang);
  const session_label = rollback
    ? t('Misprediction burst', '连续预测失误')
    : t('Action · 3% loss · 256 KiB bulk spike', '动作游戏 · 3% 丢包 · 256 KiB 突发传输');
  const header = { components, tick_hz: 60, session_label };
  let seed = 73;
  function noise(n: number) {
    seed = (Math.imul(1664525, seed) + 1013904223) >>> 0;
    return seed % n;
  }
  const frames = Array.from({ length: 240 }, (_, i): Frame => {
    const tick = 1200 + i;
    const samples: Sample[] = [];
    function add(id: number, records: number, full: number, peak: number, bits: number) {
      const payload = bits - records * 2;
      const fields = components[id].field_names.length;
      const field_bits = components[id].field_names.map((_, j): [number, number] =>
        [j, Math.floor(payload * (j + 1) / fields) - Math.floor(payload * j / fields)]);
      samples.push({ component: String(id), record_count: records, full_count: full,
        delta_count: records - full, total_bits: bits, max_record_bits: peak, field_bits });
    }
    const age = i - 48;
    const burst = age >= 0 && age < 48;
    const congestion = burst ? (48 - age) / 48 : 0;
    const steps = rollback && burst && age % 4 === 0 ? Math.max(1, 10 - age / 4) : 0;
    const drops = !rollback && burst && age % 9 === 0 ? 1 : 0;
    const events: Frame['events'] = [];
    if (rollback) {
      add(0, 4, 1, 80, 128 + noise(90));
      if (i % 6 === 0) add(1, 1, 1, 320, 320);
      if (steps) events.push({ type: 'RollbackExecuted', category: 'Rollback', a: String(tick - steps), b: String(steps) });
    } else {
      const full = i % 24 === 0 ? 24 : noise(5);
      add(0, 24, full, full ? 192 : 84, full * 192 + (24 - full) * (42 + noise(30)));
      add(1, 12, 2, 72, 400 + noise(180));
      add(2, 8, 1, 40, 128 + noise(64));
      // 32 ticks of 5 KiB and 16 ticks of 6 KiB, divided into 1 KiB fragments.
      if (burst) {
        const count = age % 3 === 0 ? 6 : 5;
        add(3, count, count, 8194, count * 8194);
      }
      if (age === 0) events.push({ type: 'Custom', category: 'Transport', kind: 10, a: '262144', b: '3' });
      if (drops) events.push({ type: 'BudgetDrop', category: 'Bandwidth', a: '1', b: '920' });
    }
    const queue = Math.round(35000 * congestion) + noise(3400);
    const estimate = rollback ? 64000 : Math.round(4500000 - congestion * 920000);
    return {
      tick: String(tick), timestamp_us: String(Math.round(i * 1e6 / 60)),
      total_bits: String(samples.reduce((s, c) => s + c.total_bits, 0)),
      rollback_steps: steps, reconcile_wakes: drops, budget_drops: drops, rtt_us: String(38000 + queue + noise(4500)),
      jitter_us: String(2000 + noise(2600)), packet_loss_ppm: rollback ? 5000 : 30000, queue_delay_us: String(queue),
      estimated_bandwidth_bps: String(estimate),
      acked_bandwidth_bps: String(rollback ? 16000 + noise(4000) : (burst ? 2770000 : 142000) + noise(62000)),
      clock_speed_permille: 1000 + noise(5) - 2 - Math.round(18 * congestion), input_delay_ticks: steps ? 4 : 2,
      components: samples, events,
    };
  });
  return { header, frames };
}
