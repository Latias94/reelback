import { demoText } from './demo-text';
import type { Frame, Wide } from './rbtrace';

export function palette() {
  return document.documentElement.dataset.theme === 'light'
    ? ['#08877a', '#6254cb', '#c25c06', '#3475bd', '#b72e75', '#62801f']
    : ['#37d4bc', '#aa96fa', '#ffb654', '#559dff', '#fc81aa', '#9bd851'];
}

export function draw(canvas: HTMLCanvasElement, frames: Frame[], selected: number, color: (id: string) => string) {
  const t = demoText(document.documentElement.lang);
  const w = canvas.clientWidth, h = canvas.clientHeight;
  if (w <= 0 || h <= 0) return () => 0;
  const ctx = canvas.getContext('2d')!;
  const ratio = devicePixelRatio;
  canvas.width = Math.round(w * ratio);
  canvas.height = Math.round(h * ratio);
  ctx.scale(ratio, ratio);
  const css = getComputedStyle(canvas);
  const theme = (name: string) => css.getPropertyValue(name).trim();
  const axis = theme('--sl-color-text'), ink = theme('--sl-color-white');
  const [teal, violet, gold, blue] = palette();
  const left = w < 460 ? 86 : 120;
  const step = (w - left) / Math.max(frames.length, 1);
  const x = (i: number) => left + (i + 0.5) * step;
  function label(text: string, px: number, py: number, tint = axis) {
    ctx.fillStyle = tint;
    ctx.font = '11px ' + theme('--sl-font-mono');
    ctx.fillText(text, px, py);
  }
  if (!frames.length) {
    label(t('Waiting for frames…', '等待帧数据…'), left, h / 2);
    return () => 0;
  }
  const current = frames[selected];
  const peak = Math.max(1, ...frames.map(f => Number(f.total_bits)));
  const baseline = 144;
  const lane = 51;
  ctx.fillStyle = theme('--sl-color-hairline');
  for (let i = 0; i <= 5; i++) ctx.fillRect(left, baseline + i * lane, w - left, 1);
  const marks = Math.min(frames.length, w < 460 ? 3 : 6);
  for (let i = 0; i < marks; i++) {
    const index = Math.floor(i * (frames.length - 1) / Math.max(marks - 1, 1));
    ctx.fillStyle = theme('--sl-color-hairline');
    ctx.fillRect(Math.floor(x(index)), 22, 1, h - 43);
    const text = String(frames[index].tick);
    label(text, Math.max(left, Math.min(w - 7 * text.length, x(index) - 12)), h - 5);
  }
  label(t('WIRE · bits', '载荷 · 位'), 0, 50);
  label(String(current.total_bits), 0, 70, ink);
  label('↑ ' + peak, 0, 128);
  frames.forEach((frame, i) => {
    let base = baseline;
    const width = Math.min(30, Math.max(.65, step - (step > 3 ? 1 : .2)));
    for (const c of frame.components) {
      const height = c.total_bits / peak * 112;
      base -= height;
      ctx.fillStyle = color(c.component);
      ctx.fillRect(x(i) - width / 2, Math.max(30, base), width, Math.min(height, Math.max(0, base + height - 30)));
    }
    if (frame.rollback_steps || frame.events.some(e => e.type !== 'Custom' && e.category === 'Rollback')) {
      ctx.fillStyle = theme('--amber');
      ctx.beginPath(); ctx.moveTo(x(i), 7); ctx.lineTo(x(i) - 4, 15); ctx.lineTo(x(i) + 4, 15); ctx.fill();
    }
    if (frame.budget_drops || frame.events.some(e => e.type === 'BudgetDrop')) {
      ctx.fillStyle = theme('--rose');
      ctx.beginPath(); ctx.arc(x(i), 21, 3, 0, 2 * Math.PI); ctx.fill();
    }
  });

  type Series = [(f: Frame) => Wide | number | null, string];
  function strip(row: number, title: string, series: Series[], divisor = 1) {
    const y = baseline + row * lane;
    const lines = series.map(([get]) => frames.map(f => get(f) == null ? null : Number(get(f)) / divisor));
    const values = lines.flat().filter((v): v is number => v !== null);
    const low = Math.min(...values), high = Math.max(...values);
    label(title, 0, y + 20);
    let offset = 0;
    lines.forEach((line, s) => {
      const tint = series[s][1];
      const v = line[selected];
      const value = v === null ? '—' : v.toFixed(divisor > 1 && series.length === 1 ? 1 : 0);
      label(value, offset, y + 37, tint);
      offset += value.length * 7 + 9;
      ctx.beginPath();
      ctx.lineWidth = 1.6;
      ctx.strokeStyle = tint;
      let gap = true;
      line.forEach((point, i) => {
        if (point === null) { gap = true; return; }
        const py = y + 41 - (high === low ? 0 : (point - low) / (high - low) * 31);
        if (gap) ctx.moveTo(x(i), py);
        else ctx.lineTo(x(i), py);
        gap = false;
        if (i === selected || (line[i-1] == null && line[i+1] == null)) {
          ctx.fillStyle = tint; ctx.fillRect(x(i) - 2, py - 2, 4, 4);
        }
      });
      ctx.stroke();
    });
  }
  strip(0, 'RTT · ms', [[f => f.rtt_us, teal]], 1000);
  strip(1, t('QUEUE · ms', '排队 · ms'), [[f => f.queue_delay_us, violet]], 1000);
  strip(2, t('EST/ACK kbps', '估算/确认 kbps'), [[f => f.estimated_bandwidth_bps, blue], [f => f.acked_bandwidth_bps, teal]], 1000);
  strip(3, t('REPLAY steps', '回放步数'), [[f => f.rollback_steps, gold]]);
  strip(4, t('CLOCK ‰', '时钟 ‰'), [[f => f.clock_speed_permille, violet]]);
  ctx.fillStyle = ink;
  ctx.fillRect(Math.floor(x(selected)), 26, 1, h - 46);
  return (px: number) => Math.min(frames.length - 1, Math.max(0, Math.floor((px - left) / step)));
}
