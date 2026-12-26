import { decodeTrace, maxBytes, parseJson, validateFrame, validateHeader } from './rbtrace';
import type { Trace, Frame, HashApi } from './rbtrace';
import { preset } from './netdbg-presets';
import { draw, palette } from './netdbg-chart';

function element(tag: string, text: string, tint?: string) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (tint) {
    node.className = 'chip';
    node.style.setProperty('--color', tint);
  }
  return node;
}

export function mount(root: HTMLElement) {
  const find = <T extends HTMLElement = HTMLElement>(selector: string) => root.querySelector<T>(selector)!;
  const input = (id: string) => find<HTMLInputElement>('#' + id);
  const button = (id: string) => find<HTMLButtonElement>('#' + id);
  const canvas = find<HTMLCanvasElement>('canvas');
  const source = find<HTMLSelectElement>('#preset');
  const width = find<HTMLSelectElement>('#width');
  const scrub = input('scrub');
  const status = (message: string, error = false) => {
    find('#status').textContent = message;
    find('#status').classList.toggle('error', error);
  };
  let trace = preset(false);
  let start = 0, selected = 48, following = false;
  let pick = (_x: number) => 0;
  let stream: EventSource | null = null;
  let paused = false;
  let pending = 0;
  let generation = 0;
  const size = () => Number(width.value);
  const lastStart = () => Math.max(0, trace.frames.length - size());
  const request = () => { if (!pending) pending = requestAnimationFrame(render); };

  function render() {
    pending = 0;
    const { header, frames } = trace;
    if (following) { start = lastStart(); selected = frames.length - 1; }
    start = Math.min(start, lastStart());
    const visible = frames.slice(start, start + size());
    selected = Math.max(start, Math.min(selected, start + visible.length - 1));
    scrub.max = String(lastStart());
    scrub.value = String(start);
    scrub.disabled = !lastStart();
    find('#source').textContent = header.session_label + ' · ' + header.tick_hz + ' Hz';
    find('#range').textContent = visible.length ? 'Ticks ' + visible[0].tick + '–' + visible[visible.length - 1].tick : 'Empty trace';
    const colors = palette();
    const dictionary = new Map(header.components.map((entry, i) => [entry.id, { ...entry, color: colors[i % colors.length] }]));
    const color = (id: string) => dictionary.get(id)?.color ?? colors[0];
    const name = (id: string) => dictionary.get(id)?.name ?? id;
    const legend = find('#legend');
    legend.replaceChildren();
    const ids = new Set(visible.flatMap(f => f.components.map(c => c.component)));
    for (const id of ids) legend.append(element('span', name(id), color(id)));
    pick = draw(canvas, visible, selected - start, color);
    const f = frames[selected];
    const table = find('tbody'), fields = find('#fields'), events = find('#events');
    table.replaceChildren(); fields.replaceChildren(); events.replaceChildren();
    find('#selected').textContent = f ? 'Tick ' + f.tick : 'No tick selected';
    find('#summary').textContent = f ? f.total_bits + ' bits · ' + Math.ceil(Number(f.total_bits) / 8) + ' B' : '';
    find('#details').textContent = '';
    if (!f) return;
    const loss = f.packet_loss_ppm == null ? '—' : f.packet_loss_ppm / 10000 + '%';
    find('#details').textContent = [f.timestamp_us + ' µs', 'Loss ' + loss, 'Jitter ' + (f.jitter_us ?? '—') + ' µs',
      'Delay ' + f.input_delay_ticks + ' ticks', f.reconcile_wakes + ' wakes', f.budget_drops + ' drops'].join(' · ');
    const labels = find('thead').querySelectorAll('th');
    for (const c of f.components) {
      const row = element('tr', '');
      const id = c.component;
      const reference = c.max_record_bits * c.record_count;
      const saved = reference ? (100 * (1 - c.total_bits / reference)).toFixed(1) + '%' : '—';
      row.append(element('td', name(id), color(id)));
      for (const v of [c.record_count, c.full_count, c.delta_count, c.total_bits, Math.ceil(c.total_bits / 8), c.max_record_bits, saved]) {
        const cell = element('td', String(v));
        cell.dataset.label = labels[row.childElementCount].textContent ?? '';
        row.append(cell);
      }
      table.append(row);
      for (const [i, bits] of c.field_bits) {
        const title = name(id) + '.' + (dictionary.get(id)?.field_names[i] ?? i);
        const bar = element('i', '');
        bar.style.setProperty('--color', color(id));
        bar.style.width = Math.min(100, bits / Math.max(1, c.total_bits) * 100) + '%';
        const field = element('div', '');
        field.append(element('span', title), bar, element('span', bits + ' b'));
        fields.append(field);
      }
    }
    if (!fields.childElementCount) fields.textContent = 'No field counters recorded.';
    const kinds = new Map([['Rollback1', 'Replay'], ['Rollback2', 'Abort'], ['Reconcile3', 'Correction'],
      ['Rollback4', 'Desync'], ['Bandwidth5', 'Budget drop']]);
    for (const e of f.events) {
      const kind = kinds.get(e.category + e.kind) ?? 'Marker ' + e.kind;
      events.append(element('div', e.category + ' · ' + kind + ' (' + e.a + ', ' + e.b + ')'));
    }
    if (!events.childElementCount) events.textContent = 'No events at this tick.';
  }

  function choose(index: number) {
    following = false;
    selected = Math.min(trace.frames.length - 1, Math.max(0, index));
    start = Math.max(0, Math.min(start, selected), selected - size() + 1);
    request();
  }
  canvas.onclick = e => choose(start + pick(e.clientX - canvas.getBoundingClientRect().left));
  canvas.onkeydown = e => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault(); choose(selected + (e.key === 'ArrowRight' ? 1 : -1));
  };
  scrub.oninput = () => {
    following = false;
    selected += scrub.valueAsNumber - start;
    start = scrub.valueAsNumber;
    request();
  };
  width.onchange = () => { start = Math.max(0, selected - Math.floor(size() / 2)); request(); };
  button('follow').onclick = () => { following = true; request(); };
  new ResizeObserver(request).observe(canvas);
  new MutationObserver(request).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  function disconnect() {
    generation++;
    stream?.close(); stream = null; paused = false;
    button('pause').textContent = 'Pause';
    button('pause').disabled = button('disconnect').disabled = true;
    button('connect').disabled = false;
    status('Disconnected');
  }
  source.onchange = () => {
    disconnect(); trace = preset(source.value === 'a');
    start = Math.max(0, 48 - Math.floor(size() / 2)); choose(48); status('Drop .rbtrace or .json here');
  };
  async function load(file?: File) {
    if (!file) return;
    const token = ++generation;
    status('Reading capture…');
    try {
      if (file.size > maxBytes) throw new Error('Capture exceeds 32 MiB');
      let result: Trace;
      if (/\.json$/i.test(file.name)) result = parseJson(await file.text());
      else {
        const wasm = await fetch(import.meta.env.BASE_URL.replace(/\/$/, '') + '/wasm/reelback_demo.wasm');
        const { instance } = await WebAssembly.instantiate(await wasm.arrayBuffer());
        result = decodeTrace(new Uint8Array(await file.arrayBuffer()), instance.exports as unknown as HashApi);
      }
      if (generation !== token) return;
      disconnect(); trace = result; source.value = 'other';
      start = 0; choose(0); status(file.name);
    } catch (e) {
      if (generation === token) status('Cannot read capture · ' + String(e), true);
    }
  }
  button('upload').onclick = () => input('file').click();
  input('file').onchange = () => { void load(input('file').files?.[0]); input('file').value = ''; };
  root.ondragover = e => { e.preventDefault(); root.classList.add('drag'); };
  root.ondragleave = () => root.classList.remove('drag');
  root.ondrop = e => { e.preventDefault(); root.classList.remove('drag'); void load(e.dataTransfer?.files[0]); };
  button('live').onclick = () => {
    const box = find('#connection'); box.hidden = !box.hidden;
    button('live').setAttribute('aria-expanded', String(!box.hidden));
  };
  button('connect').onclick = () => {
    disconnect();
    try {
      const url = new URL(input('url').value);
      if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Use an HTTP stream URL');
      const live = new EventSource(url);
      stream = live;
      button('connect').disabled = true;
      button('pause').disabled = button('disconnect').disabled = false;
      status('Connecting…');
      live.onerror = () => {
        if (live !== stream) return;
        if (live.readyState === EventSource.CLOSED) disconnect();
        status(live.readyState === EventSource.CLOSED ? 'Connection closed' : 'Reconnecting…', true);
      };
      function receive(type: string, handle: (data: string) => void) {
        live.addEventListener(type, e => {
          if (live !== stream) return;
          try { handle((e as MessageEvent).data); }
          catch { disconnect(); status('Invalid stream ' + type, true); }
        });
      }
      receive('header', data => {
        const header = validateHeader(JSON.parse(data));
        trace = { header, frames: [] }; following = true; source.value = 'other';
        status(paused ? 'Paused' : 'Live'); request();
      });
      receive('frame', data => {
        if (paused) return;
        const frame: Frame = validateFrame(JSON.parse(data));
        trace.frames.push(frame);
        if (trace.frames.length > 3600) {
          trace.frames.shift(); start = Math.max(0, start - 1); selected = Math.max(0, selected - 1);
        }
        request();
      });
    } catch { status('Enter a valid HTTP stream URL', true); }
  };
  button('pause').onclick = () => {
    paused = !paused; button('pause').textContent = paused ? 'Resume' : 'Pause';
    status(paused ? 'Paused · incoming frames skipped' : 'Live');
  };
  button('disconnect').onclick = disconnect;
  button('clear').onclick = () => { generation++; trace.frames = []; following = true; source.value = 'other'; request(); };
  window.addEventListener('pagehide', disconnect, { once: true });
  request();
}
