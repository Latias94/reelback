import { decodeTrace, maxBytes, parseJson, validateFrame, validateHeader } from './rbtrace';
import type { Trace, Frame, Header, HashApi } from './rbtrace';
import { preset } from './netdbg-presets';
import { draw, palette } from './netdbg-chart';

const fieldLimit = 256, eventLimit = 500;
const byteCount = (frame: Frame) => (BigInt(frame.total_bits) + 7n) / 8n;
const totalBytes = (trace: Trace) => trace.frames.reduce((sum, f) => sum + byteCount(f), 0n);
let hashPromise: Promise<HashApi> | undefined;

async function loadHashApi(): Promise<HashApi> {
  const response = await fetch(import.meta.env.BASE_URL.replace(/\/$/, '') + '/wasm/reelback_demo.wasm');
  if (!response.ok) throw new Error('Cannot load trace verifier (HTTP ' + response.status + ')');
  const { instance } = await WebAssembly.instantiate(await response.arrayBuffer());
  return instance.exports as unknown as HashApi;
}

async function readCapture(file: File): Promise<Trace> {
  if (file.size > maxBytes) throw new Error('Capture exceeds 32 MiB');
  const bytes = new Uint8Array(await file.arrayBuffer());
  const decoder = new TextDecoder('utf-8', { fatal: true });
  if (bytes.length >= 8 && String.fromCharCode(...bytes.subarray(0, 8)) === 'RBTRC01\0') {
    hashPromise ??= loadHashApi().catch(error => { hashPromise = undefined; throw error; });
    return decodeTrace(bytes, await hashPromise);
  }
  const text = decoder.decode(bytes);
  if (!text.trimStart().startsWith('{')) throw new Error('Expected RBTRC01 or a JSON object');
  return parseJson(text);
}

function element(tag: string, text: string, tint?: string) {
  const node = document.createElement(tag);
  node.textContent = text;
  if (tint) {
    node.className = 'chip';
    node.style.setProperty('--color', tint);
  }
  return node;
}

export function initNetDbg(root: HTMLElement) {
  const listeners = new AbortController();
  function on<K extends keyof HTMLElementEventMap>(target: HTMLElement, event: K, handler: (e: HTMLElementEventMap[K]) => void) {
    target.addEventListener(event, handler, { signal: listeners.signal });
  }
  const find = <T extends HTMLElement = HTMLElement>(selector: string) => root.querySelector<T>(selector)!;
  const input = (id: string) => find<HTMLInputElement>('#' + id);
  const button = (id: string) => find<HTMLButtonElement>('#' + id);
  const canvas = find<HTMLCanvasElement>('canvas');
  const source = find<HTMLSelectElement>('#preset');
  const width = find<HTMLSelectElement>('#width');
  const scrub = input('scrub');
  const indicator = find('#status');
  const status = (message: string, error = false) => {
    if (indicator.textContent !== message) indicator.textContent = message;
    indicator.classList.toggle('error', error);
  };
  if (source.value === 'other') source.value = 'b';
  let trace = preset(source.value === 'a');
  let bytes = totalBytes(trace);
  function replaceTrace(next: Trace) {
    trace = next;
    bytes = totalBytes(trace);
  }
  let start = 0, selected = 48, following = false;
  let pick = (_x: number) => 0;
  let stream: EventSource | null = null;
  let streamListeners: AbortController | undefined;
  let pendingHeader: Header | undefined;
  let paused = false;
  let pending: number | undefined;
  let generation = 0;
  const size = () => Number(width.value);
  const lastStart = () => Math.max(0, trace.frames.length - size());
  const request = () => { if (!listeners.signal.aborted) pending ??= requestAnimationFrame(render); };

  function render() {
    pending = undefined;
    const { header, frames } = trace;
    if (following) { start = lastStart(); selected = frames.length - 1; }
    start = Math.min(start, lastStart());
    const visible = frames.slice(start, start + size());
    selected = Math.max(start, Math.min(selected, start + visible.length - 1));
    scrub.max = String(lastStart());
    scrub.value = String(start);
    scrub.disabled = !lastStart();
    find('#source').textContent = header.session_label + ' · ' + header.tick_hz + ' Hz · ' + bytes + ' B total';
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
    find('#summary').textContent = f ? f.total_bits + ' bits · ' + byteCount(f) + ' B' : '';
    find('#details').textContent = '';
    if (!f) return;
    const loss = f.packet_loss_ppm == null ? '—' : f.packet_loss_ppm / 10000 + '%';
    find('#details').textContent = [f.timestamp_us + ' µs', 'Loss ' + loss, 'Jitter ' + (f.jitter_us ?? '—') + ' µs',
      'Delay ' + f.input_delay_ticks + ' ticks', f.reconcile_wakes + ' wakes', f.budget_drops + ' drops'].join(' · ');
    const labels = find('thead').querySelectorAll('th');
    let fieldCount = 0;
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
      fieldCount += c.field_bits.length;
      for (const [i, bits] of c.field_bits) {
        if (fields.childElementCount >= fieldLimit) break;
        const title = name(id) + '.' + (dictionary.get(id)?.field_names[i] ?? i);
        const bar = element('i', '');
        bar.style.setProperty('--color', color(id));
        bar.style.width = Math.min(100, bits / Math.max(1, c.total_bits) * 100) + '%';
        const field = element('div', '');
        field.append(element('span', title), bar, element('span', bits + ' b'));
        fields.append(field);
      }
    }
    if (fieldCount > fieldLimit) fields.append(element('div', '+' + (fieldCount - fieldLimit) + ' more'));
    if (!fields.childElementCount) fields.textContent = 'No field counters recorded.';
    const kinds = new Map([['Rollback1', 'Replay'], ['Rollback2', 'Abort'], ['Reconcile3', 'Correction'],
      ['Rollback4', 'Desync'], ['Bandwidth5', 'Budget drop']]);
    for (const e of f.events.slice(0, eventLimit)) {
      const kind = kinds.get(e.category + e.kind) ?? 'Marker ' + e.kind;
      events.append(element('div', e.category + ' · ' + kind + ' (' + e.a + ', ' + e.b + ')'));
    }
    if (f.events.length > eventLimit) events.append(element('div', '+' + (f.events.length - eventLimit) + ' more'));
    if (!events.childElementCount) events.textContent = 'No events at this tick.';
  }

  function choose(index: number) {
    following = false;
    selected = Math.min(trace.frames.length - 1, Math.max(0, index));
    start = Math.max(0, Math.min(start, selected), selected - size() + 1);
    request();
  }
  on(canvas, 'click', e => choose(start + pick(e.clientX - canvas.getBoundingClientRect().left)));
  on(canvas, 'keydown', e => {
    if (e.key !== 'ArrowLeft' && e.key !== 'ArrowRight') return;
    e.preventDefault(); choose(selected + (e.key === 'ArrowRight' ? 1 : -1));
  });
  on(scrub, 'input', () => {
    following = false;
    selected += scrub.valueAsNumber - start;
    start = scrub.valueAsNumber;
    request();
  });
  on(width, 'change', () => { start = Math.max(0, selected - Math.floor(size() / 2)); request(); });
  on(button('follow'), 'click', () => { following = true; request(); });
  const resize = new ResizeObserver(request);
  resize.observe(canvas);
  const theme = new MutationObserver(request);
  theme.observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });

  function disconnect() {
    generation++;
    streamListeners?.abort(); streamListeners = undefined;
    pendingHeader = undefined;
    stream?.close(); stream = null; paused = false;
    button('pause').textContent = 'Pause';
    button('pause').disabled = button('disconnect').disabled = true;
    button('connect').disabled = false;
    status('Disconnected');
  }
  on(source, 'change', () => {
    disconnect(); replaceTrace(preset(source.value === 'a'));
    start = Math.max(0, 48 - Math.floor(size() / 2)); choose(48); status('Drop .rbtrace or .json here');
  });
  async function load(file?: File) {
    if (!file) return;
    const token = ++generation;
    status('Reading capture…');
    try {
      const result = await readCapture(file);
      if (generation !== token) return;
      disconnect(); replaceTrace(result); source.value = 'other';
      start = 0; choose(0); status(file.name);
    } catch (e) {
      if (generation === token) status('Cannot read capture · ' + String(e), true);
    }
  }
  on(button('upload'), 'click', () => input('file').click());
  on(input('file'), 'change', () => { void load(input('file').files?.[0]); input('file').value = ''; });
  on(root, 'dragover', e => { e.preventDefault(); root.classList.add('drag'); });
  on(root, 'dragleave', () => root.classList.remove('drag'));
  on(root, 'drop', e => { e.preventDefault(); root.classList.remove('drag'); void load(e.dataTransfer?.files[0]); });
  on(button('live'), 'click', () => {
    const box = find('#connection'); box.hidden = !box.hidden;
    button('live').setAttribute('aria-expanded', String(!box.hidden));
  });
  function applyPendingHeader() {
    if (!pendingHeader || paused) return;
    replaceTrace({ header: pendingHeader, frames: [] });
    pendingHeader = undefined;
    following = true; source.value = 'other';
    status('Live'); request();
  }
  on(button('connect'), 'click', () => {
    disconnect();
    try {
      const url = new URL(input('url').value);
      if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Use an HTTP stream URL');
      const live = new EventSource(url);
      stream = live;
      button('connect').disabled = true;
      button('pause').disabled = button('disconnect').disabled = false;
      status('Connecting…');
      streamListeners = new AbortController();
      const { signal } = streamListeners;
      live.addEventListener('error', () => {
        if (live !== stream) return;
        if (live.readyState === EventSource.CLOSED) disconnect();
        status(live.readyState === EventSource.CLOSED ? 'Connection closed' : 'Reconnecting…', true);
      }, { signal });
      function receive(type: string, handle: (data: string) => void) {
        live.addEventListener(type, e => {
          if (live !== stream) return;
          try { handle((e as MessageEvent).data); }
          catch { disconnect(); status('Invalid stream ' + type, true); }
        }, { signal });
      }
      receive('header', data => {
        pendingHeader = validateHeader(JSON.parse(data));
        if (paused) status('Paused · incoming frames skipped');
        else applyPendingHeader();
      });
      receive('frame', data => {
        if (paused) return;
        const frame: Frame = validateFrame(JSON.parse(data));
        status('Live');
        trace.frames.push(frame);
        bytes += byteCount(frame);
        if (trace.frames.length > 3600) {
          bytes -= byteCount(trace.frames.shift()!);
          start = Math.max(0, start - 1); selected = Math.max(0, selected - 1);
        }
        request();
      });
    } catch { status('Enter a valid HTTP stream URL', true); }
  });
  on(button('pause'), 'click', () => {
    paused = !paused; button('pause').textContent = paused ? 'Resume' : 'Pause';
    applyPendingHeader();
    status(paused ? 'Paused · incoming frames skipped' : 'Live');
  });
  on(button('disconnect'), 'click', disconnect);
  on(button('clear'), 'click', () => {
    generation++; replaceTrace({ header: trace.header, frames: [] });
    following = true; source.value = 'other';
    status(paused ? 'Paused · incoming frames skipped' : stream ? 'Live' : 'Cleared');
    request();
  });
  window.addEventListener('pagehide', disconnect, { signal: listeners.signal });
  request();
  return function destroy() {
    disconnect();
    listeners.abort();
    resize.disconnect();
    theme.disconnect();
    if (pending !== undefined) cancelAnimationFrame(pending);
  };
}
