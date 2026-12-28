import { demoText } from './demo-text';

const t = demoText(document.documentElement.lang);
const hex = (word) => (word >>> 0).toString(16).padStart(8, '0');

const PRESETS = {
  lan: { rtt: 10, loss: 0, mtu: 1150 },
  wifi: { rtt: 60, loss: 1, mtu: 600 },
  chaos: { rtt: 120, loss: 5, mtu: 340 },
  cell: { rtt: 240, loss: 12, mtu: 280 },
};

const SCENE_META = [
  {
    metricLabel: t('Heals', '恢复次数'),
    actionText: t('Teleport Cut', '瞬移'),
    showResync: true,
    hint: t('Drag inside arena to steer hero · Dashed = Authoritative Server · Solid = Interpolated Client', '拖动控制角色 · 虚线代表服务端，实线代表客户端插值结果'),
  },
  {
    metricLabel: t('Replays', '回放步数'),
    actionText: t('Inject Dash Burst', '注入冲刺输入'),
    showResync: false,
    hint: t('Peer 0 (solid teal) vs Peer 1 (dashed amber) replaying late SimNet inputs to bit-exact BLAKE3 parity', '玩家 0（青色实线）和玩家 1（橙色虚线）回放迟到输入，核对 BLAKE3 摘要'),
  },
  {
    metricLabel: t('Min Sends', '最少发送次数'),
    actionText: t('Teleport Cut', '瞬移'),
    showResync: false,
    hint: t('24 entities under tight MTU · Growing halos = accumulated starvation priority · Teal rays = packed this tick', '24 个实体 · 光环越大，优先级越高 · 青色射线表示本 tick 已打包'),
  },
];

function paint(canvas, api, sceneId) {
  const ctx = canvas.getContext('2d');
  const { width: w, height: h } = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  const cw = Math.round(w * ratio);
  const ch = Math.round(h * ratio);
  if (!cw || !ch) return;
  if (canvas.width !== cw || canvas.height !== ch) {
    canvas.width = cw;
    canvas.height = ch;
  }
  ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
  ctx.clearRect(0, 0, w, h);

  // Arena world spans x in [-9.2, 9.2], y in [-5.6, 6.2].
  const scale = Math.min(w / 18.4, h / 12.2);
  const toX = (x) => w * 0.5 + x * scale;
  const toY = (y) => h * 0.52 - y * scale;

  // Subtle background grid inside arena.
  ctx.strokeStyle = '#122430';
  ctx.lineWidth = 1;
  ctx.beginPath();
  for (let gx = -8; gx <= 8; gx += 2) {
    ctx.moveTo(toX(gx), toY(-4.8));
    ctx.lineTo(toX(gx), toY(4.8));
  }
  for (let gy = -4; gy <= 4; gy += 2) {
    ctx.moveTo(toX(-8.2), toY(gy));
    ctx.lineTo(toX(8.2), toY(gy));
  }
  ctx.stroke();

  // Top bridge labels for Mode B / Mode A.
  if (sceneId === 0 || sceneId === 1) {
    ctx.font = '600 11px SFMono-Regular, Consolas, monospace';
    ctx.fillStyle = '#89b4c4';
    ctx.textAlign = 'right';
    ctx.fillText(sceneId === 0 ? t('SERVER', '服务端') : t('PEER 0', '玩家 0'), toX(-7.0), toY(5.45) + 4);
    ctx.textAlign = 'left';
    ctx.fillText(sceneId === 0 ? t('CLIENT', '客户端') : t('PEER 1', '玩家 1'), toX(7.0), toY(5.45) + 4);
  }

  api.render_frame();
  const mem = api.memory.buffer;
  const f = new Float32Array(mem);
  const u = new Uint32Array(mem);

  // Draw lines (stride 5: x0, y0, x1, y1, rgba).
  const lStart = api.line_buf_ptr() / 4;
  const lCount = api.line_count();
  ctx.lineWidth = 1.4;
  ctx.setLineDash([]);
  for (let i = 0; i < lCount; i++) {
    const base = lStart + i * 5;
    ctx.strokeStyle = '#' + hex(u[base + 4]);
    ctx.beginPath();
    ctx.moveTo(toX(f[base]), toY(f[base + 1]));
    ctx.lineTo(toX(f[base + 2]), toY(f[base + 3]));
    ctx.stroke();
  }

  // Draw circles (stride 6: x, y, r, fill, stroke, flags).
  const cStart = api.circle_buf_ptr() / 4;
  const cCount = api.circle_count();
  for (let i = 0; i < cCount; i++) {
    const base = cStart + i * 6;
    const cx = toX(f[base]);
    const cy = toY(f[base + 1]);
    const r = Math.max(2, f[base + 2] * scale);
    const fill = u[base + 3];
    const stroke = u[base + 4];
    const flags = u[base + 5];

    ctx.beginPath();
    ctx.arc(cx, cy, r, 0, Math.PI * 2);
    if ((flags & 2) !== 0 && (fill & 0xff) !== 0) {
      ctx.fillStyle = '#' + hex(fill);
      ctx.fill();
    }
    if ((stroke & 0xff) !== 0) {
      ctx.setLineDash((flags & 1) !== 0 ? [4, 4] : []);
      ctx.lineWidth = (flags & 1) !== 0 ? 1.5 : 1.7;
      ctx.strokeStyle = '#' + hex(stroke);
      ctx.stroke();
    }
  }
  ctx.setLineDash([]);
}

class NetcodeLab extends HTMLElement {
  async connectedCallback() {
    const q = (sel) => this.querySelector(sel);
    const canvas = q('canvas');
    const sceneSel = q('[data-scene]');
    const presetSel = q('[data-preset]');
    const rttSlider = q('[data-rtt-slider]');
    const lossSlider = q('[data-loss-slider]');
    const mtuSlider = q('[data-mtu-slider]');
    const status = q('.loading');
    const playBtn = q('[data-play]');
    const stepBtn = q('[data-step]');
    const resetBtn = q('[data-reset]');
    const actionBtn = q('[data-action]');
    const resyncBtn = q('[data-resync]');
    const hintEl = q('.hint');
    const mini = this.classList.contains('mini');

    let api;
    try {
      const res = await fetch('/reelback/wasm/reelback_demo.wasm');
      if (!res.ok) throw new Error(res.statusText);
      api = (await WebAssembly.instantiate(await res.arrayBuffer(), {})).instance.exports;
    } catch (err) {
      status.hidden = false;
      status.textContent = t('Failed to load reelback_demo.wasm', '无法加载 reelback_demo.wasm');
      console.error(err);
      return;
    }
    if (!this.isConnected) return;
    status.hidden = true;

    let sceneId = 0;
    let running = !matchMedia('(prefers-reduced-motion: reduce)').matches;
    let visible = true;
    let lastTs = 0;
    let accMs = 0;
    let dragging = false;

    const syncSceneChrome = () => {
      const meta = SCENE_META[sceneId] || SCENE_META[0];
      q('[data-metric-label]').textContent = meta.metricLabel;
      actionBtn.textContent = meta.actionText;
      actionBtn.hidden = sceneId === 2;
      resyncBtn.hidden = !meta.showResync || mini;
      if (hintEl) hintEl.textContent = meta.hint;
      // Disable inactive network controls per scenario so UI sliders always reflect live state.
      if (presetSel) presetSel.disabled = sceneId === 2;
      if (rttSlider) rttSlider.disabled = sceneId === 2;
      if (lossSlider) lossSlider.disabled = sceneId === 2;
      if (mtuSlider) mtuSlider.disabled = sceneId === 1;
    };

    const syncTelemetry = () => {
      q('[data-tick]').textContent = String(api.get_tick());
      q('[data-rtt]').textContent = sceneId === 2 ? '0 ms' : `${api.get_rtt_ms()} ms`;
      const bitsX100 = api.get_bits_per_record_x100();
      q('[data-bits]').textContent =
        sceneId === 1 ? '9 B/input' : `${(bitsX100 / 100).toFixed(1)} b/rec`;
      q('[data-metric]').textContent = String(api.get_rollbacks());
      let matchBadge = '';
      if (sceneId === 1) {
        const st = typeof api.get_digest_status === 'function' ? api.get_digest_status() : api.get_digest_match();
        matchBadge = ['SYNC ', 'OK ', 'DESYNC ', 'STALL ', 'RESET INPUT', 'RESET LINK', 'RESET HISTORY'][st] ?? 'RESET';
        if (st >= 4) {
          q('[data-digest]').textContent = matchBadge;
          return;
        }
      }
      q('[data-digest]').textContent =
        matchBadge + hex(api.get_digest_hi()).slice(0, 6) + hex(api.get_digest_lo()).slice(0, 4);
    };

    const applyParams = () => {
      const rtt = Number(rttSlider?.value ?? 120);
      const loss = Number(lossSlider?.value ?? 5);
      const mtu = Number(mtuSlider?.value ?? 340);
      if (q('[data-rtt-val]')) q('[data-rtt-val]').textContent = `${rtt} ms`;
      if (q('[data-loss-val]')) q('[data-loss-val]').textContent = `${loss}%`;
      if (q('[data-mtu-val]')) q('[data-mtu-val]').textContent = `${mtu} B`;
      api.set_network_params(rtt, loss, mtu);
      paint(canvas, api, sceneId);
      syncTelemetry();
    };

    const loadScene = (id) => {
      sceneId = Number(id) || 0;
      const rtt = Number(rttSlider?.value ?? 120);
      const loss = Number(lossSlider?.value ?? 5);
      const mtu = Number(mtuSlider?.value ?? 340);
      if (q('[data-rtt-val]')) q('[data-rtt-val]').textContent = `${rtt} ms`;
      if (q('[data-loss-val]')) q('[data-loss-val]').textContent = `${loss}%`;
      if (q('[data-mtu-val]')) q('[data-mtu-val]').textContent = `${mtu} B`;
      api.set_network_params(rtt, loss, mtu);
      api.init_scene(sceneId);
      syncSceneChrome();
      paint(canvas, api, sceneId);
      syncTelemetry();
    };

    const setSteerFromPointer = (ev) => {
      if (sceneId !== 0) return;
      const rect = canvas.getBoundingClientRect();
      const nx = ((ev.clientX - rect.left) / rect.width) * 2 - 1;
      const ny = -(((ev.clientY - rect.top) / rect.height) * 2 - 1);
      api.set_steer(nx, ny);
    };

    canvas.addEventListener('pointerdown', (ev) => {
      dragging = true;
      canvas.setPointerCapture(ev.pointerId);
      setSteerFromPointer(ev);
    });
    canvas.addEventListener('pointermove', (ev) => {
      if (dragging) setSteerFromPointer(ev);
    });
    const endDrag = () => {
      dragging = false;
      api.set_steer(0, 0);
    };
    canvas.addEventListener('pointerup', endDrag);
    canvas.addEventListener('pointercancel', endDrag);

    sceneSel?.addEventListener('change', () => loadScene(sceneSel.value));
    presetSel?.addEventListener('change', () => {
      const p = PRESETS[presetSel.value];
      if (!p) return;
      if (rttSlider) rttSlider.value = String(p.rtt);
      if (lossSlider) lossSlider.value = String(p.loss);
      if (mtuSlider) mtuSlider.value = String(p.mtu);
      applyParams();
    });
    for (const slider of [rttSlider, lossSlider, mtuSlider]) {
      slider?.addEventListener('change', applyParams);
      slider?.addEventListener('input', () => {
        if (q('[data-rtt-val]')) q('[data-rtt-val]').textContent = `${rttSlider.value} ms`;
        if (q('[data-loss-val]')) q('[data-loss-val]').textContent = `${lossSlider.value}%`;
        if (q('[data-mtu-val]')) q('[data-mtu-val]').textContent = `${mtuSlider.value} B`;
      });
    }

    playBtn?.addEventListener('click', () => {
      running = !running;
      playBtn.textContent = running ? t('Pause', '暂停') : t('Play', '播放');
      lastTs = 0;
    });
    stepBtn?.addEventListener('click', () => {
      running = false;
      if (playBtn) playBtn.textContent = t('Play', '播放');
      api.step_scene();
      paint(canvas, api, sceneId);
      syncTelemetry();
    });
    resetBtn?.addEventListener('click', () => {
      api.reset_scene();
      paint(canvas, api, sceneId);
      syncTelemetry();
    });
    actionBtn?.addEventListener('click', () => {
      api.trigger_teleport();
    });
    resyncBtn?.addEventListener('click', () => {
      api.trigger_baseline_resync();
    });

    const io = new IntersectionObserver((entries) => {
      visible = entries.some((e) => e.isIntersecting);
      if (visible) lastTs = 0;
    });
    io.observe(this);

    loadScene(0);
    if (playBtn) playBtn.textContent = running ? t('Pause', '暂停') : t('Play', '播放');

    const tickLoop = (ts) => {
      if (!this.isConnected) {
        io.disconnect();
        return;
      }
      if (running && visible) {
        if (lastTs > 0) {
          accMs = Math.min(accMs + (ts - lastTs), 80);
          let stepped = false;
          while (accMs >= 16.667) {
            api.step_scene();
            accMs -= 16.667;
            stepped = true;
          }
          if (stepped) {
            paint(canvas, api, sceneId);
            syncTelemetry();
          }
        }
        lastTs = ts;
      }
      requestAnimationFrame(tickLoop);
    };
    requestAnimationFrame(tickLoop);
  }
}

if (!customElements.get('netcode-lab')) {
  customElements.define('netcode-lab', NetcodeLab);
}
