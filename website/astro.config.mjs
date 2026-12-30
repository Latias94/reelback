import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

function api(crate, description, translation) {
  return {
    label: `${crate} · ${description} ↗`,
    translations: { 'zh-CN': `${crate} · ${translation} ↗` },
    link: `https://frankorz.com/reelback/api/${crate}/`,
  };
}

export default defineConfig({
  site: 'https://frankorz.com',
  base: '/reelback',
  integrations: [
    starlight({
      title: 'Reelback',
      description: 'Engine-agnostic, Sans-IO multiplayer synchronization, rollback, and state replication microkernel in Rust.',
      defaultLocale: 'root',
      locales: {
        root: { label: 'English', lang: 'en' },
        'zh-cn': { label: '简体中文', lang: 'zh-CN' },
      },
      favicon: '/mark.svg',
      logo: {
        dark: './src/mark-dark.svg',
        light: './src/mark-light.svg',
        replacesTitle: false,
      },
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/Latias94/reelback' },
      ],
      customCss: ['./src/theme.css'],
      routeMiddleware: './src/starlightRouteData.ts',
      components: { ThemeProvider: './src/components/ThemeProvider.astro' },
      sidebar: [
        {
          label: 'Getting Started',
          translations: { 'zh-CN': '快速上手' },
          items: [
            'getting-started/installation',
            'getting-started/quickstart-room',
          ],
        },
        {
          label: 'Wire & Transports',
          translations: { 'zh-CN': '协议与传输' },
          items: [
            'protocol/wire-and-schemas',
            'protocol/three-lane-transports',
            'protocol/fallback-and-wan-tuning',
          ],
        },
        {
          label: 'Sync & Rollback',
          translations: { 'zh-CN': '同步与回滚' },
          items: [
            'sync/modes-and-presets',
            'sync/rollback-and-reconcile',
            'sync/priority-aoi-and-interpolation',
            'sync/relay-and-migration',
          ],
        },
        {
          label: 'Engine Recipes',
          translations: { 'zh-CN': '引擎接入' },
          items: [
            'recipes/host-best-practices',
            'recipes/troubleshooting',
          ],
        },
        {
          label: 'Benchmarks & Showcase',
          translations: { 'zh-CN': '基准测试与演示' },
          items: [
            'benchmarks/overview',
            'showcase/playground',
            'showcase/netdbg',
          ],
        },
        {
          label: 'API Reference',
          translations: { 'zh-CN': 'API 参考' },
          items: [
            api('reelback', 'Facade & Prelude', '入口与常用导入'),
            api('reelback_core', 'Sync, Rollback & Rooms', '同步、回滚与房间'),
            api('reelback_wire', 'Bit-Codec & Schemas', '位编解码与模式定义'),
            api('reelback_derive', '#[derive(Replicate)]', 'Replicate 派生宏'),
            api('reelback_udp', 'Authenticated UDP', '带认证的 UDP'),
            api('reelback_driver_tokio', 'Tokio Driver Core', 'Tokio 驱动核心'),
            api('reelback_webtransport_native', 'Native QUIC/WT', '原生 QUIC/WT'),
            api('reelback_webtransport_web', 'Browser Wasm WT/WS', '浏览器 Wasm WT/WS'),
            api('reelback_ws', 'Native WebSocket', '原生 WebSocket'),
            api('reelback_webrtc', 'Sans-IO WebRTC', '无 I/O 的 WebRTC'),
            api('reelback_steam', 'Steam SDR', 'Steam 中继网络'),
            api('reelback_relay', 'Mode C Relay', '模式 C 中继'),
            api('reelback_baryx', 'Tier-3 Physics', '三级物理适配'),
            api('reelback_trace', 'NetDbg Trace', 'NetDbg 追踪'),
            api('reelback_simnet', 'Network Conditioner', '弱网模拟'),
          ],
        },
      ],
    }),
  ],
  vite: {
    server: {
      fs: {
        allow: ['..'],
      },
    },
  },
});
