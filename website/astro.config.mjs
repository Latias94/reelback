import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

export default defineConfig({
  site: 'https://frankorz.com',
  base: '/reelback',
  integrations: [
    starlight({
      title: 'Reelback',
      description: 'Engine-agnostic, Sans-IO multiplayer synchronization, rollback, and state replication microkernel in Rust.',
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
          items: [
            'getting-started/installation',
            'getting-started/quickstart-room',
          ],
        },
        {
          label: 'Wire & Transports',
          items: [
            'protocol/wire-and-schemas',
            'protocol/three-lane-transports',
          ],
        },
        {
          label: 'Sync & Rollback',
          items: [
            'sync/modes-and-presets',
            'sync/rollback-and-reconcile',
            'sync/priority-aoi-and-interpolation',
          ],
        },
        {
          label: 'Engine Recipes',
          items: [
            'recipes/host-best-practices',
            'recipes/host-best-practices-zh',
            'recipes/troubleshooting',
          ],
        },
        {
          label: 'Benchmarks & Showcase',
          items: [
            'benchmarks/overview',
            'showcase/playground',
            'showcase/netdbg',
          ],
        },
        {
          label: 'API Reference',
          items: [
            { label: 'reelback ↗', link: 'https://frankorz.com/reelback/api/reelback/' },
            { label: 'reelback_core ↗', link: 'https://frankorz.com/reelback/api/reelback_core/' },
            { label: 'reelback_wire ↗', link: 'https://frankorz.com/reelback/api/reelback_wire/' },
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
