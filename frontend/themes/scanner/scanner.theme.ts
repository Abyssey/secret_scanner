// The scanner theme. `astryx experimental theme editor` wrote this file once and never changes it again.
// The checked settings live in scanner.settings.json and the generated scanner.settings.ts;
// change them with `astryx experimental theme editor set scanner ...`. Add your own changes below: they win over the settings.
import {defineTheme} from '@astryxdesign/core/theme';
import {scannerSettings} from './scanner.settings';

const SANS_FALLBACKS =
  '-apple-system, BlinkMacSystemFont, "Segoe UI", "Apple SD Gothic Neo", "Malgun Gothic", system-ui, sans-serif';
const MONO_FALLBACKS =
  'ui-monospace, Menlo, Consolas, "Pretendard", "Malgun Gothic", monospace';

export const scannerTheme = defineTheme({
  extends: scannerSettings,
  name: 'scanner',
  motion: {
    tempo: 0.85,
    character: 'crisp',
  },
  tokens: {
    '--color-background-body': ['#f5f5f7', '#0f0f11'],
    '--color-background-surface': ['#ffffff', '#1c1c1e'],
    '--color-background-card': ['#ffffff', '#222225'],
    '--color-background-popover': ['#ffffff', '#242428'],
    '--color-background-muted': ['#f0f0f3', '#161618'],
    '--color-syntax-background': ['#f5f5f7', '#141416'],
    '--color-neutral': ['#e3e3eb', '#313138'],
    '--color-overlay-hover': ['#0000000a', '#ffffff0d'],
    '--color-overlay-pressed': ['#00000014', '#ffffff18'],
    '--color-text-primary': ['#1d1d1f', '#f5f5f7'],
    '--color-text-secondary': ['#52525b', '#a8a8b3'],
    '--color-icon-primary': ['#1d1d1f', '#f5f5f7'],
    '--color-icon-secondary': ['#52525b', '#a8a8b3'],
    '--color-accent': ['#1e293b', '#e2e8f0'],
    '--color-text-accent': ['#1e293b', '#e2e8f0'],
    '--color-icon-accent': ['#1e293b', '#e2e8f0'],
    '--color-on-accent': ['#ffffff', '#0f172a'],
    '--color-accent-muted': ['#d1d1d6', '#3a3a40'],
    '--color-border': ['#00000014', '#ffffff18'],
    '--color-border-emphasized': ['#00000024', '#ffffff29'],
    '--color-error': ['#d92d20', '#ff5a52'],
    '--color-on-error': ['#ffffff', '#111113'],
    '--color-error-muted': ['#fdecec', '#3d1d20'],
    '--color-on-error-muted': ['#9f1219', '#ffb4ae'],
    '--color-text-error': ['#b42318', '#ff9e98'],
    '--color-warning-muted': ['#fef6e0', '#382c12'],
    '--color-on-warning-muted': ['#664500', '#f6d475'],
    '--color-text-warning': ['#7c5300', '#f6d475'],
    '--color-info-muted': ['#eef4fc', '#1b293b'],
    '--color-on-info-muted': ['#144272', '#a8ccff'],
    '--color-text-info': ['#144272', '#a8ccff'],
    '--color-success-muted': ['#eaf6ec', '#193522'],
    '--color-on-success-muted': ['#115826', '#8fda9f'],
    '--color-background-red': ['#fdecec', '#3d1d20'],
    '--color-border-red': ['#f5c2c2', '#7f2c30'],
    '--color-icon-red': ['#a61b1b', '#ff9e98'],
    '--color-text-red': ['#a61b1b', '#ff9e98'],
    '--color-background-green': ['#eaf6ec', '#193522'],
    '--color-border-green': ['#bae0c2', '#2f6540'],
    '--color-icon-green': ['#115826', '#8fda9f'],
    '--color-text-green': ['#115826', '#8fda9f'],
    '--color-background-purple': ['#f3eefc', '#2b1f42'],
    '--color-border-purple': ['#d8c5f7', '#5b3f8c'],
    '--color-icon-purple': ['#6929c4', '#d4bbff'],
    '--color-text-purple': ['#6929c4', '#d4bbff'],
    '--color-background-orange': ['#fff3e6', '#3a2410'],
    '--color-border-orange': ['#f9c99a', '#7c4a1d'],
    '--color-icon-orange': ['#9a4400', '#ffb870'],
    '--color-text-orange': ['#9a4400', '#ffb870'],
    '--radius-inner': '4px',
    '--radius-element': '6px',
    '--radius-container': '8px',
  },
  adaptations: {
    rules: [
      {
        when: { contrast: 'more' },
        value: {
          tokens: {
            '--color-text-secondary': ['#27272a', '#d4d4dc'],
            '--color-border': ['#0000002e', '#ffffff33'],
            '--color-border-emphasized': ['#00000047', '#ffffff4d'],
          },
        },
      },
      {
        when: { motion: 'reduce' },
        value: {
          components: {
            'progress-bar-fill': {
              base: {
                width: '100%',
                transform: 'none',
                clipPath:
                  'inset(0 var(--scanner-end, 88%) 0 var(--scanner-start, 0%) round 9999px)',
                willChange: 'clip-path',
                animationName: 'scanner-edge-start, scanner-edge-end',
                animationDirection: 'normal, normal',
                animationDuration: '1.2s, 1.2s',
                animationTimingFunction: 'linear, linear',
                animationIterationCount: 'infinite, infinite',
              },
            },
          },
        },
      },
    ],
  },
  typography: {
    scale: {
      base: 14,
      ratio: 1.2,
    },
    body: {
      family: 'Pretendard',
      fallbacks: SANS_FALLBACKS,
    },
    heading: {
      family: 'Pretendard',
      fallbacks: SANS_FALLBACKS,
      weights: {
        '1': '600',
        '2': '600',
        '3': '600',
        '4': '600',
        '5': '600',
        '6': '600',
      },
    },
    code: {
      family: 'ui-monospace',
      fallbacks: MONO_FALLBACKS,
    },
  },
  components: {
    'progress-bar-track': {
      base: {
        height: '6px',
        borderRadius: '9999px',
      },
    },
    'progress-bar-fill': {
      base: {
        width: '100%',
        transform: 'none',
        clipPath:
          'inset(0 var(--scanner-end, 88%) 0 var(--scanner-start, 0%) round 9999px)',
        willChange: 'clip-path',
        animationName: 'scanner-edge-start, scanner-edge-end',
        animationDirection: 'normal, normal',
        animationDuration: '1.2s, 1.2s',
        animationTimingFunction: 'linear, linear',
        animationIterationCount: 'infinite, infinite',
      },
    },
    button: {
      base: {
        borderRadius: 'var(--radius-full)',
      },
    },
    'code-block': {
      base: {
        backgroundColor: 'var(--color-syntax-background)',
        color: 'var(--color-text-primary)',
        borderWidth: '1px',
        borderStyle: 'solid',
        borderColor: 'var(--color-border)',
        borderRadius: 'var(--radius-element)',
        fontSize: '0.8125rem',
        lineHeight: '1.6',
      },
    },
    card: {
      base: {
        borderRadius: 'var(--radius-container)',
      },
      'variant:muted': {
        borderRadius: 'var(--radius-inner)',
        borderWidth: '1px',
        borderStyle: 'solid',
        borderColor: 'var(--color-border)',
      },
    },
    'banner-frame': {
      base: {
        borderRadius: 'var(--radius-element)',
      },
    },
    banner: {
      base: {
        borderRadius: 'var(--radius-element)',
        borderWidth: '1px',
        borderStyle: 'solid',
        borderColor: 'var(--color-border)',
      },
      'status:error': {
        borderColor: 'var(--color-border-red)',
      },
      'status:warning': {
        borderColor: 'var(--color-border-emphasized)',
      },
      'status:info': {
        borderColor: 'var(--color-border)',
      },
      'status:success': {
        borderColor: 'var(--color-border-green)',
      },
    },
    layout: {
      base: {
        backgroundColor: 'var(--color-background-body)',
      },
    },
    'layout-header': {
      base: {
        backgroundColor: 'var(--color-background-surface)',
      },
    },
    'side-nav': {
      base: {
        backgroundColor: 'var(--color-background-body)',
      },
    },
    'side-nav-item': {
      base: {
        borderRadius: 'var(--radius-element)',
      },
    },
    'layout-panel': {
      base: {
        backgroundColor: 'var(--color-background-surface)',
      },
    },
    'layout-content': {
      base: {
        backgroundColor: 'var(--color-background-surface)',
      },
    },
    item: {
      base: {
        borderRadius: 'var(--radius-element)',
      },
      selected: {
        backgroundColor: 'var(--color-info-muted)',
        color: 'var(--color-text-primary)',
        boxShadow: 'inset 0 0 0 1px var(--color-border-emphasized)',
        borderRadius: 'var(--radius-element)',
      },
    },
    'radio-list': {
      base: {
        gap: '4px',
      },
    },
    'radio-list-item': {
      base: {
        paddingBlock: '8px',
        paddingInline: '12px',
        borderRadius: 'var(--radius-inner)',
      },
      selected: {
        backgroundColor: 'var(--color-info-muted)',
        boxShadow: 'inset 0 0 0 1px var(--color-border-emphasized)',
        borderRadius: 'var(--radius-inner)',
      },
    },
    token: {
      base: {
        borderRadius: 'var(--radius-inner)',
      },
    },
    'text-input': {
      base: {
        borderRadius: 'var(--radius-inner)',
      },
    },
    'text-area': {
      base: {
        borderRadius: 'var(--radius-inner)',
      },
    },
    dialog: {
      base: {
        borderRadius: 'var(--radius-container)',
        borderStyle: 'solid',
        borderWidth: '1px',
        borderColor: 'var(--color-border-emphasized)',
      },
    },
    'alert-dialog': {
      base: {
        borderRadius: 'var(--radius-container)',
        borderStyle: 'solid',
        borderWidth: '1px',
        borderColor: 'var(--color-border-emphasized)',
      },
    },
  },
});
