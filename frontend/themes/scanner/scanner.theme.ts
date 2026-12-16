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
    '--color-background-body': ['#f7f8fa', '#0d0e11'],
    '--color-background-surface': ['#ffffff', '#111216'],
    '--color-background-card': ['#ffffff', '#16181d'],
    '--color-background-popover': ['#ffffff', '#1c1e24'],
    '--color-background-muted': ['#f2f3f5', '#090a0c'],
    '--color-syntax-background': ['#f6f7f9', '#0c0d10'],
    '--color-neutral': ['#e8eaef', '#22252d'],
    '--color-overlay-hover': ['#0f172a08', '#ffffff0a'],
    '--color-overlay-pressed': ['#0f172a12', '#ffffff14'],
    '--color-text-primary': ['#111318', '#f3f4f6'],
    '--color-text-secondary': ['#575d69', '#8e95a2'],
    '--color-icon-primary': ['#111318', '#f3f4f6'],
    '--color-icon-secondary': ['#575d69', '#8e95a2'],
    '--color-accent': ['#181c24', '#e5e7eb'],
    '--color-text-accent': ['#181c24', '#e5e7eb'],
    '--color-icon-accent': ['#181c24', '#e5e7eb'],
    '--color-on-accent': ['#ffffff', '#0d0e11'],
    '--color-accent-muted': ['#e5e7ec', '#272a33'],
    '--color-border': ['#0f172a12', '#ffffff12'],
    '--color-border-emphasized': ['#0f172a24', '#ffffff24'],
    '--color-error': ['#d92d20', '#ff5a52'],
    '--color-icon-error': ['#ff3b30', '#ff453a'],
    '--color-on-error': ['#ffffff', '#0d0e11'],
    '--color-error-muted': ['#fef2f2', '#33181c'],
    '--color-on-error-muted': ['#9f1219', '#fda4af'],
    '--color-text-error': ['#b42318', '#fda4af'],
    '--color-icon-warning': ['#cf6a00', '#ff9f0a'],
    '--color-warning-muted': ['#fef6e0', '#382c12'],
    '--color-on-warning-muted': ['#664500', '#f6d475'],
    '--color-text-warning': ['#7c5300', '#f6d475'],
    '--color-info-muted': ['#edf4ff', '#1c2638'],
    '--color-on-info-muted': ['#144272', '#a8ccff'],
    '--color-text-info': ['#144272', '#93c5fd'],
    '--color-success-muted': ['#eaf6ec', '#162d20'],
    '--color-on-success-muted': ['#115826', '#8fda9f'],
    '--color-background-red': ['#fef2f2', '#33181c'],
    '--color-border-red': ['#fecaca', '#6b252e'],
    '--color-icon-red': ['#b42318', '#fda4af'],
    '--color-text-red': ['#b42318', '#fda4af'],
    '--color-background-green': ['#eaf6ec', '#162d20'],
    '--color-border-green': ['#bae0c2', '#2f6540'],
    '--color-icon-green': ['#115826', '#8fda9f'],
    '--color-text-green': ['#115826', '#8fda9f'],
    '--color-background-purple': ['#eef2ff', '#1b2242'],
    '--color-border-purple': ['#c7d2fe', '#364482'],
    '--color-icon-purple': ['#3730a3', '#a5b4fc'],
    '--color-text-purple': ['#3730a3', '#a5b4fc'],
    '--color-background-orange': ['#fff3e6', '#332010'],
    '--color-border-orange': ['#f9c99a', '#6b421c'],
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
        backgroundColor: 'var(--color-background-muted)',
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
      base: {},
      selected: {
        backgroundColor: 'var(--color-info-muted)',
        color: 'var(--color-text-primary)',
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
        borderRadius: '6px',
        fontWeight: '600',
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
    'segmented-control': {
      base: {
        borderRadius: 'var(--radius-full)',
        padding: '3px',
        backgroundColor: 'var(--color-neutral)',
      },
    },
    'segmented-control-item': {
      base: {
        borderRadius: 'var(--radius-full)',
        minHeight: '26px',
        height: 'auto',
        paddingBlock: '3px',
        fontWeight: '500',
      },
      selected: {
        backgroundColor: 'var(--color-background-card)',
        color: 'var(--color-text-primary)',
        fontWeight: '600',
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
