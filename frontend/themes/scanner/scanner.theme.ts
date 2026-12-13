// The scanner theme. `astryx experimental theme editor` wrote this file once and never changes it again.
// The checked settings live in scanner.settings.json and the generated scanner.settings.ts;
// change them with `astryx experimental theme editor set scanner ...`. Add your own changes below: they win over the settings.
import {defineTheme} from '@astryxdesign/core/theme';
import {scannerSettings} from './scanner.settings';

const SANS_FALLBACKS =
  '-apple-system, BlinkMacSystemFont, "Malgun Gothic", "Apple SD Gothic Neo", system-ui, sans-serif';
const MONO_FALLBACKS = 'ui-monospace, Menlo, Consolas, monospace';

export const scannerTheme = defineTheme({
  extends: scannerSettings,
  name: 'scanner',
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
        height: '8px',
        borderRadius: '9999px',
      },
    },
    'progress-bar-fill': {
      base: {
        animationDirection: 'alternate',
        animationDuration: '0.95s',
        animationTimingFunction: 'cubic-bezier(0.42, 0, 0.58, 1)',
      },
    },
    'code-block': {
      base: {
        backgroundColor: 'var(--color-syntax-background)',
        color: 'var(--color-text-primary)',
        borderWidth: '1px',
        borderStyle: 'solid',
        borderColor: 'var(--color-border)',
        borderRadius: '8px',
        fontSize: '0.8125rem',
        lineHeight: '1.55',
      },
    },
    item: {
      selected: {
        backgroundColor: 'var(--color-neutral)',
        color: 'var(--color-text-primary)',
        boxShadow: 'inset 0 0 0 1px var(--color-border)',
      },
    },
    dialog: {
      base: {
        borderStyle: 'solid',
        borderWidth: '1px',
        borderColor: 'var(--color-border)',
      },
    },
  },
});
