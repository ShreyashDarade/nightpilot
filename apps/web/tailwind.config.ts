import forms from '@tailwindcss/forms';
import type { Config } from 'tailwindcss';

const token = (name: string) => `rgb(var(--${name}) / <alpha-value>)`;

export default {
  darkMode: ['class', '[data-theme="dark"]'],
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        void: token('void'),
        canvas: token('base'),
        panel: token('panel'),
        raised: token('raised'),
        line: token('line'),
        fg: token('fg'),
        muted: token('muted'),
        subtle: token('subtle'),
        cyan: { DEFAULT: token('cyan'), text: token('cyan-text'), ink: token('cyan-ink') },
        violet: { DEFAULT: token('violet'), text: token('violet-text'), ink: token('violet-ink') },
        sev: {
          critical: token('sev-critical'),
          high: token('sev-high'),
          medium: token('sev-medium'),
          low: token('sev-low'),
          info: token('sev-info'),
        },
        ok: token('ok'),
        warn: token('warn'),
        danger: token('danger'),
      },
      fontFamily: {
        display: ['"Space Grotesk Variable"', 'Sora', 'system-ui', 'sans-serif'],
        sans: ['"Inter Variable"', 'system-ui', 'sans-serif'],
        mono: ['"JetBrains Mono Variable"', 'ui-monospace', 'monospace'],
      },
      boxShadow: {
        glow: '0 0 0 1px rgb(var(--cyan) / 0.35), 0 0 24px -4px rgb(var(--cyan) / 0.35)',
        'glow-violet': '0 0 0 1px rgb(var(--violet) / 0.35), 0 0 24px -4px rgb(var(--violet) / 0.35)',
        glass: 'inset 0 1px 0 0 rgb(255 255 255 / var(--glass-hi)), 0 8px 32px -12px rgb(0 0 0 / var(--glass-shadow))',
      },
      keyframes: {
        shimmer: { '100%': { transform: 'translateX(100%)' } },
        pulseRing: { '0%': { transform: 'scale(.8)', opacity: '.8' }, '100%': { transform: 'scale(2.2)', opacity: '0' } },
        slideIn: { from: { opacity: '0', transform: 'translateY(-8px)' }, to: { opacity: '1', transform: 'translateY(0)' } },
        scan: { '0%': { transform: 'translateY(-100%)' }, '100%': { transform: 'translateY(100vh)' } },
      },
      animation: {
        shimmer: 'shimmer 1.6s infinite',
        'pulse-ring': 'pulseRing 1.8s cubic-bezier(.2,.6,.3,1) infinite',
        'slide-in': 'slideIn .35s ease-out both',
        scan: 'scan 9s linear infinite',
      },
    },
  },
  plugins: [forms({ strategy: 'class' })],
} satisfies Config;
