/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      borderRadius: {
        xs: 'var(--radius-xs)',
        sm: 'var(--radius-sm)',
        md: 'var(--radius-md)',
        lg: 'var(--radius-lg)',
        xl: 'var(--radius-xl)'
      },
      colors: {
        shell: 'var(--bg-shell)',
        stage: 'var(--bg-stage)',
        window: 'var(--bg-window)',
        inspector: 'var(--bg-inspector)',
        sidebar: 'var(--bg-sidebar)',
        chrome: 'var(--bg-chrome)',
        stone: 'var(--bg-stone)',
        putty: 'var(--bg-putty)',
        hero: {
          DEFAULT: 'var(--bg-hero)',
          ink: 'var(--hero-ink)',
          muted: 'var(--hero-muted)',
          line: 'var(--hero-line)',
          surface: 'var(--hero-surface)'
        },
        card: {
          DEFAULT: 'var(--bg-elevated)',
          foot: 'var(--bg-chrome)'
        },
        subtle: 'var(--bg-subtle)',
        selected: 'var(--bg-selected)',
        navActive: 'var(--bg-nav-active)',
        segTrack: 'var(--bg-seg-track)',
        segActive: 'var(--bg-seg-active)',
        hover: 'var(--bg-hover)',
        input: 'var(--bg-input)',
        popover: 'var(--bg-popover)',
        line: {
          hairline: 'var(--line-hairline)',
          DEFAULT: 'var(--line-default)',
          strong: 'var(--line-strong)'
        },
        ink: {
          primary: 'var(--ink-primary)',
          secondary: 'var(--ink-secondary)',
          tertiary: 'var(--ink-tertiary)',
          onAccent: 'var(--ink-on-accent)',
          btn: 'var(--btn-ink)',
          btnHover: 'var(--btn-ink-hover)',
          onBtn: 'var(--ink-on-btn)'
        },
        accent: {
          DEFAULT: 'var(--accent)',
          hover: 'var(--accent-hover)',
          ink: 'var(--accent-ink)',
          soft: 'var(--accent-soft)',
          mid: 'var(--accent-mid)',
          bd: 'var(--accent-bd)'
        },
        emerald: {
          DEFAULT: 'var(--emerald)',
          soft: 'var(--emerald-soft)'
        },
        violet: {
          DEFAULT: 'var(--violet)',
          soft: 'var(--violet-soft)'
        },
        sky: {
          DEFAULT: 'var(--sky)',
          soft: 'var(--sky-soft)'
        },
        ok: {
          DEFAULT: 'var(--ok)',
          dot: 'var(--ok-dot)',
          soft: 'var(--ok-soft)',
          bd: 'var(--ok-bd)'
        },
        warn: {
          DEFAULT: 'var(--warn)',
          soft: 'var(--warn-soft)',
          bd: 'var(--warn-bd)'
        },
        danger: {
          DEFAULT: 'var(--danger)',
          soft: 'var(--danger-soft)',
          bd: 'var(--danger-bd)'
        }
      },
      fontSize: {
        '2xs': ['11px', { lineHeight: '1.35' }],
        xs: ['12px', { lineHeight: '1.4' }],
        sm: ['13px', { lineHeight: '1.45' }],
        base: ['14px', { lineHeight: '1.5' }],
        lg: ['17px', { lineHeight: '1.25' }],
        xl: ['24px', { lineHeight: '1.12' }],
        '2xl': ['32px', { lineHeight: '1.05' }]
      },
      zIndex: {
        sticky: 'var(--z-sticky)',
        topbar: 'var(--z-topbar)',
        sidebar: 'var(--z-sidebar)',
        popover: 'var(--z-popover)',
        backdrop: 'var(--z-backdrop)',
        modal: 'var(--z-modal)',
        confirm: 'var(--z-confirm)',
        menu: 'var(--z-context-menu)',
        dropdown: 'var(--z-dropdown)',
        toast: 'var(--z-toast)',
        tooltip: 'var(--z-tooltip)'
      }
    }
  },
  plugins: []
}
