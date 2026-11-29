/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  darkMode: 'class',
  theme: {
    container: { center: true, padding: '1rem', screens: { '2xl': '1280px' } },
    extend: {
      fontFamily: {
        sans: ['Inter', 'ui-sans-serif', 'system-ui', '-apple-system', 'Segoe UI', 'Roboto', 'Helvetica Neue', 'Arial', 'sans-serif'],
        mono: ['"JetBrains Mono"', 'ui-monospace', 'SFMono-Regular', 'Menlo', 'Consolas', 'monospace'],
      },
      colors: {
        // Semantic tokens backed by CSS variables (see src/index.css) — switch with the `dark` class.
        bg: 'rgb(var(--c-bg) / <alpha-value>)',
        surface: 'rgb(var(--c-surface) / <alpha-value>)',
        'surface-2': 'rgb(var(--c-surface-2) / <alpha-value>)',
        border: 'rgb(var(--c-border) / <alpha-value>)',
        fg: 'rgb(var(--c-fg) / <alpha-value>)',
        muted: 'rgb(var(--c-muted) / <alpha-value>)',
        primary: 'rgb(var(--c-primary) / <alpha-value>)',
        'primary-fg': 'rgb(var(--c-primary-fg) / <alpha-value>)',
        'primary-soft': 'rgb(var(--c-primary-soft) / <alpha-value>)',
        accent: 'rgb(var(--c-accent) / <alpha-value>)',
        success: 'rgb(var(--c-success) / <alpha-value>)',
        warning: 'rgb(var(--c-warning) / <alpha-value>)',
        danger: 'rgb(var(--c-danger) / <alpha-value>)',
        ring: 'rgb(var(--c-ring) / <alpha-value>)',
        link: 'rgb(var(--c-link) / <alpha-value>)',
        navy: {
          50: '#eef2fb', 100: '#d9e1f5', 200: '#b3c2ea', 300: '#8099d6', 400: '#4d6cbb',
          500: '#2a4a9c', 600: '#1d3a80', 700: '#162d66', 800: '#10224d', 900: '#0b1b3f', 950: '#060f26',
        },
        brand: {
          50: '#eff5ff', 100: '#dbe7fe', 200: '#bfd4fe', 300: '#93b6fd', 400: '#608ef9',
          500: '#3b6af4', 600: '#2552e9', 700: '#1d4ed8', 800: '#1e3faf', 900: '#1e388a',
        },
      },
      borderRadius: { xl: '0.875rem', '2xl': '1.125rem' },
      boxShadow: {
        soft: '0 1px 2px rgb(11 27 63 / 0.04), 0 4px 16px -4px rgb(11 27 63 / 0.08)',
        lift: '0 2px 4px rgb(11 27 63 / 0.04), 0 12px 32px -8px rgb(11 27 63 / 0.16)',
      },
      keyframes: {
        'fade-in': { from: { opacity: '0', transform: 'translateY(4px)' }, to: { opacity: '1', transform: 'none' } },
        shimmer: { '100%': { transform: 'translateX(100%)' } },
      },
      animation: { 'fade-in': 'fade-in .18s ease-out both' },
    },
  },
  plugins: [],
}
