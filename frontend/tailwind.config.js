/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#060b18',
          900: '#0a1224',
          850: '#0d1730',
          800: '#111d3a',
          700: '#182848',
          600: '#22355c',
          500: '#2f4675',
        },
        accent: { DEFAULT: '#3b82f6', soft: '#60a5fa' },
      },
      fontFamily: {
        sans: ['Pretendard', '"Malgun Gothic"', '"Apple SD Gothic Neo"', 'Segoe UI', 'system-ui', 'sans-serif'],
        mono: ['"Cascadia Mono"', 'Consolas', 'ui-monospace', 'monospace'],
      },
    },
  },
  plugins: [],
}
