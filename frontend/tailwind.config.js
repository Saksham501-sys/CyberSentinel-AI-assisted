/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        beige: {
          50: '#FAF6EE',
          100: '#F3ECE0',
          200: '#E7DCC8',
          300: '#D6C4AA',
          400: '#BEA584',
        },
        brown: {
          950: '#1D120C',
          900: '#2A1A12',
          800: '#3D261A',
          700: '#543524',
          600: '#6E4730',
          500: '#8A5D3B',
          400: '#A87C56',
          300: '#C8A27A',
          200: '#DECAB0',
          100: '#EFE3D2',
        },
        accent: {
          DEFAULT: '#7A4928',
          light: '#965D36',
          dark: '#5B341A',
        },
        severity: {
          critical: '#b91c1c',
          high: '#b45309',
          medium: '#0369a1',
          low: '#6E4730',
        },
      },
      fontFamily: {
        sans: ['Inter', 'system-ui', 'sans-serif'],
        mono: ['JetBrains Mono', 'Fira Code', 'monospace'],
      },
    },
  },
  plugins: [],
};
