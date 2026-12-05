import path from 'node:path';
import { fileURLToPath } from 'node:url';

// Resolve content globs from this file so the build works from any directory.
// Globs need forward slashes: fast-glob treats a Windows backslash as an escape.
const here = path.dirname(fileURLToPath(import.meta.url)).split(path.sep).join('/');

/** @type {import('tailwindcss').Config} */
export default {
  content: [
    path.posix.join(here, 'index.html'),
    path.posix.join(here, 'src/**/*.{js,ts,jsx,tsx}'),
  ],
  theme: {
    extend: {
      colors: {
        background: '#0a0e17',
        surface: '#111827',
        'accent-cyan': '#06b6d4',
        'accent-red': '#ef4444',
        'accent-amber': '#f59e0b',
        'accent-green': '#22c55e',
      },
      fontFamily: {
        mono: ['Fira Code', 'Consolas', 'Monaco', 'Courier New', 'monospace'],
      },
    },
  },
  plugins: [],
}
