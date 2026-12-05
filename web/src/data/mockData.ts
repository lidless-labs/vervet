import type { ChartTheme } from '../types';

export const defaultChartTheme: ChartTheme = {
  colors: {
    primary: '#06b6d4',
    secondary: '#8b5cf6',
    accent: '#f59e0b',
    danger: '#ef4444',
    warning: '#f59e0b',
    success: '#22c55e',
    info: '#3b82f6',
    background: '#0a0e17',
    surface: '#111827',
    text: '#f3f4f6',
    textSecondary: '#9ca3af',
    gridLine: '#1f2937',
    series: [
      '#06b6d4', '#8b5cf6', '#f59e0b', '#ef4444', '#22c55e',
      '#3b82f6', '#ec4899', '#14b8a6', '#f97316', '#a855f7',
    ],
  },
  fonts: {
    family: 'Inter, system-ui, sans-serif',
    monoFamily: 'Fira Code, Consolas, Monaco, Courier New, monospace',
    sizeSmall: 10,
    sizeBase: 12,
    sizeLarge: 14,
  },
  spacing: {
    chartPadding: 20,
    legendGap: 12,
    tooltipPadding: 8,
  },
};
