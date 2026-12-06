import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import reactHooks from 'eslint-plugin-react-hooks';
import { reactRefresh } from 'eslint-plugin-react-refresh';
import globals from 'globals';
import tseslint from 'typescript-eslint';

export default defineConfig({
  files: ['web/src/**/*.{ts,tsx}'],
  extends: [
    js.configs.recommended,
    tseslint.configs.recommended,
    reactHooks.configs.flat.recommended,
    reactRefresh.configs.recommended({ allowConstantExport: true }),
  ],
  languageOptions: { globals: globals.browser },
  rules: {
    // Existing effects synchronize fetched data, loading states, and navigation.
    // Rework those update flows separately to preserve their timing.
    'react-hooks/set-state-in-effect': 'off',
  },
});
