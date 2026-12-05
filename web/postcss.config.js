import path from 'node:path';
import { fileURLToPath } from 'node:url';

// The build runs from the repository root, so resolve the Tailwind config
// next to this file instead of relying on the working directory.
const here = path.dirname(fileURLToPath(import.meta.url));

export default {
  plugins: {
    tailwindcss: { config: path.join(here, 'tailwind.config.js') },
    autoprefixer: {},
  },
}
