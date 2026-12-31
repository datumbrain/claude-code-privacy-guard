import { sveltekit } from '@sveltejs/kit/vite';
import adapter from '@sveltejs/adapter-static';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import { readFileSync } from 'node:fs';
import process from 'node:process';

// GitHub Pages serves the site from /claude-code-privacy-guard. The Pages
// workflow sets BASE_PATH; locally it is empty so the site runs at /.
const base = (process.env.BASE_PATH ?? '') as '' | `/${string}`;

// The plugin's version, from the root package.json. scripts/release.sh bumps it
// before tagging and Pages deploys from that tag, so this is the latest release.
const { version } = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));

export default defineConfig({
	define: { __CCPG_VERSION__: JSON.stringify(version) },
	plugins: [
		tailwindcss(),
		sveltekit({
			// GitHub Pages serves 404.html for any unknown address; SvelteKit renders
			// src/routes/+error.svelte into it.
			adapter: adapter({ pages: 'build', assets: 'build', fallback: '404.html', strict: true }),
			paths: { base }
		})
	]
});
