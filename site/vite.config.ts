import { sveltekit } from '@sveltejs/kit/vite';
import adapter from '@sveltejs/adapter-static';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig } from 'vite';
import process from 'node:process';

// GitHub Pages serves the site from /claude-code-privacy-guard. The Pages
// workflow sets BASE_PATH; locally it is empty so the site runs at /.
const base = (process.env.BASE_PATH ?? '') as '' | `/${string}`;

export default defineConfig({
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
