SHELL := /bin/bash

.PHONY: build test lint release site-clean site-dev site-build

build:
	npm run build

test:
	npm test -- --runInBand

lint:
	npm run lint

release:
	./scripts/release.sh

# Landing page (SvelteKit in site/). It needs Node 22.17+, so these targets
# switch to the version in site/.nvmrc through nvm (installing it if needed)
# before running anything. Without nvm, the node on PATH is used as is.
NVM_DIR ?= $(HOME)/.nvm
SITE_NODE = cd site && { [ -s "$(NVM_DIR)/nvm.sh" ] && . "$(NVM_DIR)/nvm.sh" && nvm install >/dev/null 2>&1 && nvm use >/dev/null || true; } && node -v &&

site-clean:
	rm -rf site/build site/.svelte-kit

site-dev: site-clean
	$(SITE_NODE) npm install && npm run dev

site-build: site-clean
	$(SITE_NODE) npm ci && npm run check && npm run build
