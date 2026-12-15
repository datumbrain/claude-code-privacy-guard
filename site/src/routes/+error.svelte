<script lang="ts">
  import { page } from '$app/state';
  import { resolve } from '$app/paths';
  import Nav from '#lib/components/Nav.svelte';

  const home = resolve('/');
  const notFound = $derived(page.status === 404);
  const path = $derived(page.url.pathname);
</script>

<svelte:head>
  <title>{notFound ? 'Page not found' : 'Something went wrong'} - CCPG: Claude Code Privacy Guard</title>
  <meta name="robots" content="noindex">
</svelte:head>

<Nav />

<main class="err">
  <div class="wrap">
    <div>
      <div class="kicker">{page.status}</div>
      <h1>{notFound ? 'Nothing here to guard.' : 'Something went wrong.'}</h1>
      <p class="lede">
        {#if notFound}
          There is no page at this address.
        {:else}
          {page.error?.message ?? 'The page failed to load.'} Try again, or start from the home page.
        {/if}
      </p>
      <div class="err-actions">
        <a class="btn primary" href={home}>Back to the home page</a>
        <a class="btn" href="{home}#install">Install CCPG</a>
      </div>
    </div>
    <div class="term" aria-label="This address, as a blocked read">
      <div class="term-bar"><i></i><i></i><i></i></div>
<pre><span class="t-dim">you</span>    open {path}

<span class="t-dim">Read({path})</span>
  <span class="t-red">{notFound ? 'Not found - no such page' : `Error ${page.status}`}</span>
  🛡️ CCPG: Claude Code Privacy Guard - nothing
  sensitive here, and nothing else either.

  Try <span class="t-grn">{home}</span> instead.</pre>
    </div>
  </div>
</main>

<footer>
  <div class="wrap">
    <div class="base">
      <div>MIT licensed. Built by Datum Brain.</div>
      <div><a href="https://github.com/datumbrain/claude-code-privacy-guard/issues">Report a broken link</a></div>
    </div>
  </div>
</footer>
