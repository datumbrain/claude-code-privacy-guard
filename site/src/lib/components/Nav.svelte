<script lang="ts">
  import { asset, resolve } from '$app/paths';

  // Links point at the home page's sections, so they also work from the
  // 404 page and any other page added later.
  const home = resolve('/');
  const sections = [
    { id: 'paths', label: 'How it works' },
    { id: 'redaction', label: 'Redaction' },
    { id: 'detects', label: 'Detection' },
    { id: 'config', label: 'Config' },
    { id: 'install', label: 'Install' }
  ];
</script>

<nav id="top">
  <div class="wrap">
    <a class="brand" href={home}><img src={asset('assets/logo.png')} alt="">CCPG</a>
    <ul>
      {#each sections as section (section.id)}
        <li><a href="{home}#{section.id}">{section.label}</a></li>
      {/each}
      <li><a class="gh" href="https://github.com/datumbrain/claude-code-privacy-guard">GitHub</a></li>
    </ul>
  </div>
</nav>
