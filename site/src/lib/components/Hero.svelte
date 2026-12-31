<script lang="ts">
	import { resolve } from '$app/paths';

	const version = __CCPG_VERSION__;
	const releaseUrl = `https://github.com/datumbrain/claude-code-privacy-guard/releases/tag/${version}`;
	const command = '/plugin marketplace add datumbrain/claude-code-privacy-guard';
	let label = $state('Copy');

	async function copy() {
		try {
			await navigator.clipboard.writeText(command);
			label = 'Copied';
			setTimeout(() => (label = 'Copy'), 1500);
		} catch {
			// Clipboard blocked: leave the button as it is.
		}
	}
</script>

<header class="hero">
  <div class="wrap">
    <div>
      <div class="kicker"><a href={releaseUrl}>v{version}</a> / claude-code plugin / open source / local only</div>
      <h1>Your agent reads more than you <em>type</em>.</h1>
      <p class="lede">One <code>cat .env</code> puts your credentials in the model's context. CCPG, the Claude Code Privacy Guard, checks every path a secret can take: prompts, tool calls, files and output. It blocks the leak before it reaches the AI, and redacts secrets out of whatever a command prints.</p>
      <div class="install">
        <div><span>&gt;</span><code id="cmd">{command}</code></div>
        <button type="button" onclick={copy}>{label}</button>
      </div>
      <p class="sub">Then run <code>/plugin install claude-code-privacy-guard</code> and restart Claude Code. <a href="{resolve('/')}#install">Full steps</a></p>
    </div>
    <div class="term" aria-label="Example of a blocked file read">
      <div class="term-bar"><i></i><i></i><i></i></div>
<pre><span class="t-dim">you</span>    read .env

<span class="t-dim">Read(.env)</span>
  <span class="t-red">Not run - permission denied</span>
  🛡️ CCPG: Claude Code Privacy Guard - .env usually
  holds credentials. Reading it would put them
  into the conversation.
  Blocked rather than asked because this session
  is in <span class="t-amb">"auto"</span> permission mode, where a
  prompt would not reach you.

  To allow it, add the path to
  <span class="t-grn">toolGuard.allowedPaths</span> in .privacy-guard.json</pre>
    </div>
  </div>
</header>
