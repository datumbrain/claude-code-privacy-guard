<section id="install">
  <div class="wrap split">
    <div>
      <div class="label">Install</div>
      <h2 class="big">Two commands, then restart.</h2>
      <p class="intro">Hooks are registered when a session starts, so close and reopen Claude Code after installing.</p>
    </div>
    <ol class="steps">
      <li>
        <p><b>Add the marketplace and install</b></p>
        <pre class="code">/plugin marketplace add datumbrain/claude-code-privacy-guard
/plugin install claude-code-privacy-guard</pre>
      </li>
      <li>
        <p><b>Restart Claude Code.</b> Prompts and tool calls are scanned automatically from then on. To update later:</p>
        <pre class="code">/plugin marketplace update datumbrain-plugins</pre>
      </li>
      <li>
        <p><b>No plugin?</b> The rules and allowlist editor also runs straight from npm.</p>
        <pre class="code">npx claude-code-privacy-guard rules</pre>
      </li>
    </ol>
  </div>
</section>
