<section id="paths">
  <div class="wrap split">
    <div>
      <div class="label">Coverage</div>
      <h2 class="big">Four ways a secret gets in. All four are watched.</h2>
      <p class="intro">It keeps working in auto mode, where nobody is approving tool calls. Where a confirmation would never reach you, it denies instead of asking.</p>
    </div>
    <ol class="paths">
      <li>
        <h3>Your prompts <code>UserPromptSubmit</code></h3>
        <p>Scanned before they are sent. In the default mode the prompt is rejected and you see exactly what matched and which rule to disable if it is a false alarm.</p>
      </li>
      <li>
        <h3>Tool calls <code>PreToolUse</code></h3>
        <p>The only point where a leak can still be prevented. Reading or grepping <code>.env</code>, SSH keys or cloud credential files, a Bash or <code>Monitor</code> command that prints them or dumps the environment, or an MCP tool that would read or upload them, is stopped or put to you first.</p>
      </li>
      <li>
        <h3>Files it reads <code>PreToolUse</code></h3>
        <p>Not just known filenames. Any file whose contents hold a secret is caught, using the same rules as prompts.</p>
      </li>
      <li>
        <h3>Output it gets back <code>PostToolUse</code></h3>
        <p>If a secret shows up in tool output, it is replaced with a <code>[REDACTED: ...]</code> marker before Claude sees it, and you are told what was removed. Anything that can't be redacted is warned about so you can rotate it.</p>
      </li>
    </ol>
  </div>
</section>
