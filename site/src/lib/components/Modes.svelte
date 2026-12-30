<section>
  <div class="wrap">
    <div class="label">Prompt modes</div>
    <h2 class="big">Block, redact, or warn.</h2>
    <div class="modes">
      <div class="mode"><code>block</code><h3>Default</h3><p>Rejects the prompt outright. The sensitive data never reaches the AI.</p></div>
      <div class="mode"><code>redact</code><h3>Block + cleaned copy</h3><p>Also blocks, but hands back a version with placeholders like <code>&lt;EMAIL_ADDRESS_1&gt;</code> and puts it on your clipboard, ready to paste and send.</p></div>
      <div class="mode"><code>warn</code><h3>Visibility only</h3><p>Lets the prompt through and shows what was detected. Useful while tuning allowlists.</p></div>
    </div>
  </div>
</section>
