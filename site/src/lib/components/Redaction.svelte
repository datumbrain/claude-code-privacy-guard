<section id="redaction">
  <div class="wrap split">
    <div>
      <div class="label">Redaction</div>
      <h2 class="big">What a command prints, Claude sees cleaned.</h2>
      <p class="intro">Some leaks can't be predicted before a tool runs: a script that logs a token, <code>docker logs</code>, an MCP tool that returns a key. CCPG scans the output and swaps each secret for a marker before it reaches the model. The file on disk is never touched, and Claude is told never to write a marker back.</p>
    </div>
    <div class="term" aria-label="Example of redacted tool output">
      <div class="term-bar"><i></i><i></i><i></i></div>
<pre><span class="t-dim">Bash(cat config.yml)</span>
  app:
    port: 8080
    database_url: <span class="t-grn">[REDACTED: Database Connection</span>
<span class="t-grn">      String with Credentials]</span>/billing

<span class="t-amb">🛡️ CCPG: Claude Code Privacy Guard</span> redacted 1
sensitive item(s) from Bash output before
Claude saw them:
  - Database Connection String with Credentials
    post&hellip;5432</pre>
    </div>
  </div>
</section>
