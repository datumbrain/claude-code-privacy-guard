<section id="config">
  <div class="wrap split">
    <div>
      <div class="label">Configuration</div>
      <h2 class="big">Zero config. Tunable when you want it.</h2>
      <p class="intro">Drop a <code>.privacy-guard.json</code> in your home directory, and another in a repo root to override single settings there. Or skip the JSON and run the local rules editor, bound to 127.0.0.1 only.</p>
      <pre class="code" style="margin-top:24px"><span class="t-grn">$</span> npx claude-code-privacy-guard rules</pre>
    </div>
    <pre class="code">&#123;
  "mode": "block",
  "allowedDomains": ["acme-corp.io"],
  "disabledRules": [],
  "piiProfile": &#123;
    "creditCard": true,
    "ssn": true,
    "phone": false
  &#125;,
  "toolGuard": &#123;
    "preToolUse": "ask",
    "postToolUse": "redact",
    "emails": "off",
    "sensitivePaths": ["secrets/**"],
    "allowedPaths": [".env.test"]
  &#125;
&#125;</pre>
  </div>
</section>
