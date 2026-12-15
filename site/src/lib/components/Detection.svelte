<section id="detects">
  <div class="wrap">
    <div class="label">Detection</div>
    <h2 class="big" style="max-width:700px">Tuned for code, quiet on everything else.</h2>
    <div class="cols">
      <div>
        <h3>Secrets</h3>
        <ul>
          <li><b>AI providers</b> OpenAI, Anthropic, Google AI, Groq, Hugging Face and more</li>
          <li><b>Cloud</b> AWS, GCP service accounts, Azure client secrets</li>
          <li><b>Source hosts</b> GitHub and GitLab tokens, npm access tokens</li>
          <li><b>Services</b> Slack, Stripe, Twilio, SendGrid</li>
          <li><b>Connection strings</b> Postgres, MySQL, MongoDB, Redis, AMQP with inline credentials, SQLAlchemy URLs included. Templates like <code>$&#123;DB_PASSWORD&#125;</code> and placeholders like <code>postgres:postgres@localhost</code> stay quiet</li>
          <li><b>Keys</b> SSH, PEM and PGP private keys (even cut off), JWTs, bearer tokens, <code>.env</code> and in-code assignments</li>
          <li><b>High-entropy tokens</b> only after a keyword like <code>token:</code> or <code>password</code>, so SHAs and UUIDs stay quiet</li>
        </ul>
      </div>
      <div>
        <h3>Personal information</h3>
        <ul>
          <li><b>Email addresses</b> on by default in prompts. In tool calls they never block a read or warn about <code>git log</code>, unless you set <code>toolGuard.emails</code>. Documentation domains such as <code>example.com</code>, git remotes and <code>logo@2x.png</code> are never flagged</li>
          <li><b>Credit cards</b> opt in. Luhn checksum, real issuer prefix, matching length</li>
          <li><b>US SSNs</b> opt in. Dashed format, invalid area, group and serial rejected</li>
          <li><b>Phone numbers</b> opt in. E.164 and US formats checked against numbering rules</li>
        </ul>
        <p class="note">Every opt-in detector is validated, not just pattern-matched, to keep order IDs and test data from tripping the guard.</p>
      </div>
    </div>
  </div>
</section>
