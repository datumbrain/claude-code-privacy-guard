/**
 * Tests for the PreToolUse / PostToolUse guard (issue #11): the pure decision
 * logic in src/hook/tool-guard.ts, and the scripts/tool-guard.js hook end to
 * end (spawned like Claude Code does, with a JSON envelope on stdin).
 */

import { describe, expect, jest, test } from '@jest/globals';
import { execFileSync } from 'child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'fs';
import * as os from 'os';
import * as path from 'path';
import { maskMatch } from '../src/hook/response';
import { PrivacyScanner } from '../src/scanner/engine';
import { BUILTIN_RULES } from '../src/scanner/detectors';
import { getPiiRules } from '../src/scanner/pii';
import { ConfigLoader } from '../src/config/loader';
import {
  bashExposureReason,
  checkPostToolUse,
  checkPreToolUse,
  collectText,
  FileReader,
  extractMcpArgs,
  isSensitivePath,
  preToolUseNeedsScan,
  resolveToolGuardConfig,
  stripHeredocs,
} from '../src/hook/tool-guard';

const guard = resolveToolGuardConfig(undefined);
const scanner = new PrivacyScanner(BUILTIN_RULES);
const noFiles: FileReader = () => null;

describe('isSensitivePath', () => {
  test.each([
    '.env',
    '/repo/.env',
    '/repo/.env.local',
    '/repo/.env.production',
    'C:\\repo\\.env',
    '/home/me/.aws/credentials',
    '~/.ssh/id_rsa',
    '/home/me/.ssh/id_ed25519',
    'certs/server.pem',
    'tls/private.key',
    '/home/me/.netrc',
    '/home/me/.git-credentials',
    '/home/me/.docker/config.json',
    '/home/me/.kube/config',
    'gcp/service-account-prod.json',
    '/proc/self/environ',
  ])('flags %s', (p: string) => {
    expect(isSensitivePath(p, guard)).toBe(true);
  });

  test.each([
    '.env.example',
    '/repo/.env.sample',
    '/repo/.env.template',
    '/home/me/.ssh/id_rsa.pub',
    '/home/me/.ssh/config',
    '/home/me/.aws/config',
    'src/env.ts',
    'src/keyboard.ts',
    'docs/environment.md',
    'README.md',
  ])('does not flag %s', (p: string) => {
    expect(isSensitivePath(p, guard)).toBe(false);
  });

  test('extra sensitivePaths and allowedPaths from config', () => {
    const custom = resolveToolGuardConfig({ sensitivePaths: ['secrets/**', '*.secret'], allowedPaths: ['.env.test'] });
    expect(isSensitivePath('repo/secrets/db/prod.yaml', custom)).toBe(true);
    expect(isSensitivePath('a/b/token.secret', custom)).toBe(true);
    expect(isSensitivePath('.env.test', custom)).toBe(false);
    expect(isSensitivePath('.env.local', custom)).toBe(true);
  });
});

describe('bashExposureReason', () => {
  test.each([
    'cat .env',
    'cat ~/.aws/credentials',
    'head -n 5 config/.env.production',
    'grep API_KEY .env',
    'less ~/.ssh/id_rsa',
    'base64 -i server.pem',
    'cat < .env',
    'env',
    'env | sort',
    'printenv',
    'printenv | grep KEY',
    'echo start; env',
    'export -p',
  ])('flags %s', (cmd: string) => {
    expect(bashExposureReason(cmd, guard)).not.toBeNull();
  });

  test.each([
    'npm test',
    'source .env && npm run dev',
    'ls -la .env',
    'cp .env.example .env',
    'docker run --env-file .env app',
    'env NODE_ENV=test npm test',
    'printenv HOME',
    'set -euo pipefail; make build',
    'cat .env.example',
    'git status',
    'cat README.md',
    "grep -r 'process.env' src",
    // Heredoc bodies are data, not files being read.
    "python3 - <<'EOF'\nprint('/repo/.env')\nEOF",
    'cat > notes.md <<EOF\nremember to never cat .env\nEOF',
    "node -e \"require('dotenv').config({ path: '.env' })\"",
  ])('does not flag %s', (cmd: string) => {
    expect(bashExposureReason(cmd, guard)).toBeNull();
  });

  test('still flags a real read after a heredoc', () => {
    expect(bashExposureReason("cat > a.txt <<'EOF'\nhello\nEOF\ncat .env", guard)).not.toBeNull();
  });

  test('stripHeredocs keeps the rest of the opening line', () => {
    expect(stripHeredocs("cat <<'EOF' > out.txt\nsecret .env text\nEOF")).toBe('cat   > out.txt');
  });
});

describe('checkPreToolUse', () => {
  const pre = (tool_name: string, tool_input: Record<string, unknown>, g = guard, read: FileReader = noFiles) =>
    checkPreToolUse({ hook_event_name: 'PreToolUse', tool_name, tool_input, cwd: '/repo' }, g, scanner, read);

  test('asks before reading a credentials file', () => {
    const out = pre('Read', { file_path: '/repo/.env' });
    expect(out?.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/\.env/);
  });

  test('denies instead when preToolUse is "deny"', () => {
    const out = pre('Read', { file_path: '/repo/.env' }, resolveToolGuardConfig({ preToolUse: 'deny' }));
    expect(out?.hookSpecificOutput.permissionDecision).toBe('deny');
  });

  const preIn = (mode: string | undefined, g = guard, read: FileReader = noFiles) =>
    checkPreToolUse(
      { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '/repo/.env' }, cwd: '/repo', permission_mode: mode },
      g,
      scanner,
      read
    );

  test.each(['auto', 'bypassPermissions', 'dontAsk'])(
    'escalates "ask" to "deny" in %s mode, where no prompt would reach the user',
    (mode: string) => {
      const out = preIn(mode);
      expect(out?.hookSpecificOutput.permissionDecision).toBe('deny');
      expect(out?.hookSpecificOutput.permissionDecisionReason).toContain(`"${mode}" permission mode`);
      expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/allowedPaths/);
    }
  );

  test.each(['default', 'acceptEdits', 'plan', undefined])('keeps "ask" in %s mode', (mode) => {
    const out = preIn(mode);
    expect(out?.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out?.hookSpecificOutput.permissionDecisionReason).not.toMatch(/permission mode/);
  });

  test('allowedPaths still lets a file through in auto mode', () => {
    expect(preIn('auto', resolveToolGuardConfig({ allowedPaths: ['.env'] }), () => 'API_KEY=x')).toBeNull();
  });

  test('gives the allowedPaths hint once when escalating a content finding', () => {
    const out = checkPreToolUse(
      { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: 'a.js' }, cwd: '/repo', permission_mode: 'auto' },
      guard,
      scanner,
      () => `const k = "${['ghp', 'abcdefghijklmnopqrstuvwxyz1234567890'].join('_')}";`
    );
    expect(out?.hookSpecificOutput.permissionDecision).toBe('deny');
    expect(out?.hookSpecificOutput.permissionDecisionReason?.match(/allowedPaths/g)).toHaveLength(1);
  });

  test('does nothing when preToolUse is "off" or the guard is disabled', () => {
    expect(pre('Read', { file_path: '/repo/.env' }, resolveToolGuardConfig({ preToolUse: 'off' }))).toBeNull();
    expect(pre('Read', { file_path: '/repo/.env' }, resolveToolGuardConfig({ enabled: false }))).toBeNull();
  });

  test('scans the contents of an ordinary file and asks when it holds a secret', () => {
    const reader = (p: string) => (p === path.resolve('/repo', 'src/config.js') ? 'const k = "ghp_abcdefghijklmnopqrstuvwxyz1234567890";' : null);
    const out = pre('Read', { file_path: 'src/config.js' }, guard, reader);
    expect(out?.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/GitHub Token/);
    // The reason never contains the full secret.
    expect(out?.hookSpecificOutput.permissionDecisionReason).not.toMatch(/ghp_abcdefghijklmnopqrstuvwxyz1234567890/);
  });

  test('allows an ordinary file without secrets', () => {
    expect(pre('Read', { file_path: 'src/app.js' }, guard, () => 'export const x = 1;')).toBeNull();
  });

  test('allowedPaths skips both the path check and the content scan', () => {
    const g = resolveToolGuardConfig({ allowedPaths: ['.env'] });
    expect(pre('Read', { file_path: '/repo/.env' }, g, () => 'API_KEY=hunter2hunter2hunter2live')).toBeNull();
  });

  test('guards Grep on a sensitive path and Bash env dumps', () => {
    expect(pre('Grep', { pattern: 'KEY', path: '/repo/.env' })?.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(pre('Grep', { pattern: 'KEY', path: '/repo/src' })).toBeNull();
    expect(pre('Bash', { command: 'printenv' })?.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(pre('Bash', { command: 'npm test' })).toBeNull();
  });

  test('ignores other tools', () => {
    expect(pre('Write', { file_path: '/repo/.env', content: 'x' })).toBeNull();
  });
});

const warnGuard = resolveToolGuardConfig({ postToolUse: 'warn' });

describe('checkPostToolUse', () => {
  const post = (tool_response: unknown, g = guard) =>
    checkPostToolUse({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_response }, g, scanner);

  test('warns the user and tells Claude not to repeat secrets found in output', () => {
    const out = post({ stdout: 'AWS key AKIAZ7QWERTYUIOPASDF found', stderr: '' }, warnGuard);
    expect(out?.systemMessage).toMatch(/AWS/);
    expect(out?.systemMessage).toMatch(/rotat/i);
    expect(out?.hookSpecificOutput.additionalContext).toMatch(/Do not repeat/);
    expect(out?.systemMessage).not.toMatch(/AKIAZ7QWERTYUIOPASDF/);
  });

  test('stays quiet for a Read of an allowed path', () => {
    const out = checkPostToolUse(
      {
        hook_event_name: 'PostToolUse',
        tool_name: 'Read',
        tool_input: { file_path: '/repo/tests/fixture.ts' },
        tool_response: { file: { content: 'AKIAZ7QWERTYUIOPASDF' } },
      },
      resolveToolGuardConfig({ allowedPaths: ['tests/**'] }),
      scanner
    );
    expect(out).toBeNull();
  });

  test('stays quiet for clean output and when off', () => {
    expect(post({ stdout: 'all tests passed' })).toBeNull();
    expect(post({ stdout: 'AKIAZ7QWERTYUIOPASDF' }, resolveToolGuardConfig({ postToolUse: 'off' }))).toBeNull();
  });

  test('collectText walks nested responses and respects the size cap', () => {
    expect(collectText({ file: { content: 'abc', lines: ['d', 'e'] }, n: 3 }, 1000)).toBe('abc\nd\ne');
    expect(collectText({ a: 'x'.repeat(500), b: 'y'.repeat(500) }, 100).length).toBeLessThanOrEqual(100);
  });
});

describe('toolGuard.emails', () => {
  const j = (...parts: string[]) => parts.join('');
  const EMAIL = 'Maintainer: Jane Doe <jane@acme-corp.io>';
  const TOKEN = j('ghp', '_', 'abcdefghijklmnopqrstuvwxyz1234567890');
  const GIT_LOG = 'commit abc123\nAuthor: Jane Doe <jane@acme-corp.io>\n\n    fix: handle empty input\n';
  const warnEmails = resolveToolGuardConfig({ emails: 'warn', postToolUse: 'warn' });
  const guardEmails = resolveToolGuardConfig({ emails: 'guard', postToolUse: 'warn' });

  const read = (content: string, mode: string, g = guard, s = scanner) =>
    checkPreToolUse(
      { hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: 'a.md' }, cwd: '/repo', permission_mode: mode },
      g,
      s,
      () => content
    );
  const post = (stdout: string, g = warnGuard) =>
    checkPostToolUse({ hook_event_name: 'PostToolUse', tool_name: 'Bash', tool_response: { stdout } }, g, scanner);

  describe.each([
    ['default', 'ask'],
    ['auto', 'deny'],
  ])('Read in %s mode', (mode, decision) => {
    test('ignores an email-only file unless "guard"', () => {
      expect(read(EMAIL, mode)).toBeNull();
      expect(read(EMAIL, mode, warnEmails)).toBeNull();
      expect(read(EMAIL, mode, guardEmails)?.hookSpecificOutput.permissionDecision).toBe(decision);
    });

    test('counts only the secret in a file that also has an email', () => {
      const out = read(`${EMAIL}\ntoken = "${TOKEN}"`, mode);
      expect(out?.hookSpecificOutput.permissionDecision).toBe(decision);
      expect(out?.hookSpecificOutput.permissionDecisionReason).toContain('1 sensitive item(s)');
      expect(out?.hookSpecificOutput.permissionDecisionReason).not.toContain('Email Address');
    });

    test('still guards opt-in PII', () => {
      const withSsn = new PrivacyScanner([...BUILTIN_RULES, ...getPiiRules({ ssn: true })]);
      expect(read(j('SSN: 123', '-45-', '6789'), mode, guard, withSsn)?.hookSpecificOutput.permissionDecision).toBe(decision);
    });
  });

  test('does not warn about git log authors by default', () => {
    expect(post(GIT_LOG)).toBeNull();
  });

  test.each([
    ['warn', warnEmails],
    ['guard', guardEmails],
  ])('"%s" warns about output emails without rotation advice', (_name, g) => {
    const out = post(GIT_LOG, g);
    expect(out?.systemMessage).toContain('Email Address');
    expect(out?.systemMessage).toContain('personal data');
    expect(out?.systemMessage).not.toMatch(/rotating/);
    expect(out?.hookSpecificOutput.additionalContext).toMatch(/unless the user asks/);
  });

  test('counts only the secret in output that also has an email', () => {
    const out = post(`${EMAIL}\ntoken ${TOKEN}`);
    expect(out?.systemMessage).toContain('1 sensitive item(s)');
    expect(out?.systemMessage).toMatch(/rotating/);
    expect(out?.systemMessage).not.toContain('Email Address');
  });

  test.each([
    ['off', warnGuard],
    ['warn', warnEmails],
    ['guard', guardEmails],
  ])('does not lose a token that is part of an email match ("%s")', (_name, g) => {
    const remote = `origin https://${TOKEN}@github.com/acme/repo.git (fetch)`;
    expect(post(remote, g)?.systemMessage).toMatch(/GitHub Token/);
    expect(read(remote, 'default', g)?.hookSpecificOutput.permissionDecision).toBe('ask');
  });
});

describe('toolGuard config loading', () => {
  function load(content: unknown) {
    const file = path.join(mkdtempSync(path.join(os.tmpdir(), 'pg-tg-')), '.privacy-guard.json');
    writeFileSync(file, JSON.stringify(content));
    return new ConfigLoader(file).getConfig();
  }

  test('keeps valid fields and drops malformed ones', () => {
    const config = load({
      toolGuard: { preToolUse: 'deny', postToolUse: 'nope', allowedPaths: ['.env', 3], maxScanBytes: -1 },
    });
    expect(config.toolGuard).toEqual({ preToolUse: 'deny', allowedPaths: ['.env'] });
    expect(resolveToolGuardConfig(config.toolGuard).postToolUse).toBe('redact');
  });

  test.each(['off', 'warn', 'guard'])('keeps emails "%s" without an unknown-key warning', (emails) => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    expect(load({ toolGuard: { emails } }).toolGuard).toEqual({ emails });
    expect(warn).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  test.each(['nope', true])('drops emails %s, so the default applies', (emails) => {
    const config = load({ toolGuard: { emails } });
    expect(config.toolGuard).toEqual({});
    expect(resolveToolGuardConfig(config.toolGuard).emails).toBe('off');
  });
});

describe('scripts/tool-guard.js end to end', () => {
  const HOOK = path.resolve(__dirname, '../scripts/tool-guard.js');

  function run(envelope: Record<string, unknown> | string, config?: Record<string, unknown>, files: Record<string, string> = {}) {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'pg-tool-hook-'));
    if (config) writeFileSync(path.join(dir, '.privacy-guard.json'), JSON.stringify(config));
    for (const [name, content] of Object.entries(files)) writeFileSync(path.join(dir, name), content);
    const input = typeof envelope === 'string' ? envelope : JSON.stringify({ cwd: dir, ...envelope });
    const stdout = execFileSync('node', [HOOK], {
      input,
      cwd: dir,
      encoding: 'utf-8',
      env: { ...process.env, XDG_CACHE_HOME: path.join(dir, 'cache') },
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    return stdout.trim() ? JSON.parse(stdout) : null;
  }

  test('asks before Read of .env', () => {
    const out = run({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: '.env' } }, undefined, {
      '.env': 'API_KEY=hunter2hunter2hunter2live\n',
    });
    expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
  });

  test('asks before Read of a file containing a gitleaks-detected secret', () => {
    const out = run({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: 'pay.js' } }, undefined, {
      // Fake token assembled at runtime so push protection doesn't flag the fixture.
      'pay.js': `const stripe = "${['sk', 'live', '4eC39HqLyjWDarjtT1zdp7dc'].join('_')}";\n`,
    });
    expect(out.hookSpecificOutput.permissionDecision).toBe('ask');
    expect(out.hookSpecificOutput.permissionDecisionReason).toMatch(/stripe/i);
  });

  test('allows a clean Read with no output', () => {
    expect(
      run({ hook_event_name: 'PreToolUse', tool_name: 'Read', tool_input: { file_path: 'a.js' } }, undefined, { 'a.js': 'x = 1\n' })
    ).toBeNull();
  });

  test('warns on secrets in PostToolUse output', () => {
    const out = run({
      hook_event_name: 'PostToolUse',
      tool_name: 'Bash',
      tool_input: { command: 'cat x' },
      tool_response: { stdout: 'ghp_abcdefghijklmnopqrstuvwxyz1234567890', stderr: '' },
    });
    expect(out.hookSpecificOutput.hookEventName).toBe('PostToolUse');
    expect(out.systemMessage).toMatch(/GitHub Token/);
  });

  test('respects enabled: false and toolGuard.enabled: false', () => {
    const env = { hook_event_name: 'PreToolUse', tool_name: 'Bash', tool_input: { command: 'env' } };
    expect(run(env, { enabled: false })).toBeNull();
    expect(run(env, { toolGuard: { enabled: false } })).toBeNull();
  });

  test('fails open on garbage input', () => {
    expect(run('not json at all')).toBeNull();
  });
});

describe('PreToolUse: Monitor and MCP tools (issue #78)', () => {
  const j = (...parts: string[]) => parts.join('');
  const fakeKey = j('AKIA', 'Z7QWERTYU', 'IOPASDF');
  const dirty: FileReader = () => `aws_access_key_id = ${fakeKey}\n`;
  const clean: FileReader = () => 'just some config\n';
  const modes: Array<[string, string]> = [
    ['default', 'ask'],
    ['auto', 'deny'],
  ];

  const pre = (
    tool_name: string,
    tool_input: Record<string, unknown>,
    mode: string,
    reader: FileReader = noFiles,
    g = guard
  ) => checkPreToolUse({ tool_name, tool_input, cwd: '/proj', permission_mode: mode }, g, scanner, reader);
  const decisionOf = (o: ReturnType<typeof pre>) => o?.hookSpecificOutput.permissionDecision;

  describe.each(modes)('%s mode -> %s', (mode, expected) => {
    test('Monitor cat .env is stopped, tail -f app.log is not', () => {
      expect(decisionOf(pre('Monitor', { command: 'cat .env' }, mode))).toBe(expected);
      expect(pre('Monitor', { command: 'tail -f app.log' }, mode)).toBeNull();
    });

    test('read_text_file on .env (sensitive path)', () => {
      expect(decisionOf(pre('mcp__filesystem__read_text_file', { path: '.env' }, mode))).toBe(expected);
    });

    test('read_multiple_files with one credentials file', () => {
      const out = pre('mcp__filesystem__read_multiple_files', { paths: ['README.md', '.aws/credentials'] }, mode);
      expect(decisionOf(out)).toBe(expected);
    });

    test('content with a key is stopped and names the rule; clean content passes', () => {
      const out = pre('mcp__filesystem__read_text_file', { path: 'config/app.yml' }, mode, dirty);
      expect(decisionOf(out)).toBe(expected);
      expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/config\/app\.yml/);
      expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/AWS/i);
      expect(pre('mcp__filesystem__read_text_file', { path: 'config/app.yml' }, mode, clean)).toBeNull();
    });

    test('start_process runs a command that reads .env; npm test is fine', () => {
      expect(decisionOf(pre('mcp__desktop-commander__start_process', { command: 'cat .env', timeout_ms: 5000 }, mode))).toBe(expected);
      expect(pre('mcp__desktop-commander__start_process', { command: 'npm test' }, mode)).toBeNull();
    });

    test('file_upload of a credentials file', () => {
      const out = pre('mcp__claude-in-chrome__file_upload', { paths: ['/home/u/proj/.env'], ref: 'x', tabId: 1 }, mode);
      expect(decisionOf(out)).toBe(expected);
    });

    test('file:// uri to .env is stopped, https uri is ignored', () => {
      expect(decisionOf(pre('mcp__x__read_resource', { uri: 'file:///p/.env' }, mode))).toBe(expected);
      expect(pre('mcp__x__read_resource', { uri: 'https://example.com/.env' }, mode)).toBeNull();
    });

    test('ReadMcpResourceTool with a file:// uri', () => {
      expect(decisionOf(pre('ReadMcpResourceTool', { server: 's', uri: 'file:///p/.env' }, mode))).toBe(expected);
    });
  });

  test('start_search content-scans "." and a directory (null from reader) is fine', () => {
    const calls: string[] = [];
    const reader: FileReader = (p) => (calls.push(p), null);
    const out = pre('mcp__desktop-commander__start_search', { path: '.', pattern: 'KEY', searchType: 'content' }, 'auto', reader);
    expect(out).toBeNull();
    expect(calls).toEqual([path.resolve('/proj', '.')]);
  });

  test('writing .env is allowed', () => {
    expect(pre('mcp__filesystem__write_file', { path: '.env', content: 'A=1' }, 'auto')).toBeNull();
  });

  test('list_directory on .aws is not read-scanned and is allowed', () => {
    const reader: FileReader = () => {
      throw new Error('should not read');
    };
    expect(pre('mcp__filesystem__list_directory', { path: '.aws' }, 'auto', reader)).toBeNull();
  });

  test('write-only tools skip the content scan', () => {
    expect(pre('mcp__filesystem__edit_file', { path: 'config/app.yml' }, 'auto', dirty)).toBeNull();
  });

  test('move_file of a credentials file is still stopped (sensitive path)', () => {
    expect(decisionOf(pre('mcp__filesystem__move_file', { source: '.env', destination: 'x' }, 'auto'))).toBe('deny');
  });

  test('nested objects are ignored', () => {
    expect(pre('mcp__upwork__find_jobs', { action: 'x', params: { path: '.env' } }, 'auto')).toBeNull();
  });

  test('allowedPaths skips both checks', () => {
    const g = resolveToolGuardConfig({ allowedPaths: ['.env'] });
    expect(pre('mcp__filesystem__read_text_file', { path: '.env' }, 'auto', dirty, g)).toBeNull();
  });

  test('only the first 10 paths are content-scanned', () => {
    let calls = 0;
    const reader: FileReader = () => (calls++, null);
    const paths = Array.from({ length: 15 }, (_, i) => `f${i}.txt`);
    pre('mcp__filesystem__read_multiple_files', { paths }, 'auto', reader);
    expect(calls).toBe(10);
  });

  test('findings across files are aggregated into one decision naming the files', () => {
    const out = pre('mcp__filesystem__read_multiple_files', { paths: ['a.txt', 'b.txt'] }, 'default', dirty);
    expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/a\.txt, b\.txt/);
  });

  test('extractMcpArgs is case-insensitive, top-level only', () => {
    expect(extractMcpArgs({ FilePath: 'a', Cmd: 'ls', nested: { path: 'b' }, n: 3 })).toEqual({
      paths: ['a'],
      commands: ['ls'],
    });
  });

  test('preToolUseNeedsScan', () => {
    const need = (tool_name: string, tool_input: Record<string, unknown>) => preToolUseNeedsScan({ tool_name, tool_input });
    expect(need('mcp__foo__bar', { query: 'x' })).toBe(false);
    expect(need('mcp__x__r', { uri: 'https://example.com/x' })).toBe(false);
    expect(need('mcp__filesystem__read_text_file', { path: '.env' })).toBe(true);
    expect(need('mcp__d__start_process', { command: 'ls' })).toBe(true);
    expect(need('mcp__x__r', { uri: 'file:///p/.env' })).toBe(true);
    expect(need('Monitor', { command: 'cat .env' })).toBe(true);
    expect(need('Monitor', {})).toBe(false);
    expect(need('Read', { file_path: 'a' })).toBe(true);
  });

  test('hook registration matcher is anchored and covers the new tools', () => {
    const hooks = JSON.parse(readFileSync(path.join(__dirname, '..', 'hooks', 'hooks.json'), 'utf-8'));
    const re = new RegExp(hooks.hooks.PreToolUse[0].matcher);
    for (const n of ['Read', 'Grep', 'Bash', 'Monitor', 'ReadMcpResourceTool', 'Write', 'Edit', 'MultiEdit', 'NotebookEdit', 'mcp__a__b']) expect(re.test(n)).toBe(true);
    for (const n of ['ReadFoo', 'WebFetch', 'BashOutput']) expect(re.test(n)).toBe(false);
  });
});
describe('postToolUse "redact"', () => {
  const j = (...parts: string[]) => parts.join('');
  const KEY = j('sk-proj-', 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEF');
  const KEY2 = j('ghp', '_', 'abcdefghijklmnopqrstuvwxyz1234567890');
  const AWS = j('AKIA', 'Z7QWERTYUIOPASDF');
  const redact = resolveToolGuardConfig({ postToolUse: 'redact' });
  const run = (tool_name: string, tool_response: unknown, g = redact, tool_input: Record<string, unknown> = {}) =>
    checkPostToolUse({ hook_event_name: 'PostToolUse', tool_name, tool_input, tool_response }, g, scanner);
  const updated = (out: ReturnType<typeof run>) => out?.hookSpecificOutput.updatedToolOutput as any;
  const MARK = /\[REDACTED: [^\]]+\]/;

  test('is the default', () => {
    expect(guard.postToolUse).toBe('redact');
    expect(updated(run('Bash', { stdout: `k ${KEY}` }, guard))).toBeDefined();
  });

  test('Bash shape: only stdout changes, keys and types stay', () => {
    const resp = { stdout: `x\n${KEY}\n`, stderr: '', interrupted: false, isImage: false, noOutputExpected: false };
    const out = run('Bash', resp);
    const u = updated(out);
    expect(Object.keys(u)).toEqual(Object.keys(resp));
    expect(u.stdout).toMatch(/^x\n\[REDACTED: .+\]\n$/);
    expect(u.stdout).not.toContain(KEY);
    expect({ ...u, stdout: '' }).toEqual({ ...resp, stdout: '' });
    expect(resp.stdout).toContain(KEY); // input not mutated
  });

  test('Read shape: only file.content changes', () => {
    const resp = { type: 'text', file: { filePath: '/r/notes.txt', content: `KEY=${KEY}`, numLines: 1, startLine: 1, totalLines: 1 } };
    const u = updated(run('Read', resp));
    expect(u.file.content).toMatch(MARK);
    expect(u.file.content).not.toContain(KEY);
    expect({ ...u, file: { ...u.file, content: '' } }).toEqual({ ...resp, file: { ...resp.file, content: '' } });
  });

  test('Grep content shape: only content changes; files shape returns null', () => {
    const resp = { mode: 'content', numFiles: 1, filenames: ['/r/a.txt'], content: `/r/a.txt:1:KEY=${KEY}`, numLines: 1, totalLines: 1 };
    const u = updated(run('Grep', resp));
    expect(u.content).toMatch(MARK);
    expect({ ...u, content: '' }).toEqual({ ...resp, content: '' });
    expect(run('Grep', { mode: 'files_with_matches', filenames: ['/r/a.txt', '/r/b.txt'], numFiles: 2, totalFiles: 2 })).toBeNull();
  });

  test('WebFetch shape: only result changes', () => {
    const resp = { bytes: 100, code: 200, codeText: 'OK', result: `token ${KEY}`, durationMs: 12, url: 'https://example.com/x' };
    const u = updated(run('WebFetch', resp));
    expect(u.result).toMatch(MARK);
    expect({ ...u, result: '' }).toEqual({ ...resp, result: '' });
  });

  test('MCP content blocks: text redacted, image block untouched', () => {
    const image = { type: 'image', data: 'iVBORw0KGgo=', mimeType: 'image/png' };
    const out = run('mcp__srv__tool', [{ type: 'text', text: `k ${KEY}` }, image]);
    const u = updated(out);
    expect(u).toHaveLength(2);
    expect(u[0].type).toBe('text');
    expect(u[0].text).toMatch(MARK);
    expect(u[1]).toEqual(image);
  });

  test('MCP string response returns a string', () => {
    const u = updated(run('mcp__srv__tool', `secret ${KEY}`));
    expect(typeof u).toBe('string');
    expect(u).toMatch(MARK);
    expect(u).not.toContain(KEY);
  });

  test('replaces repeated and different secrets', () => {
    const u = updated(run('Bash', { stdout: `${KEY} and ${KEY}\n${KEY2}\n${AWS}`, stderr: `again ${KEY2}` }));
    for (const s of [KEY, KEY2, AWS]) {
      expect(u.stdout).not.toContain(s);
      expect(u.stderr).not.toContain(s);
    }
    expect(u.stdout.match(/\[REDACTED/g)).toHaveLength(4);
    expect(u.stderr).toMatch(MARK);
  });

  test('a finding spanning two leaves is warned about, the rest is still redacted', () => {
    // A multi-line secret cut across two string leaves can't be located in either.
    const pem = (body: string) => j('-----BEGIN RSA PRIVATE', ' KEY-----\n', body, '\n-----END RSA PRIVATE', ' KEY-----');
    const full = pem('MIIEowIBAAKCAQEAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx');
    const cut = full.indexOf('\n', 40);
    const split = { a: full.slice(0, cut), b: full.slice(cut + 1), c: `tok ${KEY2}` };
    const out = run('Bash', split);
    const u = updated(out);
    expect(u).toBeDefined();
    expect(u.c).toMatch(MARK);
    expect(u.c).not.toContain(KEY2);
    expect(out?.systemMessage).toMatch(/could not be redacted/);
    expect(out?.systemMessage).toMatch(/rotating/);
  });

  test('image output is not rewritten (warn behaviour)', () => {
    const out = run('Bash', { stdout: `k ${KEY}`, stderr: '', isImage: true });
    expect(out).not.toBeNull();
    expect(out?.hookSpecificOutput.updatedToolOutput).toBeUndefined();
    expect(out?.systemMessage).toMatch(/rotating/);
  });

  test('Read of a non-text type is not rewritten', () => {
    const out = run('Read', { type: 'pdf', file: { content: `k ${KEY}` } });
    expect(out?.hookSpecificOutput.updatedToolOutput).toBeUndefined();
    expect(out).not.toBeNull();
  });

  test('"warn" gives the old output and "off" gives null', () => {
    const out = run('Bash', { stdout: `k ${KEY}` }, warnGuard);
    expect(out?.hookSpecificOutput.updatedToolOutput).toBeUndefined();
    expect(out?.systemMessage).toMatch(/it is now in the conversation/);
    expect(out?.systemMessage).toMatch(/rotating/);
    expect(run('Bash', { stdout: `k ${KEY}` }, resolveToolGuardConfig({ postToolUse: 'off' }))).toBeNull();
  });

  test('messages never contain the raw secret and mask the summary', () => {
    const out = run('Bash', { stdout: `k ${KEY}` });
    expect(out?.systemMessage).toMatch(/redacted 1 sensitive item\(s\) from Bash output before Claude saw them/);
    expect(out?.systemMessage).not.toMatch(/rotating/);
    expect(out?.systemMessage).toContain(maskMatch(KEY));
    for (const text of [out?.systemMessage, out?.hookSpecificOutput.additionalContext]) expect(text).not.toContain(KEY);
    expect(out?.hookSpecificOutput.additionalContext).toMatch(/do not guess or reconstruct/);
    expect(out?.hookSpecificOutput.additionalContext).toMatch(/Never write a marker into a file/);
    // Bash has no file path to allow, so the hint points at allowedValues.
    expect(out?.hookSpecificOutput.additionalContext).toMatch(/allowedValues/);
  });

  test('emails are not redacted by default but are with emails "warn"', () => {
    expect(run('Bash', { stdout: 'Author: Jane <jane@acme-corp.io>' })).toBeNull();
    const u = updated(run('Bash', { stdout: 'Author: Jane <jane@acme-corp.io>' }, resolveToolGuardConfig({ emails: 'warn' })));
    expect(u.stdout).toMatch(MARK);
  });

  test('allowedPaths still skips redaction', () => {
    const g = resolveToolGuardConfig({ allowedPaths: ['tests/**'] });
    expect(run('Read', { type: 'text', file: { content: KEY } }, g, { file_path: '/repo/tests/f.ts' })).toBeNull();
  });

  test('notes when output was truncated for scanning', () => {
    const g = resolveToolGuardConfig({ maxScanBytes: 100 });
    const out = run('Bash', { stdout: `${KEY}\n${'x'.repeat(500)}` }, g);
    expect(out?.systemMessage).toMatch(/maxScanBytes/);
    expect(updated(out).stdout).toMatch(MARK);
  });

  test('falls back to the warning on an internal error', () => {
    const deep: any = { stdout: `k ${KEY}` };
    let cur = deep;
    for (let i = 0; i < 100; i++) cur = cur.n = {};
    const out = run('Bash', deep);
    expect(out).not.toBeNull();
    expect(out?.hookSpecificOutput.updatedToolOutput).toBeUndefined();
    expect(out?.systemMessage).toMatch(/rotating/);
  });
});

describe('postToolUse config values', () => {
  const load = (v: unknown) => {
    const file = path.join(mkdtempSync(path.join(os.tmpdir(), 'pg-tg-')), '.privacy-guard.json');
    writeFileSync(file, JSON.stringify({ toolGuard: { postToolUse: v } }));
    return resolveToolGuardConfig(new ConfigLoader(file).getConfig().toolGuard).postToolUse;
  };
  test.each(['redact', 'warn', 'off'])('keeps "%s"', (v) => expect(load(v)).toBe(v));
  test('resolves "nope" to "redact"', () => expect(load('nope')).toBe('redact'));
});

describe('follow-ups: markers, MCP keys, truncation, rule names, hints', () => {
  const j = (...parts: string[]) => parts.join('');
  const KEY = j('sk-proj-', 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEF');
  const MARKER = '[REDACTED: OpenAI API Key]';
  const modes: Array<[string, 'ask' | 'deny']> = [['default', 'ask'], ['auto', 'deny']];
  const pre = (tool_name: string, tool_input: Record<string, unknown>, mode = 'default', g = guard) =>
    checkPreToolUse({ hook_event_name: 'PreToolUse', tool_name, tool_input, permission_mode: mode, cwd: '/p' }, g, scanner, noFiles);
  const decisionOf = (out: ReturnType<typeof pre>) => out?.hookSpecificOutput.permissionDecision;
  const post = (tool_name: string, tool_response: unknown, tool_input: Record<string, unknown> = {}, g = guard) =>
    checkPostToolUse({ hook_event_name: 'PostToolUse', tool_name, tool_input, tool_response }, g, scanner);

  describe.each(modes)('writing a redaction marker (%s mode -> %s)', (mode, expected) => {
    test.each([
      ['Write', { file_path: 'config.yml', content: `db: ${MARKER}\n` }],
      ['Edit', { file_path: 'config.yml', old_string: 'port: 1', new_string: `port: 2\nkey: ${MARKER}` }],
      ['MultiEdit', { file_path: 'config.yml', edits: [{ old_string: 'a', new_string: MARKER }] }],
      ['NotebookEdit', { notebook_path: 'n.ipynb', new_source: `k = "${MARKER}"` }],
      ['Bash', { command: `printf 'key=${MARKER}' > .env.local` }],
      ['mcp__filesystem__write_file', { path: 'config.yml', content: MARKER }],
      ['mcp__filesystem__edit_file', { path: 'config.yml', edits: [{ oldText: 'a', newText: MARKER }] }],
    ])('%s is stopped', (tool, input) => {
      const out = pre(tool, input as Record<string, unknown>, mode);
      expect(decisionOf(out)).toBe(expected);
      expect(out?.hookSpecificOutput.permissionDecisionReason).toMatch(/REDACTED: \.\.\.\] marker/);
    });
  });

  test('writes without a marker, and allowed paths, pass', () => {
    expect(pre('Write', { file_path: 'a.txt', content: 'hello' })).toBeNull();
    expect(pre('Edit', { file_path: 'a.txt', old_string: MARKER, new_string: 'x' })).toBeNull();
    const g = resolveToolGuardConfig({ allowedPaths: ['docs/**'] });
    expect(pre('Write', { file_path: 'docs/redaction.md', content: `Looks like ${MARKER}` }, 'auto', g)).toBeNull();
  });

  test('preToolUseNeedsScan only for writes that carry a marker', () => {
    expect(preToolUseNeedsScan({ tool_name: 'Write', tool_input: { file_path: 'a', content: 'x' } })).toBe(false);
    expect(preToolUseNeedsScan({ tool_name: 'Write', tool_input: { file_path: 'a', content: MARKER } })).toBe(true);
    expect(preToolUseNeedsScan({ tool_name: 'mcp__x__write', tool_input: { text: MARKER } })).toBe(true);
  });

  test('relativePath is a path argument', () => {
    expect(extractMcpArgs({ relativePath: '.env' }).paths).toEqual(['.env']);
    expect(decisionOf(pre('mcp__x__read', { relativePath: '.env' }, 'auto'))).toBe('deny');
  });

  test('output past maxScanBytes with nothing found says it was not fully scanned', () => {
    const g = resolveToolGuardConfig({ maxScanBytes: 1000 });
    const out = post('Bash', { stdout: 'a'.repeat(2000) + KEY, stderr: '', interrupted: false, isImage: false }, {}, g);
    expect(out?.systemMessage).toMatch(/longer than maxScanBytes \(1000\)/);
    expect(out?.hookSpecificOutput.updatedToolOutput).toBeUndefined();
    expect(post('Bash', { stdout: 'a'.repeat(500), stderr: '' }, {}, g)).toBeNull();
  });

  test('a vendor-specific rule names the marker, not a generic one', () => {
    const ghp = j('ghp', '_', 'q8Zx3vL0pRt7NwB2kYh9Fd4JsMa6Ue1Cz9Yb');
    const out = post('Bash', { stdout: `github_token: "${ghp}"`, stderr: '' });
    const stdout = (out?.hookSpecificOutput.updatedToolOutput as { stdout: string }).stdout;
    expect(stdout).toBe('github_token: "[REDACTED: GitHub Token]"');
  });

  test('the hint points at allowedPaths for Read and at allowedValues for MCP tools', () => {
    const read = post('Read', { type: 'text', file: { filePath: '/p/a.txt', content: KEY } }, { file_path: '/p/a.txt' });
    expect(read?.hookSpecificOutput.additionalContext).toMatch(/allowedPaths/);
    const mcp = post('mcp__vault__get', [{ type: 'text', text: KEY }]);
    expect(mcp?.hookSpecificOutput.additionalContext).toMatch(/allowedValues/);
    expect(mcp?.hookSpecificOutput.additionalContext).not.toMatch(/allowedPaths/);
  });
});
