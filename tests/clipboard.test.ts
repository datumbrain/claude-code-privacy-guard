/**
 * The prompt hook runs here against a fake clipboard tool on PATH, so the tests
 * never touch the real clipboard.
 */
import { afterEach, beforeEach, describe, expect, test } from '@jest/globals';
import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { clipboardCommands } from '../src/hook/clipboard';

const HOOK = path.resolve(__dirname, '../scripts/prompt-guard.js');
const names = (platform: NodeJS.Platform, env: NodeJS.ProcessEnv) => clipboardCommands(platform, env).map((c) => c.command);

describe('clipboardCommands', () => {
  test('picks the tool for the platform', () => {
    expect(names('darwin', {})).toEqual(['pbcopy']);
    expect(names('win32', { SystemRoot: 'D:\\Win' })).toEqual(['D:\\Win\\System32\\clip.exe']);
    expect(names('linux', { WAYLAND_DISPLAY: 'w', DISPLAY: ':0' })).toEqual(['wl-copy', 'xclip', 'xsel']);
    expect(names('linux', { WSL_DISTRO_NAME: 'Ubuntu' })).toEqual(['clip.exe']);
  });

  test('has none without a display or over SSH', () => {
    expect(names('linux', {})).toEqual([]);
    expect(names('darwin', { SSH_CONNECTION: 'x' })).toEqual([]);
  });
});

const onPosix = process.platform === 'win32' ? describe.skip : describe;

onPosix('prompt hook clipboard copy', () => {
  let dir: string;
  let out: string;

  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-clip-'));
    out = path.join(dir, 'clipboard.txt');
  });
  afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

  function run(config: object, { prompt = 'grüße to jane@acmecorp.io', exit = 0 } = {}) {
    for (const tool of ['pbcopy', 'xclip']) {
      fs.writeFileSync(path.join(dir, tool), `#!/bin/sh\ncat > "${out}"\nexit ${exit}\n`, { mode: 0o755 });
    }
    fs.writeFileSync(path.join(dir, '.privacy-guard.json'), JSON.stringify(config));
    const env: NodeJS.ProcessEnv = { ...process.env, PATH: `${dir}:${process.env.PATH}`, DISPLAY: ':0', XDG_CACHE_HOME: dir };
    for (const key of ['SSH_CONNECTION', 'SSH_TTY', 'WAYLAND_DISPLAY', 'WSL_DISTRO_NAME']) delete env[key];
    const stdout = execFileSync(process.execPath, [HOOK], { input: JSON.stringify({ prompt }), cwd: dir, env, encoding: 'utf-8' });
    return stdout.trim() ? JSON.parse(stdout) : null;
  }

  test('redact mode copies the cleaned prompt and says so', () => {
    const response = run({ mode: 'redact' });
    expect(fs.readFileSync(out, 'utf-8')).toBe('grüße to <EMAIL_ADDRESS_1>');
    expect(response.decision).toBe('block');
    expect(response.reason).toContain('A cleaned copy is on your clipboard');
    expect(response.reason).toContain('---\ngrüße to <EMAIL_ADDRESS_1>\n---');
  });

  test('does not claim a copy when the clipboard tool fails', () => {
    const response = run({ mode: 'redact' }, { exit: 1 });
    expect(response.decision).toBe('block');
    expect(response.reason).not.toContain('on your clipboard');
    expect(response.reason).toContain('<EMAIL_ADDRESS_1>');
  });

  test.each([
    ['copyCleanedPrompt is false', { mode: 'redact', copyCleanedPrompt: false }, undefined],
    ['the mode is block', { mode: 'block' }, undefined],
    ['the mode is warn', { mode: 'warn' }, undefined],
    ['the prompt is clean', { mode: 'redact' }, 'hello'],
  ])('leaves the clipboard alone when %s', (_name, config, prompt) => {
    run(config, { prompt });
    expect(fs.existsSync(out)).toBe(false);
  });
});
