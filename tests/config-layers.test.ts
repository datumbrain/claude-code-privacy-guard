import { afterEach, beforeEach, describe, expect, jest, test } from '@jest/globals';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ConfigLoader } from '../src/config/loader';
import { writeAllowlists, writeSettings } from '../src/cli/config-writer';
import { parseSettings } from '../src/cli/validate';

let root: string;
let home: string;
let project: string;
const NAME = '.privacy-guard.json';
const write = (dir: string, config: unknown) =>
  fs.writeFileSync(path.join(dir, NAME), typeof config === 'string' ? config : JSON.stringify(config));
const load = () => ConfigLoader.load(project, home).config;

beforeEach(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), 'pg-layers-'));
  home = path.join(root, 'home');
  project = path.join(root, 'work', 'project');
  fs.mkdirSync(home);
  fs.mkdirSync(project, { recursive: true });
  jest.spyOn(console, 'warn').mockImplementation(() => {});
  jest.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  jest.restoreAllMocks();
  fs.rmSync(root, { recursive: true, force: true });
});

describe('project config over global config', () => {
  test('keys the project does not set come from the global config', () => {
    write(home, { mode: 'redact', disabledRules: ['a'] });
    write(project, { toolGuard: { allowedPaths: ['tests/**'] } });
    expect(load()).toMatchObject({ mode: 'redact', disabledRules: ['a'], toolGuard: { allowedPaths: ['tests/**'] } });
  });

  test('keys the project sets win, and lists are replaced', () => {
    write(home, { mode: 'redact', disabledRules: ['a'], allowedDomains: ['x.io'] });
    write(project, { mode: 'block', disabledRules: ['b'], allowedDomains: [] });
    expect(load()).toMatchObject({ mode: 'block', disabledRules: ['b'], allowedDomains: [] });
  });

  test('toolGuard and piiProfile merge field by field', () => {
    write(home, { toolGuard: { preToolUse: 'deny', emails: 'guard' }, piiProfile: { ssn: true, phone: true } });
    write(project, { toolGuard: { emails: 'off' }, piiProfile: { phone: false } });
    expect(load().toolGuard).toEqual({ preToolUse: 'deny', emails: 'off' });
    expect(load().piiProfile).toEqual({ ssn: true });
  });

  test('invalid project fields do not discard the global ones', () => {
    write(home, { toolGuard: { preToolUse: 'deny' }, piiProfile: { ssn: true } });
    write(project, { toolGuard: { preToolUse: 'nope' }, piiProfile: 'yes' });
    expect(load().toolGuard).toEqual({ preToolUse: 'deny' });
    expect(load().piiProfile).toEqual({ ssn: true });
  });

  test('a malformed file is ignored, the other one still applies', () => {
    write(home, { mode: 'redact' });
    write(project, '{ nope');
    expect(load().mode).toBe('redact');
    write(home, '{ nope');
    write(project, { mode: 'warn' });
    expect(load().mode).toBe('warn');
  });

  test('a relative rules path resolves from the file that declares it; null resets it', () => {
    write(home, { externalRulesJsonPath: './rules.json' });
    write(project, {});
    expect(load().externalRulesJsonPath).toBe(path.join(home, 'rules.json'));
    write(project, { externalRulesJsonPath: './own.json' });
    expect(load().externalRulesJsonPath).toBe('./own.json');
    write(project, { externalRulesJsonPath: null });
    expect(load().externalRulesJsonPath).toBeUndefined();
  });

  test('works with only a global config, or none', () => {
    expect(load().mode).toBe('block');
    write(home, { mode: 'warn' });
    expect(load().mode).toBe('warn');
  });
});

describe('the rules editor saves only what changed', () => {
  const shown = {
    enabled: true, mode: 'redact' as const, copyCleanedPrompt: true,
    externalRulesMode: 'coding-only' as const, externalRulesJsonPath: '/rules.json',
  };
  const file = () => path.join(project, NAME);
  const saved = () => JSON.parse(fs.readFileSync(file(), 'utf-8'));

  test('settings: inherited values are not pinned in the project file', () => {
    write(project, { toolGuard: { emails: 'off' } });
    writeSettings(file(), { ...shown, copyCleanedPrompt: false }, shown);
    expect(saved()).toEqual({ toolGuard: { emails: 'off' }, copyCleanedPrompt: false });
  });

  test('settings: clearing the rules path in a project is saved as null', () => {
    write(project, {});
    writeSettings(file(), { ...shown, externalRulesJsonPath: '' }, shown);
    expect(saved()).toEqual({ externalRulesJsonPath: null });
  });

  test('allowlists: only the edited list is written', () => {
    write(project, {});
    const lists = { allowedDomains: ['x.io'], allowedValues: ['v'], allowedPatterns: [] };
    writeAllowlists(file(), { ...lists, allowedValues: ['v', 'w'] }, lists);
    expect(saved()).toEqual({ allowedValues: ['v', 'w'] });
  });

  test('parseSettings requires a boolean copyCleanedPrompt', () => {
    expect(parseSettings(shown)).toEqual(shown);
    expect(() => parseSettings({ ...shown, copyCleanedPrompt: 'yes' })).toThrow('copyCleanedPrompt');
  });
});
