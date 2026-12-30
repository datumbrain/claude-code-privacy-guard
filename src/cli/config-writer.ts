/**
 * Reads and writes the keys the rules-picker UI owns (disabledRules and the
 * three allowlists) in .privacy-guard.json without disturbing any other keys
 * the user has set.
 */

import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { ConfigLoader } from '../config/loader.js';
import { AllowlistPayload, SettingsPayload } from './validate.js';

/**
 * Resolves which config file to edit. An existing project-level config
 * (found by searching upward from cwd) always wins, since it's an explicit
 * per-project override. Otherwise this falls back to the user's home
 * directory rather than creating a new file in whatever project the CLI
 * happened to be run from - Privacy Guard protects the person, not one repo,
 * so a systemwide default is the sane default for a first save.
 */
export function resolveConfigPath(startDir: string = process.cwd()): string {
  return ConfigLoader.findConfig(startDir) || path.join(os.homedir(), '.privacy-guard.json');
}

export function isGlobalConfigPath(configPath: string): boolean {
  return path.dirname(configPath) === os.homedir();
}

export function writeDisabledRules(configPath: string, disabledRules: string[]): void {
  writeConfigKeys(configPath, { disabledRules: [...disabledRules].sort() });
}

/**
 * Writes the settings-panel keys that differ from what the panel showed. In a
 * project config the untouched ones stay inherited from the global config
 * instead of being pinned in the project file. An empty externalRulesJsonPath
 * means "use the bundled list": the key is removed from the global config, and
 * written as null in a project one, where removing it would inherit again.
 */
export function writeSettings(configPath: string, settings: SettingsPayload, shown: SettingsPayload): void {
  const keys = changedKeys(settings, shown) as Record<string, unknown>;
  if (keys.externalRulesJsonPath === '') {
    keys.externalRulesJsonPath = isGlobalConfigPath(configPath) ? undefined : null;
  }
  writeConfigKeys(configPath, keys);
}

/**
 * Writes the allowlists that differ from what the UI showed, preserving every
 * other key. Entries are written in the order the user added them (unlike
 * disabledRules, which is sorted for a stable diff), since the list is
 * hand-curated and order carries intent.
 */
export function writeAllowlists(
  configPath: string,
  allowlists: AllowlistPayload,
  shown?: AllowlistPayload
): void {
  const { allowedDomains, allowedValues, allowedPatterns } = allowlists;
  const next = { allowedDomains, allowedValues, allowedPatterns };
  writeConfigKeys(configPath, shown ? changedKeys(next, shown) : next);
}

function changedKeys<T extends object>(next: T, shown: T): Partial<T> {
  return Object.fromEntries(
    Object.entries(next).filter(([key, value]) => JSON.stringify(value) !== JSON.stringify(shown[key as keyof T]))
  ) as Partial<T>;
}

export function writeConfigKeys(configPath: string, keys: Record<string, unknown>): void {
  let existing: Record<string, unknown> = {};

  if (fs.existsSync(configPath)) {
    try {
      existing = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
    } catch {
      // Malformed existing config - fail loudly rather than silently clobbering it.
      throw new Error(`Could not parse existing config at ${configPath}; fix or remove it before saving.`);
    }
  }

  if (Object.keys(keys).length === 0) return;
  const updated = { ...existing, ...keys };
  fs.writeFileSync(configPath, JSON.stringify(updated, null, 2) + '\n', 'utf-8');
}
