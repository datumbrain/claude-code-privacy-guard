/**
 * Reads and writes the keys the rules-picker UI owns (disabledRules and the
 * three allowlists) in .privacy-guard.json without disturbing any other keys
 * the user has set.
 */
import { AllowlistPayload, SettingsPayload } from './validate.js';
/**
 * Resolves which config file to edit. An existing project-level config
 * (found by searching upward from cwd) always wins, since it's an explicit
 * per-project override. Otherwise this falls back to the user's home
 * directory rather than creating a new file in whatever project the CLI
 * happened to be run from - Privacy Guard protects the person, not one repo,
 * so a systemwide default is the sane default for a first save.
 */
export declare function resolveConfigPath(startDir?: string): string;
export declare function isGlobalConfigPath(configPath: string): boolean;
export declare function writeDisabledRules(configPath: string, disabledRules: string[]): void;
/**
 * Writes the settings-panel keys that differ from what the panel showed. In a
 * project config the untouched ones stay inherited from the global config
 * instead of being pinned in the project file. An empty externalRulesJsonPath
 * means "use the bundled list": the key is removed from the global config, and
 * written as null in a project one, where removing it would inherit again.
 */
export declare function writeSettings(configPath: string, settings: SettingsPayload, shown: SettingsPayload): void;
/**
 * Writes the allowlists that differ from what the UI showed, preserving every
 * other key. Entries are written in the order the user added them (unlike
 * disabledRules, which is sorted for a stable diff), since the list is
 * hand-curated and order carries intent.
 */
export declare function writeAllowlists(configPath: string, allowlists: AllowlistPayload, shown?: AllowlistPayload): void;
export declare function writeConfigKeys(configPath: string, keys: Record<string, unknown>): void;
