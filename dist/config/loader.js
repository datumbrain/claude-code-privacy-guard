/**
 * Configuration loading and management
 */
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
const VALID_MODES = ['block', 'redact', 'warn'];
// Every key PrivacyGuardConfig recognizes. Used only to warn on typos (e.g.
// "alowedValues") - unknown keys are still merged through untouched so the
// config-UI's "preserve unknown keys on save" behavior keeps working.
const KNOWN_CONFIG_KEYS = new Set([
    'enabled',
    'mode',
    'copyCleanedPrompt',
    'allowedDomains',
    'disabledRules',
    'externalRulesJsonPath',
    'externalRulesMode',
    'allowedValues',
    'allowedPatterns',
    'piiProfile',
    'toolGuard',
]);
const CONFIG_NAMES = ['.privacy-guard.json', 'privacy-guard.json', '.privacy-guard.config.json'];
function configIn(dir) {
    for (const name of CONFIG_NAMES) {
        const configPath = path.join(dir, name);
        if (fs.existsSync(configPath))
            return configPath;
    }
    return null;
}
const DEFAULT_CONFIG = {
    enabled: true,
    mode: 'block',
    copyCleanedPrompt: true,
    allowedDomains: [],
    disabledRules: [],
    allowedValues: [],
    allowedPatterns: [],
    piiProfile: {},
    toolGuard: {},
};
const PII_PROFILE_KEYS = ['creditCard', 'ssn', 'phone'];
// Only a literal `true` enables a detector; anything malformed is treated as
// off so a typo can never silently widen what the guard scans.
function normalizePiiProfile(value) {
    const profile = {};
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return profile;
    for (const key of PII_PROFILE_KEYS) {
        if (value[key] === true)
            profile[key] = true;
    }
    return profile;
}
const STRING_LIST_KEYS = ['allowedDomains', 'disabledRules', 'allowedValues', 'allowedPatterns'];
// The scanner iterates these lists. A bare string would be iterated one
// character at a time - "allowedPatterns": "^sk-test-.*$" became the patterns
// "^", "s", "k", ".", ... and "." allowed every finding - and any other type
// crashed the hook, which then let the prompt through unscanned. A single
// string is taken as a one-item list; anything else falls back to [].
function normalizeStringList(key, value, configPath) {
    if (typeof value === 'string') {
        console.warn(`Privacy Guard: "${key}" in ${configPath} should be a list of strings - treating it as ["${value}"]`);
        return value ? [value] : [];
    }
    if (!Array.isArray(value)) {
        if (value !== undefined && value !== null) {
            console.warn(`Privacy Guard: "${key}" in ${configPath} should be a list of strings - ignoring it`);
        }
        return [];
    }
    const strings = value.filter((item) => typeof item === 'string' && item.length > 0);
    if (strings.length !== value.length) {
        console.warn(`Privacy Guard: ignoring non-string entries in "${key}" in ${configPath}`);
    }
    return strings;
}
// Keep only well-typed toolGuard fields; anything malformed falls back to the
// default for that field (see DEFAULT_TOOL_GUARD in hook/tool-guard.ts).
function normalizeToolGuard(value) {
    const out = {};
    if (!value || typeof value !== 'object' || Array.isArray(value))
        return out;
    const v = value;
    if (typeof v.enabled === 'boolean')
        out.enabled = v.enabled;
    if (v.preToolUse === 'ask' || v.preToolUse === 'deny' || v.preToolUse === 'off')
        out.preToolUse = v.preToolUse;
    if (v.postToolUse === 'redact' || v.postToolUse === 'warn' || v.postToolUse === 'off')
        out.postToolUse = v.postToolUse;
    if (v.emails === 'off' || v.emails === 'warn' || v.emails === 'guard')
        out.emails = v.emails;
    const strings = (x) => (Array.isArray(x) ? x.filter((s) => typeof s === 'string' && s.length > 0) : undefined);
    const sensitive = strings(v.sensitivePaths);
    if (sensitive)
        out.sensitivePaths = sensitive;
    const allowed = strings(v.allowedPaths);
    if (allowed)
        out.allowedPaths = allowed;
    if (typeof v.maxScanBytes === 'number' && Number.isFinite(v.maxScanBytes) && v.maxScanBytes > 0) {
        out.maxScanBytes = Math.floor(v.maxScanBytes);
    }
    for (const key of Object.keys(v)) {
        if (!['enabled', 'preToolUse', 'postToolUse', 'emails', 'sensitivePaths', 'allowedPaths', 'maxScanBytes'].includes(key)) {
            console.warn(`Privacy Guard: unknown toolGuard key "${key}" - check for a typo`);
        }
    }
    return out;
}
function readLayer(configPath) {
    if (!configPath)
        return {};
    try {
        if (!fs.existsSync(configPath))
            return {};
        const layer = JSON.parse(fs.readFileSync(configPath, 'utf-8'));
        if (!layer || typeof layer !== 'object' || Array.isArray(layer)) {
            throw new Error('config must be a JSON object');
        }
        for (const key of Object.keys(layer)) {
            if (!KNOWN_CONFIG_KEYS.has(key)) {
                console.warn(`Privacy Guard: unknown config key "${key}" in ${configPath} - check for a typo`);
            }
        }
        if ('enabled' in layer && typeof layer.enabled !== 'boolean') {
            console.warn(`Privacy Guard: "enabled" in ${configPath} must be true or false - keeping the guard enabled`);
            layer.enabled = true;
        }
        if ('mode' in layer && !VALID_MODES.includes(layer.mode)) {
            console.warn(`Privacy Guard: invalid "mode" value "${layer.mode}" in config, falling back to "block"`);
            layer.mode = 'block';
        }
        if ('copyCleanedPrompt' in layer && typeof layer.copyCleanedPrompt !== 'boolean') {
            console.warn(`Privacy Guard: "copyCleanedPrompt" in ${configPath} must be true or false - ignoring it`);
            delete layer.copyCleanedPrompt;
        }
        for (const key of STRING_LIST_KEYS) {
            if (key in layer)
                layer[key] = normalizeStringList(key, layer[key], configPath);
        }
        if ('externalRulesMode' in layer && layer.externalRulesMode !== 'coding-only' && layer.externalRulesMode !== 'all') {
            console.warn(`Privacy Guard: invalid "externalRulesMode" "${layer.externalRulesMode}" in ${configPath}, ignoring it`);
            delete layer.externalRulesMode;
        }
        const rulesPath = layer.externalRulesJsonPath;
        if (rulesPath !== undefined && rulesPath !== null && (typeof rulesPath !== 'string' || !rulesPath)) {
            console.warn(`Privacy Guard: "externalRulesJsonPath" in ${configPath} must be a non-empty string - ignoring it`);
            delete layer.externalRulesJsonPath;
        }
        if ('piiProfile' in layer && (!layer.piiProfile || typeof layer.piiProfile !== 'object' || Array.isArray(layer.piiProfile))) {
            delete layer.piiProfile;
        }
        if ('toolGuard' in layer)
            layer.toolGuard = normalizeToolGuard(layer.toolGuard);
        return layer;
    }
    catch (error) {
        console.error(`Failed to load config ${configPath}, ignoring it:`, error);
        return {};
    }
}
export class ConfigLoader {
    config;
    /**
     * With a globalPath, configPath is layered over it: a key the project file
     * sets wins, everything else comes from the global file. toolGuard and
     * piiProfile are merged field by field; lists are replaced, not joined.
     */
    constructor(configPath, globalPath) {
        this.config = this.loadConfig(configPath, globalPath);
    }
    /** The effective config for a directory, and the nearest config file (if any). */
    static load(startDir = process.cwd(), homeDir = os.homedir()) {
        const configPath = ConfigLoader.findConfig(startDir, homeDir);
        const globalPath = ConfigLoader.findGlobalConfig(homeDir);
        return { config: new ConfigLoader(configPath ?? undefined, globalPath ?? undefined).getConfig(), configPath };
    }
    getConfig() {
        return { ...this.config };
    }
    loadConfig(configPath, globalPath) {
        const project = readLayer(configPath);
        const global = globalPath && globalPath !== configPath ? readLayer(globalPath) : {};
        // A relative rules path belongs to the file that declares it. Callers
        // resolve against configPath, so an inherited one is made absolute here.
        if (globalPath && global.externalRulesJsonPath) {
            global.externalRulesJsonPath = path.resolve(path.dirname(globalPath), global.externalRulesJsonPath);
        }
        const { externalRulesJsonPath, ...rest } = { ...global, ...project };
        return {
            ...DEFAULT_CONFIG,
            ...rest,
            ...(externalRulesJsonPath ? { externalRulesJsonPath } : {}),
            piiProfile: normalizePiiProfile({ ...global.piiProfile, ...project.piiProfile }),
            toolGuard: { ...global.toolGuard, ...project.toolGuard },
        };
    }
    /**
     * Find the nearest config file: walking up from startDir (the filesystem
     * root included), else the global one in the home directory, so
     * ~/.privacy-guard.json also covers projects that live outside $HOME.
     */
    static findConfig(startDir = process.cwd(), homeDir = os.homedir()) {
        let currentDir = path.resolve(startDir);
        for (;;) {
            const found = configIn(currentDir);
            if (found)
                return found;
            const parent = path.dirname(currentDir);
            if (parent === currentDir)
                break;
            currentDir = parent;
        }
        return configIn(homeDir);
    }
    /** The global config file in the home directory, or null. */
    static findGlobalConfig(homeDir = os.homedir()) {
        return configIn(homeDir);
    }
}
