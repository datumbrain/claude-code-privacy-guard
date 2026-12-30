/**
 * Configuration loading and management
 */
import { PrivacyGuardConfig } from '../types/findings.js';
export declare class ConfigLoader {
    private config;
    /**
     * With a globalPath, configPath is layered over it: a key the project file
     * sets wins, everything else comes from the global file. toolGuard and
     * piiProfile are merged field by field; lists are replaced, not joined.
     */
    constructor(configPath?: string, globalPath?: string);
    /** The effective config for a directory, and the nearest config file (if any). */
    static load(startDir?: string, homeDir?: string): {
        config: PrivacyGuardConfig;
        configPath: string | null;
    };
    getConfig(): PrivacyGuardConfig;
    private loadConfig;
    /**
     * Find the nearest config file: walking up from startDir (the filesystem
     * root included), else the global one in the home directory, so
     * ~/.privacy-guard.json also covers projects that live outside $HOME.
     */
    static findConfig(startDir?: string, homeDir?: string): string | null;
    /** The global config file in the home directory, or null. */
    static findGlobalConfig(homeDir?: string): string | null;
}
