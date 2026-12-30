/**
 * Puts text on the system clipboard with the platform's own tool. Best effort:
 * returns false when there is no clipboard to use, so the caller can fall back
 * to showing the text only.
 */
interface ClipboardCommand {
    command: string;
    args: string[];
    /** clip.exe reads UTF-16 with a byte order mark; the others read UTF-8. */
    utf16?: boolean;
}
export declare function clipboardCommands(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): ClipboardCommand[];
export declare function copyToClipboard(text: string): boolean;
export {};
