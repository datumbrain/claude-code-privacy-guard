/**
 * Puts text on the system clipboard with the platform's own tool. Best effort:
 * returns false when there is no clipboard to use, so the caller can fall back
 * to showing the text only.
 */

import { spawnSync } from 'child_process';
import * as path from 'path';

interface ClipboardCommand {
  command: string;
  args: string[];
  /** clip.exe reads UTF-16 with a byte order mark; the others read UTF-8. */
  utf16?: boolean;
}

// Well inside the hook's own 10s timeout, even if every candidate hangs.
const TIMEOUT_MS = 1500;

export function clipboardCommands(platform: NodeJS.Platform, env: NodeJS.ProcessEnv): ClipboardCommand[] {
  // Over SSH this would fill the remote machine's clipboard, not the user's.
  if (env.SSH_CONNECTION || env.SSH_TTY) return [];
  if (platform === 'darwin') return [{ command: 'pbcopy', args: [] }];
  if (platform === 'win32') {
    // Full path: Windows looks in the current directory (the project) first.
    return [{ command: path.win32.join(env.SystemRoot || 'C:\\Windows', 'System32', 'clip.exe'), args: [], utf16: true }];
  }
  const commands: ClipboardCommand[] = [];
  if (env.WSL_DISTRO_NAME) commands.push({ command: 'clip.exe', args: [], utf16: true });
  if (env.WAYLAND_DISPLAY) commands.push({ command: 'wl-copy', args: [] });
  if (env.DISPLAY) {
    commands.push({ command: 'xclip', args: ['-selection', 'clipboard'] }, { command: 'xsel', args: ['--clipboard', '--input'] });
  }
  return commands;
}

export function copyToClipboard(text: string): boolean {
  return clipboardCommands(process.platform, process.env).some(({ command, args, utf16 }) => {
    const result = spawnSync(command, args, {
      input: utf16 ? Buffer.from('\ufeff' + text, 'utf16le') : text,
      stdio: ['pipe', 'ignore', 'ignore'],
      timeout: TIMEOUT_MS,
      windowsHide: true,
      // Without a UTF-8 locale pbcopy garbles non-ASCII text.
      env: { ...process.env, LC_CTYPE: 'UTF-8' },
    });
    return !result.error && result.status === 0;
  });
}
