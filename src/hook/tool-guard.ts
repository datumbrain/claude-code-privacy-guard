/**
 * Tool I/O guard: PreToolUse and PostToolUse decisions.
 *
 * The prompt hook only sees what the user types. In practice the bigger leak
 * path is tool traffic: `Read` on `.env`, `cat ~/.aws/credentials` through
 * Bash, grep output full of tokens. This module decides what to do about it.
 *
 * - PreToolUse (Read, Grep, Bash): the only point where a leak can still be
 *   prevented. A tool call that targets a known-sensitive path, dumps the
 *   environment, or (for Read) points at a file whose contents contain
 *   secrets gets an "ask" (default) or "deny" permission decision.
 * - PostToolUse: by default ("redact") the detected values are replaced with
 *   [REDACTED: <title>] markers in a shape-preserving copy of the tool output,
 *   returned as hookSpecificOutput.updatedToolOutput, so Claude never sees
 *   them. Values that can't be located in a single string leaf, image output
 *   and any internal error fall back to "warn": a systemMessage tells the user
 *   what is now in the conversation so they can rotate it, and
 *   additionalContext asks Claude not to repeat the values.
 *
 * Email addresses are not credentials and turn up in ordinary source files and
 * `git log`, so by default neither hook counts them (`toolGuard.emails`).
 *
 * Everything here is pure (file access goes through an injectable reader) so
 * it can be unit-tested without spawning the hook.
 */

import * as os from 'os';
import * as path from 'path';
import { PrivacyScanner } from '../scanner/engine.js';
import { Category, Finding, ToolGuardConfig } from '../types/findings.js';
import { maskMatch } from './response.js';

export const DEFAULT_TOOL_GUARD: Required<ToolGuardConfig> = {
  enabled: true,
  preToolUse: 'ask',
  postToolUse: 'redact',
  emails: 'off',
  sensitivePaths: [],
  allowedPaths: [],
  maxScanBytes: 200_000,
};

/**
 * Paths that hold credentials by convention. A glob without "/" matches the
 * file's basename; one with "/" matches the end of the full path.
 */
export const DEFAULT_SENSITIVE_PATHS = [
  '.env',
  '.env.*',
  '*.pem',
  '*.key',
  '*.p12',
  '*.pfx',
  '*.jks',
  '*.keystore',
  // Also custom-named keys (id_rsa_work, id_ed25519_github); the matching
  // public keys are let through by "*.pub" in DEFAULT_ALLOWED_PATHS.
  'id_rsa*',
  'id_dsa*',
  'id_ecdsa*',
  'id_ed25519*',
  '.netrc',
  '_netrc',
  '.pgpass',
  '.git-credentials',
  '.npmrc',
  '.pypirc',
  '.htpasswd',
  '.vault-token',
  'credentials.json',
  'service-account*.json',
  '.aws/credentials',
  '.docker/config.json',
  '.kube/config',
  '.config/gcloud/application_default_credentials.json',
  '.config/gcloud/credentials.db',
  '/proc/*/environ',
];

/** Never treated as sensitive, even if a sensitive glob matches. */
export const DEFAULT_ALLOWED_PATHS = [
  '.env.example',
  '.env.sample',
  '.env.template',
  '.env.dist',
  '.env.defaults',
  '.env.*.example',
  '.env.*.sample',
  '.env.*.template',
  '*.pub',
];

export interface HookInput {
  hook_event_name?: string;
  tool_name?: string;
  tool_input?: Record<string, unknown>;
  tool_response?: unknown;
  cwd?: string;
  /** Session permission mode, e.g. "default", "acceptEdits", "plan", "auto", "bypassPermissions". */
  permission_mode?: string;
}

/**
 * Permission modes in which Claude Code resolves an "ask" without showing the
 * user a prompt (auto mode's classifier decides it; bypass and dontAsk never
 * prompt). An "ask" there protects nothing, so it is escalated to "deny".
 */
export const NON_INTERACTIVE_PERMISSION_MODES = new Set(['auto', 'bypassPermissions', 'dontAsk']);

export interface ToolHookOutput {
  systemMessage?: string;
  hookSpecificOutput: {
    hookEventName: 'PreToolUse' | 'PostToolUse';
    permissionDecision?: 'ask' | 'deny';
    permissionDecisionReason?: string;
    additionalContext?: string;
    /** PostToolUse only: replaces the tool's output before Claude sees it. */
    updatedToolOutput?: unknown;
  };
}

/** Reads up to `maxBytes` of a file, or returns null when it can't. */
export type FileReader = (filePath: string, maxBytes: number) => string | null;

export function resolveToolGuardConfig(config: ToolGuardConfig | undefined): Required<ToolGuardConfig> {
  return { ...DEFAULT_TOOL_GUARD, ...(config ?? {}) };
}

// --- path matching ---------------------------------------------------------

function globToRegExp(rawGlob: string): RegExp {
  // "./x" means x relative to the project, which is how every other relative
  // glob is already matched (against the end of the path).
  const glob = rawGlob.replace(/^(?:\.\/)+/, '');
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*' && glob[i + 1] === '*' && glob[i + 2] === '/') {
      // "**/" matches zero or more directories, so "**/secrets/*" also
      // matches a top-level "secrets/a".
      re += '(?:.*/)?';
      i += 2;
    } else if (ch === '*' && glob[i + 1] === '*') {
      re += '.*';
      i++;
    } else if (ch === '*') {
      re += '[^/]*';
    } else if (ch === '?') {
      re += '[^/]';
    } else {
      re += ch.replace(/[.+^${}()|[\]\\]/g, '\\$&');
    }
  }
  return glob.includes('/') ? new RegExp(`(?:^|/)${re.replace(/^\\?\//, '')}$`, 'i') : new RegExp(`^${re}$`, 'i');
}

function matchesAny(filePath: string, globs: string[]): boolean {
  const normalized = filePath.replace(/\\/g, '/');
  const base = normalized.split('/').pop() ?? normalized;
  return globs.some((glob) => {
    const re = globToRegExp(glob);
    return glob.replace(/^(?:\.\/)+/, '').includes('/') ? re.test(normalized) : re.test(base);
  });
}

export function isSensitivePath(filePath: string, guard: Required<ToolGuardConfig>): boolean {
  if (!filePath) return false;
  if (matchesAny(filePath, [...DEFAULT_ALLOWED_PATHS, ...guard.allowedPaths])) return false;
  return matchesAny(filePath, [...DEFAULT_SENSITIVE_PATHS, ...guard.sensitivePaths]);
}

/**
 * Whether a shell or Grep glob such as ".env*", "id_*" or "*.pem" could
 * expand to a sensitive file name. The file name part of the glob is tested
 * against sample names built from the sensitive file-name globs. A glob that
 * starts with "*" is only tested against the extension-style samples
 * ("*.pem" -> "x.pem"), so broad globs like "*.json" or "*" are not flagged
 * just because "credentials.json" would match them.
 */
export function globCouldMatchSensitive(glob: string, guard: Required<ToolGuardConfig>): boolean {
  const base = glob.replace(/\\/g, '/').split('/').pop() ?? glob;
  if (!/[*?]/.test(base)) return false;
  // "*", "*.*", "??" - every file in a directory; too broad to call a read
  // of credentials (and shell "*" skips dotfiles such as .env anyway).
  if (/^[*?]+(?:\.[*?]+)?$/.test(base)) return false;
  const re = globToRegExp(base);
  const leadingWildcard = /^[*?]/.test(base);
  return [...DEFAULT_SENSITIVE_PATHS, ...guard.sensitivePaths]
    .filter((g) => !g.includes('/') && (!leadingWildcard || g.startsWith('*')))
    .map((g) => g.replace(/[*?]/g, 'x'))
    .some((sample) => re.test(sample) && isSensitivePath(sample, guard));
}

// --- bash command analysis -------------------------------------------------

const ENV_DUMP =
  /(?:^|[;&|(]\s*|\$\(\s*|`\s*)(?:sudo\s+)?(?:printenv|env|export|export\s+-p|declare\s+-[px]|typeset\s+-[px]|set)\s*(?:$|[;&|)`>])/m;

/**
 * One simple command of a shell line: its words (quotes removed, redirection
 * targets taken out) and the files it reads through `<`.
 */
export interface ShellSegment {
  words: string[];
  inputs: string[];
}

/**
 * Split a shell command into simple commands. Not a full parser, but it
 * honors quoting and escapes, splits on ; & | && || newlines, parentheses and
 * backticks, and tells input redirections (`< .env`) apart from output ones
 * (`> .env`, `2>&1`, `&>> log`), which write a file rather than print it.
 * Command substitutions inside double quotes ("$(cat .env)") are parsed as
 * commands of their own.
 */
export function parseShellSegments(command: string, depth = 0): ShellSegment[] {
  const segments: ShellSegment[] = [];
  const nested: string[] = [];
  let seg: ShellSegment = { words: [], inputs: [] };
  let word = '';
  let inWord = false;
  // What the next completed word is: an input file, an output file or
  // heredoc/herestring data to drop, or (null) an ordinary word.
  let pending: 'in' | 'drop' | null = null;

  const endWord = (): void => {
    if (inWord) {
      if (pending === 'in') seg.inputs.push(word);
      else if (pending === null) seg.words.push(word);
      pending = null;
    }
    word = '';
    inWord = false;
  };
  const endSegment = (): void => {
    endWord();
    pending = null;
    if (seg.words.length > 0 || seg.inputs.length > 0) segments.push(seg);
    seg = { words: [], inputs: [] };
  };
  const isFd = (): boolean => inWord && /^\d+$/.test(word);

  for (let i = 0; i < command.length; i++) {
    const ch = command[i];
    const next = command[i + 1];
    if (ch === "'") {
      const close = command.indexOf("'", i + 1);
      const stop = close === -1 ? command.length : close;
      word += command.slice(i + 1, stop);
      inWord = true;
      i = stop;
    } else if (ch === '"') {
      let j = i + 1;
      let quoted = '';
      while (j < command.length && command[j] !== '"') {
        if (command[j] === '\\' && j + 1 < command.length && '$`"\\\n'.includes(command[j + 1])) {
          quoted += command[j + 1];
          j += 2;
        } else {
          quoted += command[j++];
        }
      }
      if (/\$\(|`/.test(quoted)) nested.push(quoted.replace(/^[^$`]*/, ''));
      word += quoted;
      inWord = true;
      i = j;
    } else if (ch === '\\') {
      if (next === '\n') {
        i++;
      } else if (next !== undefined) {
        word += next;
        inWord = true;
        i++;
      }
    } else if (ch === ' ' || ch === '\t') {
      endWord();
    } else if (ch === '\n' || ch === ';' || ch === '(' || ch === ')' || ch === '`') {
      endSegment();
    } else if (ch === '|') {
      endSegment();
      if (next === '|' || next === '&') i++;
    } else if (ch === '&') {
      if (next === '>') {
        // &> file, &>> file
        endWord();
        i++;
        if (command[i + 1] === '>') i++;
        pending = 'drop';
      } else {
        endSegment();
        if (next === '&') i++;
      }
    } else if (ch === '>') {
      if (isFd()) {
        word = '';
        inWord = false;
      } else {
        endWord();
      }
      if (next === '>' || next === '|') i++;
      if (command[i + 1] === '&') {
        // >&2, 2>&1, >&- duplicate a descriptor; ">& file" writes a file.
        i++;
        const fd = /^\s*(?:\d+|-)/.exec(command.slice(i + 1));
        if (fd) i += fd[0].length;
        else pending = 'drop';
      } else {
        pending = 'drop';
      }
    } else if (ch === '<') {
      if (isFd()) {
        word = '';
        inWord = false;
      } else {
        endWord();
      }
      if (next === '<') {
        // <<EOF, <<-EOF (heredoc delimiter) and <<<"text" (herestring data).
        i++;
        if (command[i + 1] === '<' || command[i + 1] === '-') i++;
        pending = 'drop';
      } else if (next === '(') {
        // Process substitution: the "(" starts a nested command.
      } else {
        if (next === '>') i++;
        pending = 'in';
      }
    } else {
      word += ch;
      inWord = true;
    }
  }
  endSegment();

  if (depth < 3) for (const inner of nested) segments.push(...parseShellSegments(inner, depth + 1));
  return segments;
}

// Commands that print (part of) a file's contents. A sensitive path only
// counts in a command that runs one of these, so `source .env`, `ls .env`,
// `cp .env.example .env` or `docker run --env-file .env` don't trigger.
const READERS = new Set([
  'cat', 'tac', 'nl', 'less', 'more', 'head', 'tail', 'bat', 'batcat', 'view',
  'grep', 'egrep', 'fgrep', 'zgrep', 'rg', 'ag', 'ack', 'awk', 'gawk', 'sed', 'cut', 'sort', 'uniq',
  'xxd', 'hexdump', 'od', 'strings', 'base64', 'jq', 'yq', 'diff', 'type', 'get-content',
  'openssl',
]);

// Prefixes that run the next word as the command.
const COMMAND_WRAPPERS = new Set(['sudo', 'command', 'exec', 'nohup', 'time', 'nice', 'env', 'xargs']);

/**
 * Commands whose first operand is a pattern or script, not a file:
 * `grep ".env" src`, `sed -n 1p f`, `jq .env app.json`. `valueOptions` take the
 * next word as their value; `patternOptions` take the pattern itself (so no
 * operand is a pattern when one of them is used).
 */
interface PatternFirstCommand {
  valueOptions: Set<string>;
  patternOptions: Set<string>;
  /** Options that take two values (jq's --arg name value). */
  pairOptions?: Set<string>;
}

const GREP_SPEC: PatternFirstCommand = {
  valueOptions: new Set(['-A', '-B', '-C', '-m', '-d', '-D', '--max-count', '--context', '--after-context', '--before-context', '--include', '--exclude', '--exclude-dir', '-f', '--file']),
  patternOptions: new Set(['-e', '--regexp', '-f', '--file']),
};
const RG_SPEC: PatternFirstCommand = {
  valueOptions: new Set(['-A', '-B', '-C', '-m', '-g', '-t', '-T', '-M', '-j', '-f', '--glob', '--iglob', '--type', '--type-not', '--max-count', '--context', '--after-context', '--before-context', '--file']),
  patternOptions: new Set(['-e', '--regexp', '-f', '--file']),
};
const PATTERN_FIRST: Record<string, PatternFirstCommand> = {
  grep: GREP_SPEC,
  egrep: GREP_SPEC,
  fgrep: GREP_SPEC,
  zgrep: GREP_SPEC,
  ag: GREP_SPEC,
  ack: GREP_SPEC,
  rg: RG_SPEC,
  sed: { valueOptions: new Set(['-e', '-f', '-l', '--expression', '--file']), patternOptions: new Set(['-e', '-f', '--expression', '--file']) },
  awk: { valueOptions: new Set(['-F', '-v', '-f']), patternOptions: new Set(['-f']) },
  gawk: { valueOptions: new Set(['-F', '-v', '-f']), patternOptions: new Set(['-f']) },
  jq: {
    valueOptions: new Set(['-L', '--indent', '-f', '--from-file']),
    patternOptions: new Set(['-f', '--from-file']),
    pairOptions: new Set(['--arg', '--argjson', '--slurpfile', '--rawfile']),
  },
  yq: { valueOptions: new Set(['-I', '--indent', '-o', '--output-format', '-p', '--input-format']), patternOptions: new Set() },
};

const PATTERN_FILE_OPTIONS = new Set(['-f', '--file', '--from-file']);

const baseName = (word: string): string => (word.replace(/\\/g, '/').split('/').pop() ?? word).toLowerCase();

/**
 * Indexes of the words in a segment that are a search pattern or script
 * (and so are not files), e.g. ".env" in `grep -rn ".env" src`.
 */
function patternWordIndexes(words: string[]): Set<number> {
  const skip = new Set<number>();
  let k = 0;
  while (k < words.length && (/^[A-Za-z_][A-Za-z0-9_]*=/.test(words[k]) || COMMAND_WRAPPERS.has(baseName(words[k])))) k++;
  let name = baseName(words[k] ?? '');
  let start = k + 1;
  if (name === 'git' && words[k + 1] === 'grep') {
    name = 'grep';
    start = k + 2;
  }
  const spec = PATTERN_FIRST[name];
  if (!spec) return skip;

  // An option that names the pattern (grep -e PAT) means no operand is one.
  const optionName = (w: string): string => (/^-[A-Za-z]+$/.test(w) ? `-${w.slice(-1)}` : w.split('=')[0]);
  const explicit = words.slice(start).some((w) => w.startsWith('-') && spec.patternOptions.has(optionName(w)));

  let operandsOnly = false;
  for (let i = start; i < words.length; i++) {
    const w = words[i];
    if (!operandsOnly && w === '--') {
      operandsOnly = true;
      continue;
    }
    if (!operandsOnly && w.startsWith('-') && w.length > 1) {
      const opt = optionName(w);
      const attached = w.includes('=') || /^-[A-Za-z]+\d/.test(w);
      if (attached) continue;
      if (spec.pairOptions?.has(opt)) {
        i += 2;
      } else if (spec.valueOptions.has(opt) || spec.patternOptions.has(opt)) {
        // A pattern given through -e/--regexp is not a file either; a pattern
        // *file* (-f) still is.
        if (spec.patternOptions.has(opt) && !PATTERN_FILE_OPTIONS.has(opt)) skip.add(i + 1);
        i += 1;
      }
      continue;
    }
    if (!explicit) skip.add(i);
    break;
  }
  return skip;
}

/** The file a word names, for the sensitive-path check (`--env-file=.env` -> `.env`). */
function wordAsPath(word: string): string {
  const candidate = word.includes('=') ? word.slice(word.lastIndexOf('=') + 1) : word;
  return candidate.replace(/^~(?=\/)/, '$HOME');
}

function isSensitiveWord(word: string, guard: Required<ToolGuardConfig>): boolean {
  const p = wordAsPath(word);
  return isSensitivePath(p, guard) || globCouldMatchSensitive(p, guard);
}

/**
 * Drop heredoc bodies (`<<EOF ... EOF`, `<<'EOF'`, `<<-EOF`), keeping the rest
 * of the opening line. A heredoc body is data fed to a program - often a
 * script or test text that merely mentions `.env` - not a file being read.
 */
export function stripHeredocs(command: string): string {
  return command.replace(
    /<<-?[ \t]*(['"]?)([A-Za-z_][\w-]*)\1([^\n]*)\n[\s\S]*?\n[ \t]*\2[ \t]*(?=\n|$)/g,
    ' $3'
  );
}

/** Why a Bash command looks like it would expose secrets, or null. */
export function bashExposureReason(rawCommand: string, guard: Required<ToolGuardConfig>): string | null {
  const command = stripHeredocs(rawCommand);
  if (ENV_DUMP.test(command)) return 'dumps environment variables';
  for (const seg of parseShellSegments(command)) {
    // `cmd < .env` feeds the file to the command, which may well print it.
    const input = seg.inputs.find((w) => isSensitiveWord(w, guard));
    if (input !== undefined) return `reads sensitive file ${input}`;
    if (!seg.words.some((w) => READERS.has(baseName(w)))) continue;
    const skip = patternWordIndexes(seg.words);
    const file = seg.words.find((w, i) => !skip.has(i) && isSensitiveWord(w, guard));
    if (file !== undefined) return `reads sensitive file ${wordAsPath(file).replace(/^\$HOME(?=\/)/, '~')}`;
  }
  return null;
}

// --- findings --------------------------------------------------------------

const EMAIL_RULE_ID = 'email-address';

const ROTATABLE_CATEGORIES = new Set<Category>(['secret', 'credential', 'auth-token']);

/**
 * The findings a tool hook acts on. `toolGuard.emails` decides whether email
 * addresses are among them: never before a call unless "guard", and after one
 * unless "off". Emails yield to overlapping findings, so dropping one never
 * drops a secret along with it.
 */
function relevantFindings(
  text: string,
  stage: 'pre' | 'post',
  guard: Required<ToolGuardConfig>,
  scanner: PrivacyScanner
): Finding[] {
  const keepEmails = guard.emails === 'guard' || (stage === 'post' && guard.emails === 'warn');
  const { findings } = scanner.scan(text, { yieldingRuleIds: [EMAIL_RULE_ID] });
  return findings.filter((f) => keepEmails || f.ruleId !== EMAIL_RULE_ID);
}

// --- formatting ------------------------------------------------------------

function findingsSummary(findings: Finding[], limit = 10): string {
  const lines = findings
    .slice(0, limit)
    .map((f) => `  - ${f.title} (${f.ruleId}): ${maskMatch(f.match)}`);
  if (findings.length > limit) lines.push(`  - ...and ${findings.length - limit} more`);
  return lines.join('\n');
}

function preDecision(decision: 'ask' | 'deny', reason: string, escalatedFrom?: string): ToolHookOutput {
  if (escalatedFrom) {
    reason +=
      ` Blocked rather than asked because this session is in "${escalatedFrom}" permission mode, where a confirmation prompt would not reach you.` +
      (reason.includes('allowedPaths')
        ? ' Or switch to the default permission mode and retry.'
        : ' To allow it, add the path to "toolGuard.allowedPaths" in .privacy-guard.json, or switch to the default permission mode and retry.');
  }
  return {
    hookSpecificOutput: {
      hookEventName: 'PreToolUse',
      permissionDecision: decision,
      permissionDecisionReason: `🛡️ CCPG: Claude Code Privacy Guard - ${reason}`,
    },
  };
}

// --- PreToolUse: MCP tools and Monitor ---------------------------------------

// Argument names that carry a file path, matched case-insensitively. Only
// top-level keys are looked at: remote connectors pass large nested `params`
// objects that must not be scanned.
const MCP_PATH_KEYS = new Set(
  [
    'path', 'paths', 'file', 'files', 'file_path', 'filepath', 'filename',
    'source', 'relative_path', 'relativepath', 'uri',
  ].map((k) => k.toLowerCase())
);
const MCP_COMMAND_KEYS = new Set(['command', 'cmd']);

// Tools that never put existing file contents into the conversation. The
// content scan is skipped for them. (list_ and directory_tree only show names.)
const WRITE_ONLY_TOOL = /^(write|create|append|edit|move|rename|copy|delete|remove|mkdir|make_dir|list|directory_tree)/i;
// Writing a credentials file is allowed, as with Bash today. Only these also
// skip the sensitive-path check.
const WRITE_ALLOWED_TOOL = /^(write|create|append|edit)/i;

/** `file://` URI -> local path. Any other scheme is ignored (null). */
function fileUriToPath(uri: string): string | null {
  if (!/^file:\/\//i.test(uri)) return null;
  try {
    return decodeURIComponent(new URL(uri).pathname);
  } catch {
    return null;
  }
}

export interface McpArgs {
  paths: string[];
  commands: string[];
}

/**
 * Pull file paths and commands out of an MCP-style tool call by argument shape
 * (not by server name). Decisions deliberately ignore `mcp_server`; trusting a
 * server by its `source` is a possible future refinement.
 */
export function extractMcpArgs(toolInput: Record<string, unknown> | undefined): McpArgs {
  const out: McpArgs = { paths: [], commands: [] };
  if (!toolInput || typeof toolInput !== 'object') return out;
  for (const [key, value] of Object.entries(toolInput)) {
    const k = key.toLowerCase();
    if (MCP_COMMAND_KEYS.has(k)) {
      if (typeof value === 'string' && value) out.commands.push(value);
    } else if (MCP_PATH_KEYS.has(k)) {
      const items = Array.isArray(value) ? value : [value];
      for (const item of items) {
        if (typeof item !== 'string' || !item) continue;
        if (k === 'uri') {
          const p = fileUriToPath(item);
          if (p) out.paths.push(p);
        } else {
          out.paths.push(item);
        }
      }
    }
  }
  return out;
}

// --- PreToolUse: redaction markers ---------------------------------------------

/** A marker that PostToolUse redaction puts in place of a detected value. */
const REDACTION_MARKER = /\[REDACTED: [^\]\n]{1,100}\]/;

const FILE_WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);

/** The text a call would write (or run), for the redaction-marker check. */
function writtenText(input: HookInput): string {
  const t = input.tool_input ?? {};
  switch (input.tool_name) {
    case 'Write':
      return typeof t.content === 'string' ? t.content : '';
    case 'Edit':
      return typeof t.new_string === 'string' ? t.new_string : '';
    case 'MultiEdit':
      return Array.isArray(t.edits)
        ? t.edits.map((e) => (e && typeof (e as Record<string, unknown>).new_string === 'string' ? (e as Record<string, string>).new_string : '')).join('\n')
        : '';
    case 'NotebookEdit':
      return typeof t.new_source === 'string' ? t.new_source : '';
    case 'Bash':
    case 'Monitor':
      return typeof t.command === 'string' ? t.command : '';
    default:
      // MCP tools: any argument, nested ones included, can carry file content.
      return isMcpLikeTool(input.tool_name) ? collectText(t, 1_000_000) : '';
  }
}

/** The file a write tool targets, for the allowedPaths check. */
function writtenPath(input: HookInput): string | undefined {
  const t = input.tool_input ?? {};
  const p = t.file_path ?? t.notebook_path ?? t.path;
  return typeof p === 'string' ? p : undefined;
}

/**
 * Why writing this call would be harmful: it carries a [REDACTED: ...] marker,
 * which stands for a real value Claude never saw. Writing the marker into a
 * file replaces that value; running it in a command uses the marker as data.
 */
export function redactionMarkerReason(input: HookInput, guard: Required<ToolGuardConfig>): string | null {
  if (!REDACTION_MARKER.test(writtenText(input))) return null;
  const target = writtenPath(input);
  if (target && matchesAny(target, guard.allowedPaths)) return null;
  const where = target ? `into ${target}` : 'into this command';
  return (
    `${input.tool_name} would write a [REDACTED: ...] marker ${where}. The marker stands for a real value that ` +
    'Claude never saw, so writing it would replace or lose that value. Edit only the text around the marker instead.'
  );
}

function isMcpLikeTool(name: string | undefined): boolean {
  return typeof name === 'string' && (name.startsWith('mcp__') || name === 'ReadMcpResourceTool');
}

/**
 * Cheap pre-check for scripts/tool-guard.js: false when a PreToolUse call has
 * nothing to check, so the hook can exit before loading rules and building the
 * scanner. Read/Grep/Bash always need the full check.
 */
export function preToolUseNeedsScan(input: HookInput): boolean {
  const name = input.tool_name;
  if (name !== undefined && FILE_WRITE_TOOLS.has(name)) return REDACTION_MARKER.test(writtenText(input));
  if (name === 'Monitor') return typeof input.tool_input?.command === 'string';
  if (isMcpLikeTool(name)) {
    const args = extractMcpArgs(input.tool_input);
    return args.paths.length > 0 || args.commands.length > 0 || REDACTION_MARKER.test(writtenText(input));
  }
  return true;
}

const MAX_MCP_SCAN_PATHS = 10;

function expandHome(p: string): string {
  if (p === '~') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  return p;
}

// --- PreToolUse ------------------------------------------------------------

export function checkPreToolUse(
  input: HookInput,
  guard: Required<ToolGuardConfig>,
  scanner: PrivacyScanner,
  readFile: FileReader
): ToolHookOutput | null {
  if (!guard.enabled || guard.preToolUse === 'off') return null;
  // "ask" only works if the user will actually see the prompt.
  const escalatedFrom =
    guard.preToolUse === 'ask' && input.permission_mode && NON_INTERACTIVE_PERMISSION_MODES.has(input.permission_mode)
      ? input.permission_mode
      : undefined;
  const decision = escalatedFrom ? 'deny' : guard.preToolUse;
  const decide = (reason: string): ToolHookOutput => preDecision(decision, reason, escalatedFrom);
  const toolInput = input.tool_input ?? {};
  const cwd = typeof input.cwd === 'string' ? input.cwd : process.cwd();

  const markerWhy = redactionMarkerReason(input, guard);
  if (markerWhy) return decide(markerWhy);
  if (input.tool_name !== undefined && FILE_WRITE_TOOLS.has(input.tool_name)) return null;

  if (input.tool_name === 'Bash' && typeof toolInput.command === 'string') {
    const why = bashExposureReason(toolInput.command, guard);
    return why ? decide(`this command ${why}, which would put secrets into the conversation.`) : null;
  }

  if (input.tool_name === 'Grep') {
    // Only "content" mode prints matching lines; "files_with_matches" and
    // "count" print file names and numbers. An unset mode is checked too, so
    // a change in Grep's default can never switch the guard off.
    if (toolInput.output_mode === 'files_with_matches' || toolInput.output_mode === 'count') return null;
    if (typeof toolInput.path === 'string' && isSensitivePath(toolInput.path, guard)) {
      return decide(`searching ${toolInput.path} would put secrets into the conversation.`);
    }
    // glob: ".env*" or "**/*.pem" searches the credentials files themselves.
    if (
      typeof toolInput.glob === 'string' &&
      (isSensitivePath(toolInput.glob, guard) || globCouldMatchSensitive(toolInput.glob, guard))
    ) {
      return decide(`searching files matching ${toolInput.glob} would put secrets into the conversation.`);
    }
    return null;
  }

  if (input.tool_name === 'Read' && typeof toolInput.file_path === 'string') {
    const filePath = toolInput.file_path;
    // An explicitly allowed path skips both the path check and the content scan.
    if (matchesAny(filePath, guard.allowedPaths)) return null;
    if (isSensitivePath(filePath, guard)) {
      return decide(`${filePath} usually holds credentials. Reading it would put them into the conversation.`);
    }
    const content = readFile(path.resolve(cwd, filePath), guard.maxScanBytes);
    if (content === null) return null;
    const findings = relevantFindings(content, 'pre', guard, scanner);
    return contentScanDecision([{ label: filePath, findings }], decide);
  }

  if (input.tool_name === 'Monitor' && typeof toolInput.command === 'string') {
    const why = bashExposureReason(toolInput.command, guard);
    return why ? decide(`this command ${why}, which would put secrets into the conversation.`) : null;
  }

  if (isMcpLikeTool(input.tool_name)) {
    return checkMcpTool(input.tool_name as string, toolInput, cwd, guard, scanner, readFile, decide);
  }

  return null;
}

/**
 * Turn content-scan results (one entry per file) into a decision. Shared by the
 * Read branch and the MCP branch so any content-level filtering added here
 * applies to both. `who` is the subject of the sentence for the MCP case.
 */
function contentScanDecision(
  scanned: Array<{ label: string; findings: Finding[] }>,
  decide: (reason: string) => ToolHookOutput,
  who?: string
): ToolHookOutput | null {
  const hits = scanned.filter((s) => s.findings.length > 0);
  if (hits.length === 0) return null;
  const hint = 'Add the path to "toolGuard.allowedPaths" in .privacy-guard.json to stop asking for it.';
  if (!who) {
    const { label, findings } = hits[0];
    return decide(
      `${label} contains ${findings.length} sensitive item(s). Reading it would put them into the conversation:\n${findingsSummary(findings)}\n${hint}`
    );
  }
  const total = hits.reduce((n, h) => n + h.findings.length, 0);
  const details = hits.map((h) => `${h.label}:\n${findingsSummary(h.findings)}`).join('\n');
  return decide(
    `${who} would read ${hits.map((h) => h.label).join(', ')}, containing ${total} sensitive item(s). That would put them into the conversation:\n${details}\n${hint}`
  );
}

function checkMcpTool(
  toolName: string,
  toolInput: Record<string, unknown>,
  cwd: string,
  guard: Required<ToolGuardConfig>,
  scanner: PrivacyScanner,
  readFile: FileReader,
  decide: (reason: string) => ToolHookOutput
): ToolHookOutput | null {
  const args = extractMcpArgs(toolInput);
  if (args.paths.length === 0 && args.commands.length === 0) return null;

  for (const command of args.commands) {
    const why = bashExposureReason(command, guard);
    if (why) return decide(`${toolName} would run a command that ${why}, which would put secrets into the conversation.`);
  }

  const shortName = toolName.slice(toolName.lastIndexOf('__') + 2);
  const writeOnly = WRITE_ONLY_TOOL.test(shortName);
  const writeAllowed = WRITE_ALLOWED_TOOL.test(shortName);

  const toScan: Array<{ label: string; resolved: string }> = [];
  for (const raw of args.paths) {
    if (matchesAny(raw, guard.allowedPaths)) continue;
    if (isSensitivePath(raw, guard) && !writeAllowed) {
      return decide(`${toolName} would read or send ${raw}, which usually holds credentials.`);
    }
    if (!writeOnly && toScan.length < MAX_MCP_SCAN_PATHS) {
      toScan.push({ label: raw, resolved: path.resolve(cwd, expandHome(raw)) });
    }
  }

  const scanned: Array<{ label: string; findings: Finding[] }> = [];
  for (const { label, resolved } of toScan) {
    // A path that is not local (remote servers) or is a directory reads as null.
    const content = readFile(resolved, guard.maxScanBytes);
    if (content !== null) scanned.push({ label, findings: relevantFindings(content, 'pre', guard, scanner) });
  }
  return contentScanDecision(scanned, decide, toolName);
}

// --- PostToolUse -----------------------------------------------------------

/**
 * Concatenate every string inside a tool response, up to `maxBytes`.
 * `truncated` is set when part of the response was left out because of the cap.
 * With `textOnly`, objects inside arrays whose `type` is not "text" (MCP image
 * blocks and the like) are skipped.
 */
function collectTextInfo(value: unknown, maxBytes: number, textOnly = false): { text: string; truncated: boolean } {
  const parts: string[] = [];
  let size = 0;
  let truncated = false;
  const visit = (v: unknown, depth: number, inArray: boolean): void => {
    if (depth > 8 || v === null || v === undefined) return;
    if (size >= maxBytes) {
      if (typeof v === 'string' ? v.length > 0 : typeof v === 'object') truncated = true;
      return;
    }
    if (typeof v === 'string') {
      const piece = v.slice(0, maxBytes - size);
      if (piece.length < v.length) truncated = true;
      parts.push(piece);
      size += piece.length + 1;
    } else if (Array.isArray(v)) {
      for (const item of v) visit(item, depth + 1, true);
    } else if (typeof v === 'object') {
      if (textOnly && inArray && isNonTextBlock(v)) return;
      for (const item of Object.values(v as Record<string, unknown>)) visit(item, depth + 1, false);
    }
  };
  visit(value, 0, false);
  return { text: parts.join('\n'), truncated };
}

/** Concatenate every string inside a tool response, up to `maxBytes`. */
export function collectText(value: unknown, maxBytes: number): string {
  return collectTextInfo(value, maxBytes).text;
}

/** A content block that is not text (image, audio, resource ...). */
function isNonTextBlock(v: unknown): boolean {
  if (!v || typeof v !== 'object' || Array.isArray(v)) return false;
  const type = (v as Record<string, unknown>).type;
  return typeof type === 'string' && type !== 'text';
}

/** Output that is (or wraps) an image or other binary payload; never rewritten. */
function isBinaryOutput(input: HookInput): boolean {
  const r = input.tool_response;
  if (!r || typeof r !== 'object' || Array.isArray(r)) return false;
  const o = r as Record<string, unknown>;
  if (o.isImage === true) return true;
  // Read: type is "text", "image", "pdf", "notebook", ...
  return input.tool_name === 'Read' && typeof o.type === 'string' && o.type !== 'text';
}

const MAX_WALK_DEPTH = 64;

/**
 * Deep copy of `value` with every string leaf passed through `fn`. Keys,
 * array lengths and non-string values are kept as they are. Non-text content
 * blocks inside arrays are copied untouched.
 */
function mapStrings(value: unknown, fn: (s: string) => string, depth = 0, inArray = false): unknown {
  if (depth > MAX_WALK_DEPTH) throw new Error('tool response too deeply nested');
  if (typeof value === 'string') return fn(value);
  if (Array.isArray(value)) return value.map((item) => mapStrings(item, fn, depth + 1, true));
  if (value && typeof value === 'object') {
    if (inArray && isNonTextBlock(value)) return structuredClone(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = mapStrings(v, fn, depth + 1, false);
    return out;
  }
  return value;
}

/** Collect every string leaf (outside non-text blocks). */
function stringLeaves(value: unknown): string[] {
  const leaves: string[] = [];
  mapStrings(value, (s) => {
    leaves.push(s);
    return s;
  });
  return leaves;
}

function warnOutput(findings: Finding[], tool: string, truncatedNote = ''): ToolHookOutput {
  const count = findings.length;
  const titles = [...new Set(findings.map((f) => f.title))].join(', ');
  // Only secrets can be rotated, and only personal data may legitimately be
  // needed again (a commit author, say) when the user asks for it.
  const rotate = findings.some((f) => ROTATABLE_CATEGORIES.has(f.category));
  const personal = findings.every((f) => f.category === 'pii' || f.category === 'financial');

  const headline = personal
    ? `${tool} output contained ${count} item(s) of personal data, and it is now in the conversation:`
    : `${tool} output contained ${count} sensitive item(s), and it is now in the conversation:`;
  const additionalContext = personal
    ? `CCPG (Claude Code Privacy Guard) detected ${count} personal data value(s) in the ${tool} output (${titles}). ` +
      'Do not copy these values into files, commits or messages unless the user asks for that.'
    : `CCPG (Claude Code Privacy Guard) detected ${count} secret or PII value(s) in the ${tool} output (${titles}). ` +
      'Do not repeat, quote, log, or transmit these values. Refer to them only by name (for example "the API key in .env").';

  return {
    systemMessage:
      `🛡️ CCPG: Claude Code Privacy Guard - ${headline}\n${findingsSummary(findings)}` +
      (rotate ? '\nConsider rotating these credentials.' : '') +
      truncatedNote,
    hookSpecificOutput: { hookEventName: 'PostToolUse', additionalContext },
  };
}

/** How the user can let Claude see an exact value: by path for file tools, by value otherwise. */
function allowHint(input: HookInput): string {
  const p = input.tool_input?.file_path ?? input.tool_input?.path;
  const fileTool = (input.tool_name === 'Read' || input.tool_name === 'Grep') && typeof p === 'string';
  return fileTool
    ? 'If the user needs you to work with the exact value, they can allow the path with "toolGuard.allowedPaths" in .privacy-guard.json.'
    : 'If the user needs you to work with the exact value, they can add it to "allowedValues" in .privacy-guard.json.';
}

const escapeRegExp = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/**
 * The "redact" mode result: a copy of the tool response with each finding's
 * match replaced by a marker, plus the messages. Throws on anything unexpected
 * (the caller falls back to the warning).
 */
function redactOutput(
  input: HookInput,
  findings: Finding[],
  tool: string,
  truncatedNote: string
): ToolHookOutput {
  const leaves = stringLeaves(input.tool_response);
  const redacted: Finding[] = [];
  const missed: Finding[] = [];
  for (const f of findings) {
    (f.match && leaves.some((leaf) => leaf.includes(f.match)) ? redacted : missed).push(f);
  }

  // One pass with the longest match first, so a shorter match inside a longer
  // one leaves no fragment and inserted markers are never rescanned.
  const titleByMatch = new Map<string, string>();
  for (const f of redacted) if (!titleByMatch.has(f.match)) titleByMatch.set(f.match, f.title);
  const matches = [...titleByMatch.keys()].sort((a, b) => b.length - a.length);
  const updatedToolOutput =
    matches.length === 0
      ? mapStrings(input.tool_response, (s) => s)
      : (() => {
          const re = new RegExp(matches.map(escapeRegExp).join('|'), 'g');
          return mapStrings(input.tool_response, (s) => s.replace(re, (m) => `[REDACTED: ${titleByMatch.get(m) ?? 'sensitive value'}]`));
        })();

  const lines: string[] = [];
  if (redacted.length > 0) {
    lines.push(
      `🛡️ CCPG: Claude Code Privacy Guard redacted ${redacted.length} sensitive item(s) from ${tool} output before Claude saw them:\n${findingsSummary(redacted)}`
    );
  }
  if (missed.length > 0) {
    lines.push(
      `${redacted.length > 0 ? '' : '🛡️ CCPG: Claude Code Privacy Guard - '}Warning: ${missed.length} item(s) could not be redacted ` +
        `(they span several output fields) and are now in the conversation:\n${findingsSummary(missed)}` +
        (missed.some((f) => ROTATABLE_CATEGORIES.has(f.category)) ? '\nConsider rotating these credentials.' : '')
    );
  }
  const systemMessage = lines.join('\n') + truncatedNote;

  const contextParts: string[] = [];
  if (redacted.length > 0) {
    const titles = [...new Set(redacted.map((f) => f.title))].join(', ');
    contextParts.push(
      `CCPG (Claude Code Privacy Guard) redacted ${redacted.length} sensitive value(s) from the ${tool} output (${titles}). ` +
        'The [REDACTED: ...] markers stand for real values: do not guess or reconstruct them. ' +
        'Never write a marker into a file or command, because that would overwrite the real value: ' +
        'when editing such a file, change only the text around the markers and never rewrite the whole file. ' +
        allowHint(input)
    );
  }
  if (missed.length > 0) {
    contextParts.push(
      `${missed.length} further value(s) could not be redacted (${[...new Set(missed.map((f) => f.title))].join(', ')}). ` +
        'Do not repeat, quote, log, or transmit these values.'
    );
  }

  return {
    systemMessage,
    hookSpecificOutput: {
      hookEventName: 'PostToolUse',
      additionalContext: contextParts.join(' '),
      updatedToolOutput,
    },
  };
}

export function checkPostToolUse(
  input: HookInput,
  guard: Required<ToolGuardConfig>,
  scanner: PrivacyScanner
): ToolHookOutput | null {
  if (!guard.enabled || guard.postToolUse === 'off') return null;
  // A file the user explicitly allowed is not worth a warning after the fact.
  const filePath = input.tool_input?.file_path ?? input.tool_input?.path;
  if (typeof filePath === 'string' && matchesAny(filePath, guard.allowedPaths)) return null;
  const tool = input.tool_name ?? 'tool';

  const redactMode = guard.postToolUse === 'redact' && !isBinaryOutput(input);
  const { text, truncated } = collectTextInfo(input.tool_response, guard.maxScanBytes, redactMode);
  if (!text) return null;
  const findings = relevantFindings(text, 'post', guard, scanner);
  if (findings.length === 0) {
    if (!truncated) return null;
    // Nothing found in the scanned part, but the rest went unchecked: say so.
    return {
      systemMessage:
        `🛡️ CCPG: Claude Code Privacy Guard - ${tool} output was longer than maxScanBytes (${guard.maxScanBytes}); ` +
        'only the first part was scanned, so anything beyond it reached Claude unchecked.',
      hookSpecificOutput: { hookEventName: 'PostToolUse' },
    };
  }

  const truncatedNote = truncated
    ? `\nNote: the output was longer than maxScanBytes (${guard.maxScanBytes}); only the first part was scanned, so anything beyond it was not checked.`
    : '';
  if (redactMode) {
    try {
      return redactOutput(input, findings, tool, truncatedNote);
    } catch {
      // Fail open: fall through to the plain warning.
    }
  }
  return warnOutput(findings, tool, guard.postToolUse === 'warn' ? '' : truncatedNote);
}
