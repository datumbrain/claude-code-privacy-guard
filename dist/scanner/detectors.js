/**
 * Pattern detectors for sensitive data
 */
import * as fs from 'fs';
import { createHash } from 'crypto';
import safeRegex from 'safe-regex2';
import { ENTROPY_RULE } from './entropy.js';
import { isRealConnectionString } from './connection-string.js';
/**
 * Built-in detection rules
 * Start with high-value patterns that catch the most dangerous leaks
 */
export const BUILTIN_RULES = [
    {
        id: 'email-address',
        title: 'Email Address',
        description: 'Detects email addresses that could be PII',
        severity: 'medium',
        category: 'pii',
        // The lookbehind lets a match start only at the beginning of a local-part
        // run, and every quantifier is bounded (RFC 5321 limits: 64 local, 255
        // domain). The old /\b[...]+@.../ restarted at every character of long
        // runs like "1-1-1-..." and was quadratic (about 25 s on 200k chars).
        pattern: /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}(?![A-Za-z0-9-])/g,
        examples: ['user@acme-corp.io', 'john.doe@company.co.uk'],
        redactionStrategy: 'semantic',
        enabled: true,
        validate: (match) => !isNonPersonalAddress(match),
    },
    {
        id: 'jwt-token',
        title: 'JWT Token',
        description: 'Detects JSON Web Tokens that contain authentication data',
        severity: 'high',
        category: 'auth-token',
        pattern: /\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b/g,
        examples: ['eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'bearer-token',
        title: 'Bearer Token',
        description: 'Detects Bearer authentication tokens',
        severity: 'high',
        category: 'auth-token',
        pattern: /\bBearer\s+[A-Za-z0-9\-._~+/]{20,}=*/gi,
        examples: ['Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'aws-api-key',
        title: 'AWS API Key',
        description: 'Detects AWS access key IDs',
        severity: 'critical',
        category: 'secret',
        pattern: /\b(AKIA|A3T|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b/g,
        examples: ['AKIAZ7QWERTYUIOPASDF'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'openai-api-key',
        title: 'OpenAI API Key',
        description: 'Detects OpenAI API keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bsk-(?!ant-|or-v1-)(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
        examples: ['sk-proj-1234567890abcdefghij', 'sk-1234567890abcdefghij'],
        redactionStrategy: 'token-replace',
        enabled: true,
        // Real keys are random base62, so they essentially always contain a digit
        // (a 48-char key without one is about a 1-in-5000 event). Requiring one
        // drops placeholders like sk-xxxxxxxxxxxxxxxxxxxx and hyphenated words
        // such as CSS class names (sk-folding-cube-animation-wrapper).
        validate: (match) => /\d/.test(match.slice(3)),
    },
    {
        id: 'anthropic-api-key',
        title: 'Anthropic API Key',
        description: 'Detects Anthropic API keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bsk-ant-[A-Za-z0-9\-_]{20,}\b/g,
        examples: ['sk-ant-api03-abcdefghijklmnopqrstuvwxyz1234567890'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'openrouter-api-key',
        title: 'OpenRouter API Key',
        description: 'Detects OpenRouter API keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bsk-or-v1-[A-Za-z0-9]{20,}\b/g,
        examples: ['sk-or-v1-abcdefghijklmnopqrstuvwxyz1234567890'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'google-ai-api-key',
        title: 'Google AI API Key',
        description: 'Detects Google/Gemini style API keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
        examples: ['AIzaSyA-ExampleKeyString1234567890ABCDE'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'groq-api-key',
        title: 'Groq API Key',
        description: 'Detects Groq API keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bgsk_[A-Za-z0-9]{20,}\b/g,
        examples: ['gsk_abcdefghijklmnopqrstuvwxyz1234567890'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'perplexity-api-key',
        title: 'Perplexity API Key',
        description: 'Detects Perplexity API keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bpplx-[A-Za-z0-9]{20,}\b/g,
        examples: ['pplx-abcdefghijklmnopqrstuvwxyz123456'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'huggingface-api-token',
        title: 'Hugging Face API Token',
        description: 'Detects Hugging Face user access tokens',
        severity: 'high',
        category: 'auth-token',
        pattern: /\bhf_[A-Za-z0-9]{30,}\b/g,
        examples: ['hf_abcdefghijklmnopqrstuvwxyz1234567890'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'stripe-api-key',
        title: 'Stripe API Key',
        description: 'Detects Stripe secret keys',
        severity: 'critical',
        category: 'secret',
        pattern: /\bsk_(live|test)_[0-9a-zA-Z]{24,}\b/g,
        examples: ['sk_live_51AbCdEfGhIjKlMnOpQrStUv'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'github-token',
        title: 'GitHub Token',
        description: 'Detects GitHub personal access and fine-grained tokens',
        severity: 'critical',
        category: 'secret',
        pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{20,255}\b/g,
        examples: ['ghp_abcdefghijklmnopqrstuvwxyz1234567890'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'slack-token',
        title: 'Slack Token',
        description: 'Detects Slack bot/user/legacy tokens (xoxb/xoxp/xoxa/xoxr) and app-level tokens (xapp)',
        severity: 'high',
        category: 'secret',
        // Bot/user tokens carry 2-3 numeric ID segments then the secret; legacy
        // xoxa/xoxr and app-level xapp use their own shapes. Requiring the ID
        // segments avoids matching placeholders like "xoxb-your-token".
        pattern: /\bxox[bp]-(?:[0-9]{8,}-){2,3}[A-Za-z0-9-]{16,}\b|\bxox[ar]-[0-9]-[0-9a-zA-Z]{18,}\b|\bxapp-[0-9]-[A-Za-z0-9]+-[0-9]+-[A-Za-z0-9]{16,}\b/g,
        // Synthetic (all-zero / EXAMPLE) fixtures assembled at runtime so the full
        // token never appears as one literal in source - keeps upstream secret
        // scanners from false-positiving on these examples.
        examples: [
            ['xoxb', '000000000000', '000000000000', 'EXAMPLExxxxEXAMPLExxxx'].join('-'),
            ['xapp', '1', 'EXAMPLE00000', '000000000000', 'EXAMPLExxxxEXAMPLExxxx'].join('-'),
        ],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'gitlab-token',
        title: 'GitLab Token',
        description: 'Detects GitLab personal access, deploy, runner, pipeline trigger, and service account tokens',
        severity: 'critical',
        category: 'secret',
        pattern: /\bgl(?:pat|ptt|dt|rt|soat|ft)-[A-Za-z0-9_-]{20,}(?:\.[A-Za-z0-9_-]{2,})*\b/g,
        examples: ['glpat-abcdefghij1234567890', 'glpat-EXAMPLEabcd1234567890.01.0example12'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'gitlab-ci-job-token',
        title: 'GitLab CI Job Token',
        description: 'Detects GitLab CI/CD job tokens (glcbt- prefix, GA since GitLab 16.9)',
        severity: 'high',
        category: 'secret',
        pattern: /\bglcbt-[0-9A-Za-z]{1,5}_[A-Za-z0-9_-]{20}\b/g,
        examples: ['glcbt-EXAMP_EXAMPLExxxxEXAMPLExx'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'npm-access-token',
        title: 'npm Access Token',
        description: 'Detects npm access tokens (npm_ prefix, 36-char base62 body)',
        severity: 'high',
        category: 'secret',
        pattern: /\bnpm_[A-Za-z0-9]{36}\b/g,
        examples: ['npm_EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEx'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'twilio-api-key-sid',
        title: 'Twilio API Key SID',
        description: 'Detects Twilio API Key SIDs (SK + 32 hex), which pair with an API key secret',
        severity: 'high',
        category: 'secret',
        pattern: /\bSK[0-9a-fA-F]{32}\b/g,
        examples: ['SK00000000000000000000000000000000'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'twilio-account-sid',
        title: 'Twilio Account SID',
        description: 'Detects Twilio Account SIDs (AC + 32 hex) - a public identifier, sensitive when paired with an auth token',
        severity: 'low',
        category: 'internal-data',
        pattern: /\bAC[0-9a-fA-F]{32}\b/g,
        examples: ['AC00000000000000000000000000000000'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'sendgrid-api-key',
        title: 'SendGrid API Key',
        description: 'Detects SendGrid API keys (SG.<22>.<43> format)',
        severity: 'critical',
        category: 'secret',
        pattern: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g,
        // Assembled at runtime (see slack-token note) to avoid secret-scanner
        // false positives on this synthetic fixture.
        examples: [['SG', 'EXAMPLExxxxEXAMPLExxxx', 'EXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEx'].join('.')],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'gcp-service-account-key',
        title: 'GCP Service Account Key JSON',
        description: 'Detects a Google Cloud service-account key JSON envelope (type service_account co-occurring with a private_key field), even when the PEM is elided',
        severity: 'critical',
        category: 'secret',
        // Requires BOTH the exact "type": "service_account" and a "private_key"
        // field within a bounded window (either order) so prose describing service
        // accounts does not match. Bounded lazy span keeps it ReDoS-safe.
        pattern: /"type"\s*:\s*"service_account"[\s\S]{0,2000}?"private_key"\s*:\s*"|"private_key"\s*:\s*"[\s\S]{0,2000}?"type"\s*:\s*"service_account"/g,
        examples: ['{"type": "service_account", "project_id": "demo", "private_key": "-----BEGIN PRIVATE KEY-----\\nMIIB\\n-----END PRIVATE KEY-----\\n", "client_email": "svc@demo.iam.gserviceaccount.com"}'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'azure-client-secret',
        title: 'Azure Client Secret',
        description: 'Detects Microsoft Entra ID (Azure AD) application client secrets',
        severity: 'critical',
        category: 'secret',
        pattern: /(?<![A-Za-z0-9_~.-])[A-Za-z0-9_~.]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])/g,
        examples: ['q_x8Q~AbCdEfGhIjKlMnOpQrStUvWxYz.12345~a'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'database-connection-string-credentials',
        title: 'Database Connection String with Credentials',
        description: 'Detects database URIs with an inline password (scheme://user:password@host) for postgres/mysql/mongodb/redis/amqp, including SQLAlchemy driver suffixes (postgresql+psycopg2://) and an empty user (redis://:password@host). Templated and local placeholder credentials are ignored.',
        severity: 'critical',
        category: 'secret',
        // Requires the ":password@" userinfo so credential-less URIs
        // (scheme://host, scheme://user@host) never match. @ and / are illegal
        // unencoded in RFC 3986 userinfo, so the class boundaries are reliable.
        // The user may be empty (redis://:password@host is the usual Redis form)
        // and the scheme may carry a SQLAlchemy driver (postgresql+asyncpg://).
        pattern: /\b(?:postgres(?:ql)?|mysql|mongodb|rediss?|amqps?)(?:\+[A-Za-z0-9]{1,20})?:\/\/[^\s:/@]*:[^\s/@]+@[^\s/@]+/g,
        examples: ['postgres://user:EXAMPLEpassword@db.example.com:5432/mydb'],
        redactionStrategy: 'token-replace',
        enabled: true,
        validate: (match) => isRealConnectionString(match),
    },
    {
        id: 'generic-code-secret-assignment',
        title: 'Generic Code Secret Assignment',
        description: 'Detects likely hardcoded keys/tokens in code assignments',
        severity: 'high',
        category: 'secret',
        // The key may be quoted ('api_key' => ...) and the operator may be
        // Go's := or Ruby/PHP's =>, as well as plain : and =.
        pattern: /\b(?:api[_-]?key|secret|token|access[_-]?token|auth[_-]?token)\b['"]?\s*(?::=|=>|[:=])\s*['"`][A-Za-z0-9_\-/+=]{16,}['"`]/gi,
        examples: ['api_key = "abc1234567890secretvalue"'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'env-unquoted-secret-assignment',
        title: 'Unquoted Env-Style Secret Assignment',
        description: 'Detects unquoted .env-style assignments (API_KEY=value, export SECRET=value) whose value looks like a real secret',
        severity: 'high',
        category: 'secret',
        // UPPER_SNAKE name containing a secret-ish word, then an unquoted value of
        // 16+ chars that must mix letters and digits (the lookaheads). That gate keeps
        // DEBUG=true, PORT=8080, NODE_ENV=production, API_KEY=YOUR_API_KEY_HERE and
        // ${VAR} references from matching. Quoted values belong to
        // generic-code-secret-assignment, so quotes are excluded from the value class.
        // Every quantifier is bounded and '=' is excluded from the value (except
        // trailing base64 padding): unbounded classes made inputs like "KEY=" x 40k
        // or "A_KEY_" x 30k quadratic (seconds per scan), see the timing tests.
        pattern: /(?<![A-Za-z0-9_])(?:export[ \t]+)?[A-Z0-9_]{0,40}(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIALS?|AUTH)[A-Z0-9_]{0,40}[ \t]*=[ \t]*(?=[A-Za-z0-9_\-/+.]{0,255}[A-Za-z])(?=[A-Za-z0-9_\-/+.]{0,255}\d)[A-Za-z0-9_\-/+.]{16,256}={0,2}(?![A-Za-z0-9_\-/+=.'"`])/g,
        examples: ['API_KEY=hunter2hunter2hunter2live'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    {
        id: 'private-key',
        title: 'Private Key',
        description: 'Detects SSH, PEM and PGP private keys, including a key cut off before its END line',
        severity: 'critical',
        category: 'secret',
        // A whole key (BEGIN ... END, bounded so a run of BEGIN lines without an
        // END stays linear), or a BEGIN line followed by a base64 body line - a
        // key cut off by `head`, a size cap or a partial paste is still a key. A
        // bare BEGIN line in code (startsWith("-----BEGIN ...")) matches neither.
        pattern: /-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----(?:[\s\S]{0,20000}?-----END (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----|(?:\r?\n|\\n)(?:[A-Za-z][A-Za-z-]{0,30}: [^\n]{0,200}(?:\r?\n|\\n)){0,4}(?:\r?\n|\\n)?[A-Za-z0-9+/=]{40,})/g,
        examples: ['-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg...\n-----END PRIVATE KEY-----'],
        redactionStrategy: 'token-replace',
        enabled: true,
    },
    ENTROPY_RULE,
];
/**
 * Addresses the email rule matches that are not a person's mailbox: the SSH
 * user in git remotes (git@github.com:org/repo.git) and image density
 * suffixes in asset names (logo@2x.png, icon@1.5x.webp).
 */
export function isNonPersonalAddress(match) {
    const at = match.indexOf('@');
    const local = match.slice(0, at).toLowerCase();
    const domain = match.slice(at + 1);
    if (local === 'git')
        return true;
    return /^\d+(?:\.\d+)?x\.[A-Za-z]{2,5}$/i.test(domain);
}
const CODING_SECRET_KEYWORDS = [
    'api key',
    'apikey',
    'access key',
    'token',
    'secret',
    'password',
    'passwd',
    'private key',
    'credential',
    'bearer',
    'jwt',
    'oauth',
    'auth',
    'ssh',
    'pgp',
];
function riskToSeverity(risk) {
    if (risk >= 8)
        return 'critical';
    if (risk >= 6)
        return 'high';
    if (risk >= 3)
        return 'medium';
    return 'low';
}
function sourceCategoryToRuleCategory(sourceCategory) {
    if (sourceCategory.toLowerCase() === 'pii') {
        return 'pii';
    }
    return 'secret';
}
function slugify(value) {
    return value
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 80);
}
function isCodingSecretPattern(entry) {
    const text = `${entry.name} ${entry.description} ${entry.regex}`.toLowerCase();
    return CODING_SECRET_KEYWORDS.some((keyword) => text.includes(keyword));
}
/**
 * Load rules from external JSON converted from CSV regex lists.
 */
export function loadExternalRulesFromJson(jsonPath, options = {}) {
    if (!fs.existsSync(jsonPath)) {
        return [];
    }
    try {
        const raw = fs.readFileSync(jsonPath, 'utf-8');
        const parsed = JSON.parse(raw);
        const codingOnly = options.codingOnly ?? true;
        const rules = [];
        const usedIds = new Set();
        for (const entry of parsed) {
            if (!entry?.name || !entry?.regex) {
                continue;
            }
            if (codingOnly && entry.coding !== true && !isCodingSecretPattern(entry)) {
                continue;
            }
            try {
                // Ensure regex is compilable before adding, and reject any pattern that
                // can match the empty string: it would spin the scanner's exec loop
                // forever and, via the hook timeout, silently disable the guard.
                if (entry.flags !== undefined && !/^[imsu]*$/.test(entry.flags)) {
                    continue;
                }
                if (new RegExp(entry.regex, entry.flags ?? '').test('')) {
                    continue;
                }
            }
            catch {
                continue;
            }
            // Reject patterns with catastrophic-backtracking shapes (nested/stacked
            // quantifiers, e.g. `(x+x+)+y`) before they ever run against user input.
            // A hang here would burn the hook's timeout on every prompt until the
            // rule is manually found and removed from the data file.
            if (!safeRegex(entry.regex)) {
                console.warn(`Privacy Guard: skipping external rule "${entry.name}" - regex looks unsafe (possible catastrophic backtracking): ${entry.regex}`);
                continue;
            }
            // Suffix with a short hash of the entry's own content (not its position)
            // so IDs stay stable across data-file reordering, even on name collisions.
            const baseId = `external-${slugify(entry.name)}`;
            let id = baseId;
            if (usedIds.has(id)) {
                const contentHash = createHash('sha1').update(`${entry.name}:${entry.regex}`).digest('hex').slice(0, 6);
                id = `${baseId}-${contentHash}`;
            }
            usedIds.add(id);
            rules.push({
                id,
                title: entry.name,
                description: entry.description || `External regex rule: ${entry.name}`,
                severity: riskToSeverity(Number(entry.risk) || 0),
                category: sourceCategoryToRuleCategory(entry.category || ''),
                pattern: entry.regex,
                ...(entry.flags ? { flags: entry.flags } : {}),
                ...(typeof entry.entropy === 'number' ? { minEntropy: entry.entropy } : {}),
                ...(typeof entry.secretGroup === 'number' ? { secretGroup: entry.secretGroup } : {}),
                ...(entry.secretOnly === true ? { secretOnly: true } : {}),
                ...(Array.isArray(entry.keywords) && entry.keywords.length > 0
                    ? { keywords: entry.keywords.filter((k) => typeof k === 'string' && k.length > 0).map((k) => k.toLowerCase()) }
                    : {}),
                examples: [entry.name],
                redactionStrategy: 'token-replace',
                enabled: true,
            });
        }
        return rules;
    }
    catch (error) {
        console.error('Failed to load external regex JSON rules:', error);
        return [];
    }
}
