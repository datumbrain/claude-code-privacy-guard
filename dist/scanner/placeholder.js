/**
 * Recognises documentation placeholders and obvious fake values that secret
 * rules match by shape: AWS's documented example keys, the jwt.io sample
 * token, `YOUR_API_KEY_HERE`, `ghp_xxxx…`, `django-insecure-…` and
 * descriptive test values such as `test-api-key-123`.
 *
 * The checks are deliberately narrow. Random tokens never contain whole words
 * like "your" + "here" or "api-key", so the false-negative risk is negligible,
 * while the synthetic `EXAMPLE…` fixtures this repo's own rule examples use are
 * not matched (a bare "example" substring is not treated as a placeholder).
 */
/** Rules whose match includes the key name and operator, not only the value. */
const ASSIGNMENT_RULE_IDS = new Set([
    'generic-code-secret-assignment',
    'env-unquoted-secret-assignment',
    'high-entropy-secret',
]);
/** Values published in vendor documentation; never anyone's real credential. */
const DOCUMENTED_VALUES = [
    'AKIAIOSFODNN7EXAMPLE', // AWS access key ID example
    'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY', // AWS secret access key example
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c', // jwt.io sample signature
];
// "your api key here", "<your-token>", "INSERT_KEY_HERE", "replace-me" ...
const FILL_ME_IN = /(?:^|[^a-z])(?:your|insert|replace)(?:[-_ .]|$)|(?:^|[-_ .])here$|replace[-_]?me|change[-_]?me|placeholder|dummy/i;
// A value that names itself: "test-api-key-123", "fake_secret_key".
const SELF_DESCRIBING = /(?:^|[-_])(?:api[-_]?key|secret[-_]?key|access[-_]?token|auth[-_]?token)(?:[-_]|$)/i;
// Up to two short prefix segments (sk-proj-, github_pat_, ghp_), then filler.
const FILLER_AFTER_PREFIX = /^(?:[A-Za-z0-9]{1,10}[-_]){0,2}(?:[xX*]{8,}|(?:[xX]{4,}[-_]?){2,})$/;
const TEMPLATE = /^(?:<[^<>]{1,60}>|\$\{[^}]{1,60}\}|\{\{[^}]{1,60}\}\})$/;
/** The value part of a match: for assignment rules, what follows the operator. */
function secretValue(ruleId, match) {
    let value = match;
    if (ASSIGNMENT_RULE_IDS.has(ruleId)) {
        const op = /(?::=|=>|[:=]|[ \t]+(?:is|are|was)[ \t]+)[ \t]*["'`]?/.exec(match);
        if (op)
            value = match.slice(op.index + op[0].length);
    }
    return value.trim().replace(/["'`]+$/, '');
}
/** True when a secret finding is a known placeholder or an obvious fake. */
export function isPlaceholderSecret(ruleId, match) {
    if (DOCUMENTED_VALUES.some((v) => match.includes(v)))
        return true;
    const value = secretValue(ruleId, match);
    if (!value || value.length > 512)
        return false;
    if (TEMPLATE.test(value))
        return true;
    if (/^django-insecure-/.test(value))
        return true;
    if (FILLER_AFTER_PREFIX.test(value))
        return true;
    if (FILL_ME_IN.test(value))
        return true;
    return SELF_DESCRIBING.test(value);
}
