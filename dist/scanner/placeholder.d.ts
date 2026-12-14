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
/** True when a secret finding is a known placeholder or an obvious fake. */
export declare function isPlaceholderSecret(ruleId: string, match: string): boolean;
