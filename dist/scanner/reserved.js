/**
 * Domains reserved for documentation and testing (RFC 2606 / RFC 6761), shared
 * by the engine's email allowlist and the connection string validator. It lives
 * here because engine.ts imports detectors.ts, so importing it from the engine
 * would be circular. Matching covers subdomains too.
 */
export const RESERVED_EMAIL_DOMAINS = [
    'example.com',
    'example.org',
    'example.net',
    'example',
    'test',
    'invalid',
    'localhost',
];
