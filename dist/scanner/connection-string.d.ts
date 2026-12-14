/**
 * Tells real database credentials apart from templates and documentation
 * placeholders in `scheme://user:password@host` URIs (issue #73).
 */
/**
 * `false` when the URI's password is templated, or is a placeholder on a local
 * or placeholder host. Anything that can't be parsed counts as a credential.
 */
export declare function isRealConnectionString(uri: string): boolean;
