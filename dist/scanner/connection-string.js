/**
 * Tells real database credentials apart from templates and documentation
 * placeholders in `scheme://user:password@host` URIs (issue #73).
 */
import { RESERVED_EMAIL_DOMAINS } from './reserved.js';
/** Whole-password forms that are filled in elsewhere, so hold no secret. */
const TEMPLATED_PASSWORDS = [
    /^\$\{[^}]*\}$/, // ${VAR}; ${VAR:-default} is handled by shellDefault()
    /^\$[A-Z_][A-Z0-9_]*$/, // $VAR (uppercase only: `$ecret9` is a password)
    /^\{[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\}$/, // {name}, {settings.password}
    /^\{\{\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\s*\}\}$/, // {{ name }}
    /^%s$/,
    /^%\([A-Za-z_]\w*\)s$/,
    /^<[^\s<>]+>$/, // <password>
];
const PLACEHOLDER_PASSWORDS = new Set([
    'password',
    'pass',
    'passwd',
    'pwd',
    'secret',
    'changeme',
    'change_me',
    'admin',
    'root',
    'guest',
    'test',
    'postgres',
    'mysql',
    'mongo',
    'redis',
    'example',
    'user',
    'mypassword',
    'yourpassword',
    'your_password',
    'your-password',
    'randompassword',
]);
const PLACEHOLDER_HOSTS = [
    /^\{[a-z_]\w*(?:\.[a-z_]\w*)*\}$/, // {host}, {db.host}
    /^\{\{\s*[a-z_]\w*(?:\.[a-z_]\w*)*\s*\}\}$/, // {{ db.host }}
    /^<[^\s<>]+>$/, // <db-host>
];
const MASKED_PASSWORD = /^(?:x{3,}|\*{3,})$/i;
/**
 * The host at the start of what follows the `@`: a `${...}`, `{...}`, `<...>`
 * or `[...]` group, or a plain name. It must be followed by a delimiter, so
 * `${SUB}.acme.io` is not read as the bare template `${SUB}`.
 */
const HOST = /^(\$\{[^}]*\}|\{\{[^{}]*\}\}|\{[^{}]*\}|<[^<>]*>|\[[^\]]*\]|::1(?![\w:])|[^:/?#\s'"`(),;|\\<>[\]{}$]*)(?=$|[:/?#\s'"`(),;|\\<>\]}])/;
const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1', '[::1]', 'host.docker.internal']);
function isLocalOrPlaceholderHost(rest) {
    // A second `@` means the split is ambiguous, so assume the host is real.
    if (rest.includes('@'))
        return false;
    const found = HOST.exec(rest)?.[1];
    if (!found)
        return false;
    const host = found.toLowerCase().replace(/(?<!\.)\.+$/, '');
    if (LOCAL_HOSTS.has(host))
        return true;
    if (host.startsWith('${') || PLACEHOLDER_HOSTS.some((re) => re.test(host)))
        return true;
    if (host.startsWith('['))
        return false; // any other IPv6 address
    if (RESERVED_EMAIL_DOMAINS.some((d) => host === d || host.endsWith('.' + d)))
        return true;
    // Single label: a Docker Compose or Kubernetes service name.
    return /^[a-z0-9_-]+$/.test(host);
}
/**
 * For `${NAME:-x}`, `${NAME-x}`, `${NAME:=x}` and `${NAME=x}` returns the
 * default `x`; `undefined` for any other shape. Plain string operations only.
 */
function shellDefault(password) {
    if (!password.startsWith('${') || !password.endsWith('}'))
        return undefined;
    const body = password.slice(2, -1);
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(body);
    if (!m)
        return undefined;
    const rest = body.slice(m[0].length);
    for (const op of [':-', ':=', '-', '=']) {
        if (rest.startsWith(op))
            return rest.slice(op.length);
    }
    return undefined;
}
/**
 * `false` when the URI's password is templated, or is a placeholder on a local
 * or placeholder host. Anything that can't be parsed counts as a credential.
 */
export function isRealConnectionString(uri) {
    const schemeEnd = uri.indexOf('://');
    if (schemeEnd < 0)
        return true;
    const userStart = schemeEnd + 3;
    const colon = uri.indexOf(':', userStart);
    if (colon < 0)
        return true;
    const at = uri.indexOf('@', colon + 1);
    if (at < 0)
        return true;
    const user = uri.slice(userStart, colon);
    let password = uri.slice(colon + 1, at);
    // `${NAME:-x}`: judge the default `x`. Empty or itself templated stays templated.
    const dflt = shellDefault(password);
    if (dflt !== undefined) {
        if (dflt === '' || dflt.startsWith('${') || TEMPLATED_PASSWORDS.some((re) => re.test(dflt)))
            return false;
        password = dflt;
    }
    if (TEMPLATED_PASSWORDS.some((re) => re.test(password)))
        return false;
    const lowered = password.toLowerCase();
    const isPlaceholder = PLACEHOLDER_PASSWORDS.has(lowered) || MASKED_PASSWORD.test(password) || lowered === user.toLowerCase();
    return !(isPlaceholder && isLocalOrPlaceholderHost(uri.slice(at + 1)));
}
