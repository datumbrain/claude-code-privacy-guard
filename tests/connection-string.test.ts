import * as path from 'path';
import { describe, expect, test } from '@jest/globals';
import { isRealConnectionString } from '../src/scanner/connection-string';
import { PrivacyScanner } from '../src/scanner/engine';
import { BUILTIN_RULES, loadExternalRulesFromJson } from '../src/scanner/detectors';

// Joined at runtime so secret scanners don't flag this file.
const j = (...parts: string[]) => parts.join('');
const uri = (userInfo: string, host: string, scheme = 'postgres') => j(scheme, '://', userInfo, '@', host);

const scanner = new PrivacyScanner([
  ...BUILTIN_RULES,
  ...loadExternalRulesFromJson(path.resolve(process.cwd(), 'data/gitleaks-rules.json'), { codingOnly: true }),
]);
const fires = (text: string) =>
  scanner.scan(text).findings.some((f) => f.ruleId === 'database-connection-string-credentials');

const MUST_MATCH = [
  uri('app:Xk9mP2vQ8wLr', 'prod-db.internal.acme.io:5432/app'),
  uri('admin:hunter2', '10.0.3.4/db'),
  uri('admin:admin', '10.0.3.4/db'),
  uri('postgres:postgres', 'db.prod.acme.io:5432/postgres', 'postgresql'),
  uri('postgres:s3cr3tP4ssw0rd', 'db.qwertyuiopasdfgh.supabase.co:5432/postgres', 'postgresql'),
  uri('dev:Summer2024!', 'localhost/app'),
  uri('svc:p%40ss%21Word9', 'mysql.prod:3306/x', 'mysql'),
  uri('app:$ecret9', 'db.internal/app'),
  uri('app:${DB_PW:-Xk9mP2vQ8wLr7}', 'db.prod.acme.io/app'),
  // Default evaluated: placeholder `postgres` on a non-local host fires (issue #73, condition B).
  uri('app:${POSTGRES_PASSWORD:-postgres}', 'db.internal:5432/app'),
];

const MUST_NOT_MATCH = [
  'postgresql://johndoe:randompassword@localhost:5432/mydb',
  'mysql://root:root@127.0.0.1:3306/test',
  'mongodb://admin:admin@localhost:27017',
  'redis://:password@localhost:6379/0',
  'amqp://guest:guest@localhost:5672/',
];

describe('connection string validator', () => {
  test.each(MUST_MATCH)('keeps %s', (value) => {
    expect(isRealConnectionString(value)).toBe(true);
    expect(fires(value)).toBe(true);
  });

  test.each([
    ['empty user', uri(':password', 'localhost', 'redis')],
    ['port on the host', uri('app:secret', 'db:6543/x')],
    ['IPv6 loopback', uri('app:secret', '[::1]:5432/x')],
    ['uppercase scheme', uri('app:secret', 'LOCALHOST/x', 'POSTGRES')],
    ['driver suffix', uri('postgres:postgres', 'localhost/db', 'postgresql+asyncpg')],
    ['subdomain of a reserved domain', uri('app:secret', 'foo.test/x')],
    ['templated host', uri('app:secret', '${DB_HOST:-db}:5432/x')],
    ['trailing quote', uri('app:secret', "localhost'")],
    ['trailing sentence period', uri('app:secret', 'localhost.')],
    ['Jinja password', uri('app:{{ db.password }}', 'db.prod.acme.io/x')],
    ['shell default placeholder', uri('app:${DB_PW:-postgres}', 'db/app')],
    ['shell default equal to user', uri('app:${DB_PW-app}', 'db/app')],
    ['shell default := placeholder', uri('app:${DB_PW:=secret}', 'localhost/app')],
    ['shell default = placeholder', uri('app:${DB_PW=secret}', 'localhost/app')],
    ['empty shell default', uri('app:${DB_PW:-}', 'db.prod.acme.io/app')],
    ['nested shell default', uri('app:${A:-${B}}', 'db.prod.acme.io/app')],
    ['plain placeholder host {db_host}', uri('user:password', '{db_host}/x')],
    ['jinja placeholder host', uri('user:password', '{{ db.host }}/x')],
    ['angle placeholder host', uri('user:password', '<db-host>/x')],
    ['printf name', uri('app:%(pw)s', 'db.prod.acme.io/x')],
  ])('drops: %s', (_label, value) => {
    expect(isRealConnectionString(value)).toBe(false);
  });

  test.each([
    ['other IPv6 address', uri('admin:admin', '[2001:db8::5]:5432/x')],
    ['templated subdomain of a real domain', uri('admin:admin', '${SUB}.acme.io/x')],
    ['lookalike of a reserved domain', uri('admin:admin', 'example.com.acme.io/x')],
    ['no host', uri('admin:admin', '/x')],
    ['second @ in the authority', uri('admin:pass', 'word@db.prod.acme.io/x')],
    ['template followed by more text', uri('app:${A}tail', 'localhost/x')],
  ])('keeps: %s', (_label, value) => {
    expect(isRealConnectionString(value)).toBe(true);
  });

  test.each(MUST_NOT_MATCH)('ignores placeholder %s', (value) => {
    expect(isRealConnectionString(value)).toBe(false);
    expect(fires(value)).toBe(false);
    expect(fires('DATABASE_URL=' + value)).toBe(false);
  });

  test('stays linear on long hostile input', () => {
    const started = Date.now();
    isRealConnectionString(uri('a:pass', '.'.repeat(100_000) + '!'));
    isRealConnectionString(uri('a:' + '{'.repeat(100_000), 'db'));
    isRealConnectionString(uri('a:{{' + ' '.repeat(100_000), 'db'));
    isRealConnectionString(uri('a:${A:-' + 'x'.repeat(100_000), 'db'));
    isRealConnectionString(uri('a:${A:-' + '${'.repeat(100_000) + '}', 'db'));
    expect(Date.now() - started).toBeLessThan(500);
  });
});
