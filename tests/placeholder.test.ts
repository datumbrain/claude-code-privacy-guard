import { describe, expect, test } from '@jest/globals';
import { isPlaceholderSecret } from '../src/scanner/placeholder';

// Joined at runtime so secret scanners don't flag this file.
const j = (...parts: string[]) => parts.join('');

describe('isPlaceholderSecret', () => {
  test.each([
    ['aws-api-key', j('AKIAIOSFODNN7', 'EXAMPLE')],
    ['generic-code-secret-assignment', 'api_key = "YOUR_API_KEY_HERE"'],
    ['env-unquoted-secret-assignment', 'API_KEY=your-api-key-here-1234'],
    ['github-token', j('ghp_', 'x'.repeat(36))],
    ['openai-api-key', j('sk-proj-', 'x'.repeat(32))],
    ['generic-code-secret-assignment', 'secret = "replace-me-with-a-real-secret"'],
    ['generic-code-secret-assignment', 'apiKey = "test-api-key-1234567890"'],
    ['env-unquoted-secret-assignment', j('SECRET_KEY=django-insecure-', 'abc123def456ghi789')],
    ['high-entropy-secret', 'token: "<your-token-goes-here>"'],
  ])('%s: %s is a placeholder', (rule, match) => {
    expect(isPlaceholderSecret(rule, match)).toBe(true);
  });

  test.each([
    ['aws-api-key', j('AKIA', 'Z7QWERTYUIOPASDF')],
    ['github-token', j('ghp_', 'q8Zx3vL0pRt7NwB2kYh9Fd4JsMa6Ue1Cz9Yb')],
    ['openai-api-key', j('sk-proj-', 'abcdefghijklmnopqrstuvwxyz0123456789ABCDEF')],
    ['env-unquoted-secret-assignment', j('API_KEY=', 'hunter2hunter2hunter2live')],
    ['generic-code-secret-assignment', j('token = "', 'q8Zx3vL0pRt7NwB2kYh9Fd4JsMa6Ue1C', '"')],
    ['slack-token', j('xoxb', '-000000000000-000000000000-EXAMPLExxxxEXAMPLExxxx')],
    ['twilio-api-key', j('SK', '0'.repeat(32))],
  ])('%s: %s is not a placeholder', (rule, match) => {
    expect(isPlaceholderSecret(rule, match)).toBe(false);
  });
});
