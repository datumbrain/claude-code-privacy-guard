import { describe, expect, test } from '@jest/globals';
import { PrivacyScanner } from '../src/scanner/engine';
import { BUILTIN_RULES } from '../src/scanner/detectors';

const scanner = new PrivacyScanner(BUILTIN_RULES);
const redact = (text: string) => scanner.scan(text).redactedText;

describe('redaction placeholders name what was removed', () => {
  test('different emails get different numbers, a repeated one keeps its number', () => {
    expect(redact('cc jane@acmecorp.io and bob@acmecorp.io, reply to jane@acmecorp.io')).toBe(
      'cc <EMAIL_ADDRESS_1> and <EMAIL_ADDRESS_2>, reply to <EMAIL_ADDRESS_1>'
    );
  });

  test('allowlisted emails leave no gap in the numbering', () => {
    expect(redact('from test@example.com to jane@acmecorp.io')).toBe('from test@example.com to <EMAIL_ADDRESS_1>');
  });

  test('a title with no usable characters falls back to the category', () => {
    const rule = { ...BUILTIN_RULES.find((r) => r.id === 'aws-api-key')!, title: '密钥' };
    expect(new PrivacyScanner([rule]).scan('key: AKIAZ7QWERTYUIOPASDF').redactedText).toBe('key: <SECRET>');
  });

  test('the cleaned prompt is not blocked again when pasted back', () => {
    const cleaned = redact('api_key = "AKIAZ7QWERTYUIOPASDF" owner jane@acmecorp.io');
    expect(cleaned).toContain('<EMAIL_ADDRESS_1>');
    expect(cleaned).not.toContain('AKIAZ7');
    expect(scanner.scan(cleaned).findings).toHaveLength(0);
  });
});
