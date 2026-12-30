import { mkdtempSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

// The hooks layer project configs over ~/.privacy-guard.json. Give the tests
// (and the hook processes they start) an empty home, so results don't depend
// on the developer's own global config.
const home = mkdtempSync(join(tmpdir(), 'privacy-guard-home-'));
process.env.HOME = home;
process.env.USERPROFILE = home;

export default {
  testEnvironment: 'node',
  transform: {
    // tsconfig.json turns source maps off for the shipped dist/, which left
    // Jest stack traces pointing at the wrong source lines. Tests get them back.
    '^.+\\.tsx?$': ['ts-jest', { tsconfig: { sourceMap: true } }],
  },
  roots: ['<rootDir>/src', '<rootDir>/tests'],
  testMatch: ['**/__tests__/**/*.ts', '**/?(*.)+(spec|test).ts'],
  moduleNameMapper: {
    '^(\\.{1,2}/.*)\\.js$': '$1',
  },
  collectCoverageFrom: [
    'src/**/*.ts',
    '!src/**/*.d.ts',
    '!src/**/*.test.ts',
  ],
};
