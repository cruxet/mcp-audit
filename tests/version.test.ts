import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import { PACKAGE_VERSION, toolVersion } from '../src/version.js';

const pkg = JSON.parse(fs.readFileSync(new URL('../package.json', import.meta.url), 'utf8')) as {
  version: string;
};

describe('version', () => {
  it('reads the version from package.json', () => {
    expect(PACKAGE_VERSION).toBe(pkg.version);
  });

  it('reports the package version unless MCP_AUDIT_VERSION overrides it', () => {
    const saved = process.env.MCP_AUDIT_VERSION;
    delete process.env.MCP_AUDIT_VERSION;
    try {
      expect(toolVersion()).toBe(pkg.version);
      process.env.MCP_AUDIT_VERSION = '9.9.9';
      expect(toolVersion()).toBe('9.9.9');
    } finally {
      if (saved === undefined) delete process.env.MCP_AUDIT_VERSION;
      else process.env.MCP_AUDIT_VERSION = saved;
    }
  });
});
