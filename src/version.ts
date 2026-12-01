import { readFileSync } from 'node:fs';

// Single source of truth: the version field in package.json.
// Resolves to the package root from both src/ (tsx, tests) and dist/ (published build).
function readPackageVersion(): string {
  try {
    const raw = readFileSync(new URL('../package.json', import.meta.url), 'utf8');
    const pkg = JSON.parse(raw) as { version?: unknown };
    return typeof pkg.version === 'string' ? pkg.version : '0.0.0';
  } catch {
    return '0.0.0';
  }
}

export const PACKAGE_VERSION = readPackageVersion();

/** Version reported by the CLI and all reporters; MCP_AUDIT_VERSION overrides it. */
export function toolVersion(): string {
  return process.env.MCP_AUDIT_VERSION ?? PACKAGE_VERSION;
}
