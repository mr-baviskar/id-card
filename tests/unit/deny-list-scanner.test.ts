import { existsSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';

const root = process.cwd();
const reportPath = join(root, 'results.sarif');
let originalReport: Buffer | undefined;

afterEach(() => {
  if (originalReport) {
    writeFileSync(reportPath, originalReport);
    originalReport = undefined;
  } else if (existsSync(reportPath)) {
    unlinkSync(reportPath);
  }
});

describe('deny-list scanner', () => {
  it('ignores the generated root-level Gitleaks report', () => {
    if (existsSync(reportPath)) originalReport = readFileSync(reportPath);
    writeFileSync(reportPath, readFileSync(join(root, 'tests/fixtures/banned-terms.txt')));

    const result = spawnSync(process.execPath, [join(root, 'scripts/scan-deny-list.mjs')], {
      cwd: root,
      encoding: 'utf8',
    });

    expect(result.status).toBe(0);
    expect(result.stdout).toContain('no forbidden content');
  });
});
