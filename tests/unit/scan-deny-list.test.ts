import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';

const root = fileURLToPath(new URL('../..', import.meta.url));
const script = join(root, 'scripts/scan-deny-list.mjs');
const fixtures = fileURLToPath(new URL('../fixtures', import.meta.url));
let scanRoot = '';

describe('deny-list scanner', () => {
  beforeEach(() => {
    scanRoot = mkdtempSync(join(tmpdir(), 'deny-list-scan-'));
    mkdirSync(join(scanRoot, 'tests/fixtures'), { recursive: true });
    writeFileSync(
      join(scanRoot, 'tests/fixtures/banned-terms.txt'),
      readFileSync(join(fixtures, 'banned-terms.txt')),
    );
    writeFileSync(
      join(scanRoot, 'tests/fixtures/placeholder-terms.txt'),
      readFileSync(join(fixtures, 'placeholder-terms.txt')),
    );
  });

  afterEach(() => {
    rmSync(scanRoot, { recursive: true, force: true });
  });

  it('ignores the generated SARIF report but still flags source matches', () => {
    const term = readFileSync(join(fixtures, 'banned-terms.txt'), 'utf8')
      .match(/^plain: (.+)$/m)?.[1];
    if (!term) throw new Error('The scanner fixture must define a plain term.');
    writeFileSync(join(scanRoot, 'results.sarif'), JSON.stringify({ message: term }));

    const reportScan = spawnSync(process.execPath, [script], { cwd: scanRoot, encoding: 'utf8' });
    expect(reportScan.status).toBe(0);

    mkdirSync(join(scanRoot, 'src'));
    writeFileSync(join(scanRoot, 'src/example.ts'), term);
    const sourceScan = spawnSync(process.execPath, [script], { cwd: scanRoot, encoding: 'utf8' });
    expect(sourceScan.status).toBe(1);
    expect(sourceScan.stderr).toContain('src/example.ts');
  });
});
