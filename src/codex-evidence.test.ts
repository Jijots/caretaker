import assert from 'node:assert/strict';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { CHECKS } from './checklist.js';
import { buildCodexEvidence } from './codex-evidence.js';

test('Codex evidence stays scoped and line-numbered, without sending env files', async () => {
  const root = await mkdtemp(path.join(tmpdir(), 'caretaker-evidence-test-'));
  try {
    await mkdir(path.join(root, 'src'));
    await writeFile(path.join(root, '.env'), 'PRIVATE_TOKEN=do-not-send-this-value\n');
    await writeFile(path.join(root, '.gitignore'), '.env\n');
    await writeFile(path.join(root, 'src', 'admin.js'), 'const x = 1;\nlocalStorage.setItem("token", x);\n');
    const check = CHECKS.find((item) => item.id === 'SEC-01')!;
    const packet = await buildCodexEvidence(root, check);
    assert.match(packet.text, /--- src\/admin\.js ---\n1\| const x = 1;\n2\| localStorage/);
    assert.match(packet.text, /--- \.gitignore ---/);
    assert.doesNotMatch(packet.text, /do-not-send-this-value|PRIVATE_TOKEN/);
    assert.deepEqual(packet.omitted, []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
