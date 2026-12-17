/** Run a single security-pass check through the signed-in Codex CLI. */
import { spawn } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { Check } from './checklist.js';
import type { CheckResult, Finding } from './agent.js';
import { buildPrompt } from './claude-runner.js';
import { buildCodexEvidence } from './codex-evidence.js';

const resultSchema = {
  type: 'object',
  additionalProperties: false,
  required: ['status', 'findings', 'couldNotVerify', 'notes'],
  properties: {
    status: { type: 'string', enum: ['clean', 'findings', 'unverified', 'not_applicable'] },
    findings: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        required: ['file', 'line', 'evidence', 'explanation', 'confidence'],
        properties: {
          file: { type: 'string' },
          line: { type: 'integer' },
          evidence: { type: 'string' },
          explanation: { type: 'string' },
          confidence: { type: 'string', enum: ['confirmed', 'likely', 'possible'] },
        },
      },
    },
    couldNotVerify: { type: 'array', items: { type: 'string' } },
    notes: { type: 'string' },
  },
};

export async function runCheckViaCodex(
  model: string,
  root: string,
  check: Check,
  timeoutMs: number,
  onStep?: (message: string) => void,
): Promise<CheckResult> {
  const temp = await mkdtemp(path.join(tmpdir(), 'caretaker-codex-'));
  const schemaFile = path.join(temp, 'schema.json');
  const resultFile = path.join(temp, 'result.json');
  await writeFile(schemaFile, JSON.stringify(resultSchema));
  const packet = await buildCodexEvidence(root, check);

  const args = [
    'exec', '--model', model, '--sandbox', 'read-only', '--ephemeral',
    '--ignore-user-config', '--ignore-rules', '--color', 'never',
    '--cd', root, '--output-schema', schemaFile,
    '--output-last-message', resultFile, '-',
  ];
  onStep?.(`    codex exec --model ${model} --sandbox read-only (${packet.included.length} source files supplied)`);

  let code = -1;
  let stderr = '';
  try {
    ({ code, stderr } = await new Promise<{ code: number; stderr: string }>((resolve) => {
      const child = spawn('codex', args, { cwd: root, shell: false, stdio: ['pipe', 'ignore', 'pipe'] });
      const timer = setTimeout(() => child.kill(), timeoutMs);
      child.stderr.on('data', (chunk) => { stderr += String(chunk).slice(0, 1000); });
      child.on('error', (error) => {
        clearTimeout(timer);
        resolve({ code: -1, stderr: String(error) });
      });
      child.on('close', (exitCode) => {
        clearTimeout(timer);
        resolve({ code: exitCode ?? -1, stderr });
      });
      child.stdin.end(`${buildPrompt(check)}\n\nThe file-reading tools are unavailable in this environment. Judge only the supplied source evidence below. Do not call any tools.\n${packet.text}`);
    }));

    if (code !== 0) {
      return { check, status: 'error', findings: [], couldNotVerify: [], notes: '', toolCalls: 0,
        error: (stderr || `codex exited ${code}`).trim().slice(-300) };
    }

    const parsed = JSON.parse(await readFile(resultFile, 'utf8'));
    const findings: Finding[] = (parsed.findings ?? [])
      .filter((finding: { file?: string; line?: number }) => finding?.file && finding?.line)
      .map((finding: { file: string; line: number; evidence: string; explanation: string; confidence: string }) => ({
        checkId: check.id, title: check.title, severity: check.severity,
        file: finding.file.replace(/\\/g, '/'), line: Number(finding.line),
        evidence: String(finding.evidence ?? '').slice(0, 300),
        explanation: String(finding.explanation ?? ''),
        confidence: (['confirmed', 'likely', 'possible'].includes(finding.confidence)
          ? finding.confidence : 'possible') as Finding['confidence'],
      }));
    let status = parsed.status as CheckResult['status'];
    if (findings.length && status !== 'not_applicable') status = 'findings';
    if (!findings.length && status === 'findings') status = 'unverified';
    const couldNotVerify = [...(parsed.couldNotVerify ?? [])];
    if (packet.omitted.length) {
      couldNotVerify.push(`${packet.omitted.length} source files did not fit in the evidence packet: ${packet.omitted.slice(0, 8).join(', ')}${packet.omitted.length > 8 ? ', …' : ''}`);
      if (status === 'clean') status = 'unverified';
    }
    return { check, status, findings, couldNotVerify,
      notes: String(parsed.notes ?? ''), toolCalls: 0 };
  } catch (error) {
    return { check, status: 'error', findings: [], couldNotVerify: [], notes: '', toolCalls: 0,
      error: String(error).slice(0, 300) };
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}
