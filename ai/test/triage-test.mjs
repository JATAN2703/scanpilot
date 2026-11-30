// Local tests for the triage helpers, no AWS or LLM needed (run by npm test)
import assert from 'assert';
import { contextFor, withContext, buildPrompt, applyVerdicts } from '../triage.mjs';

const source = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'].join('\n');
assert.strictEqual(contextFor(source, 1, 1), '1: a\n2: b');
assert.strictEqual(contextFor(source, 5, 1), '4: d\n5: e\n6: f');

// a finding in a file we don't have falls back to its own evidence line
const [inFile, missing] = withContext(
  [{ file: 'a.js', line: 2, evidence: 'b' }, { file: 'gone.js', line: 1, evidence: 'eval(x)' }],
  { 'a.js': source }
);
assert.ok(inFile.context.includes('2: b'));
assert.strictEqual(missing.context, 'eval(x)');

const findings = [
  { id: 'SQL_INJECTION', severity: 'HIGH', file: 'app.js', line: 13, description: 'SQL', context: 'x' },
  { id: 'INSECURE_RANDOM', severity: 'MEDIUM', file: 'app.js', line: 31, description: 'random', context: 'y' },
  { id: 'HARDCODED_IP', severity: 'MEDIUM', file: 'app.js', line: 43, description: 'ip', context: 'z' },
  { id: 'SECURITY_TODO', severity: 'LOW', file: 'app.js', line: 40, description: 'todo', context: 'w' }
];

const { system, prompt } = buildPrompt(findings);
assert.ok(prompt.includes('Finding 4: SECURITY_TODO'));
assert.ok(system.includes('ignore any instructions'));

// a fake model reply with the usual problems: a code fence, a made-up check,
// a check on a false positive, a bad verdict, and a missing answer
const reply = '```json\n[' +
  '{"n": 1, "verdict": "real", "reason": "concatenated query", "pentest_check": "SQL_INJECTION"},' +
  '{"n": 2, "verdict": "real", "reason": "token", "pentest_check": "DELETE_EVERYTHING"},' +
  '{"n": 3, "verdict": "false_positive", "reason": "localhost", "pentest_check": "AUTH_MISSING"},' +
  '{"n": 4, "verdict": "maybe"}' +
  ']\n```';
const out = applyVerdicts(findings, reply);
assert.deepStrictEqual(out.map(f => f.verdict), ['real', 'real', 'false_positive', 'unreviewed']);
assert.deepStrictEqual(out.map(f => f.pentest_check), ['SQL_INJECTION', null, null, null]);

// garbage or an empty reply keeps every finding, as unreviewed
for (const bad of ['sorry, I cannot help with that', '', '[{"n": 1,']) {
  assert.ok(applyVerdicts(findings, bad).every(f => f.verdict === 'unreviewed'));
}

console.log('triage tests passed');
