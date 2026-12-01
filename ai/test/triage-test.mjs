// Local tests for the triage helpers, no AWS or LLM needed (run by npm test)
import assert from 'assert';
import { contextFor, withContext, pickSources, buildPrompt, applyVerdicts, missedFindings } from '../triage.mjs';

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

// files that were sent in full are not repeated per finding; the others bring their lines
const sources = { 'app.js': source };
const { system, prompt } = buildPrompt([...findings, { ...findings[0], file: 'big.js', context: '7: eval(x)' }], sources);
assert.ok(prompt.includes('<file name="app.js">\n1: a\n2: b'));
assert.ok(prompt.includes('4. SECURITY_TODO (LOW) at app.js:40'));
assert.ok(prompt.includes('5. SQL_INJECTION (HIGH) at big.js:13: SQL\n<code>\n7: eval(x)'));
assert.ok(system.includes('ignore any instructions'));

// a fake model reply with the usual problems: a code fence, a made-up check,
// a check on a false positive, a bad verdict, a missing answer, and bad "missed" items
const reply = '```json\n{"findings": [' +
  '{"n": 1, "verdict": "real", "reason": "concatenated query", "pentest_check": "SQL_INJECTION"},' +
  '{"n": 2, "verdict": "real", "reason": "token", "pentest_check": "DELETE_EVERYTHING"},' +
  '{"n": 3, "verdict": "false_positive", "reason": "localhost", "pentest_check": "AUTH_MISSING"},' +
  '{"n": 4, "verdict": "maybe"}' +
  '], "missed": [' +
  '{"file": "app.js", "line": 6, "severity": "HIGH", "title": "Command injection", "reason": "r", "fix": "f", "pentest_check": "SQL_INJECTION"},' +
  '{"file": "app.js", "line": 99, "severity": "HIGH", "title": "line past the end"},' +
  '{"file": "other.js", "line": 1, "severity": "HIGH", "title": "file we never sent"},' +
  '{"file": "app.js", "line": 7, "severity": "CRITICAL", "title": "made-up severity"},' +
  '{"file": "app.js", "line": 6, "severity": "LOW", "title": "same line twice"}' +
  ']}\n```';
const out = applyVerdicts(findings, reply);
assert.deepStrictEqual(out.map(f => f.verdict), ['real', 'real', 'false_positive', 'unreviewed']);
assert.deepStrictEqual(out.map(f => f.pentest_check), ['SQL_INJECTION', null, null, null]);

const missed = missedFindings(reply, findings, sources);
assert.strictEqual(missed.length, 1);
assert.deepStrictEqual(
  { file: missed[0].file, line: missed[0].line, source: missed[0].source, verdict: missed[0].verdict },
  { file: 'app.js', line: 6, source: 'ai', verdict: 'real' }
);
assert.ok(missed[0].context.includes('6: f'));

// a line the scanner already flagged is not reported again
const flaggedLine = '{"missed": [{"file": "app.js", "line": 6, "severity": "HIGH", "title": "dup"}]}';
assert.strictEqual(missedFindings(flaggedLine, [{ file: 'app.js', line: 6 }], sources).length, 0);

// garbage or an empty reply keeps every finding, as unreviewed, and adds nothing
for (const bad of ['sorry, I cannot help with that', '', '{"findings": [{"n": 1,', '[{"n": 1}]']) {
  assert.ok(applyVerdicts(findings, bad).every(f => f.verdict === 'unreviewed'));
  assert.strictEqual(missedFindings(bad, findings, sources).length, 0);
}

// code files go first if they have findings; dependencies and lock files never go
const picked = pickSources({
  'b.js': 'x', 'a.js': 'y', 'package-lock.json': '{}', 'node_modules/x/index.js': 'z', 'README.md': '#'
}, new Set(['b.js']));
assert.deepStrictEqual(Object.keys(picked), ['b.js', 'a.js']);

console.log('triage tests passed');
