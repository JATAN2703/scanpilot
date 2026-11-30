// Local tests for the report stage, no AWS or LLM needed (run by npm test)
import assert from 'assert';
import {
  buildReport, buildSummaryPrompt, parseSummary, fallbackSummary, addSummary, shortSummary
} from '../report.mjs';
import { renderReport } from '../template.mjs';

const finding = (id, severity, line, verdict, pentest_check = null) => ({
  id, name: id, severity, description: `${id} found`, message: `fix ${id}`,
  file: 'app.js', line, context: `${line}: code`, verdict, reason: `because ${id}`, pentest_check
});
const sast = { summary: { totalVulnerabilities: 4, filesScanned: 1 }, vulnerabilities: [] };
const triage = {
  model: 'bedrock/test',
  findings: [
    finding('INSECURE_RANDOM', 'MEDIUM', 5, 'real'),
    finding('HARDCODED_SECRET', 'HIGH', 2, 'real'),
    finding('SQL_INJECTION', 'HIGH', 9, 'real', 'SQL_INJECTION'),
    finding('HARDCODED_IP', 'MEDIUM', 20, 'false_positive')
  ]
};
const pentest = {
  target_url: 'http://target:4000',
  results: [
    { id: 'SQL_INJECTION', name: 'SQL Injection', status: 'FAIL', severity: 'HIGH', details: '2 issues' },
    { id: 'SECURITY_HEADERS', name: 'Security Headers', status: 'FAIL', severity: 'MEDIUM', details: '4 missing' },
    { id: 'AUTH_MISSING', name: 'Missing Authentication', status: 'PASS', severity: 'HIGH', details: 'ok' }
  ]
};
const build = (run, pt = pentest) => buildReport({ job_id: 'j1', target: 'target', run, sast, triage, pentest: pt });

// order: confirmed by pentest, high, pentest-only failure, medium
const report = build({ mode: 'full' });
assert.deepStrictEqual(report.issues.map(i => `${i.title}/${i.status}`), [
  'SQL_INJECTION/confirmed', 'HARDCODED_SECRET/static', 'Security Headers/pentest', 'INSECURE_RANDOM/static'
]);
assert.strictEqual(report.summary.confirmed, 1);
assert.strictEqual(report.summary.filtered, 1);
assert.strictEqual(report.status, 'DONE');

// a failed pentest gives PARTIAL with the reason, and nothing is confirmed
const error = { Error: 'TargetNotVerified', Cause: '{"errorMessage":"not verified"}' };
const partial = build({ mode: 'full', pentest_failed: true, pentest_error: error }, null);
assert.strictEqual(partial.status, 'PARTIAL');
assert.ok(partial.pentest.note.includes('TargetNotVerified: not verified'));
assert.strictEqual(partial.issues[0].status, 'static');

assert.ok(build({ mode: 'sast_only' }, null).pentest.note.includes('sast_only'));
assert.ok(build({ mode: 'full' }, { placeholder: true, items: [] }).pentest.note.includes('placeholder'));

// the AI reply is checked before it is used
assert.deepStrictEqual(
  parseSummary('```json\n{"summary": "Fix the SQL injection.", "next_steps": ["a", 3, "b"]}\n```'),
  { generated: true, summary: 'Fix the SQL injection.', next_steps: ['a', 'b'] }
);
for (const bad of ['', 'no json here', '{"summary": ""}', '{"next_steps": ["a"]}']) {
  assert.strictEqual(parseSummary(bad), null);
}

const fallback = fallbackSummary(report);
assert.strictEqual(fallback.generated, false);
assert.ok(fallback.summary.startsWith('4 issues need fixing, 2 of them high severity.'));

// the summary prompt gets the triaged findings, never the code
assert.ok(!buildSummaryPrompt(report).prompt.includes('9: code'));
assert.strictEqual(shortSummary(report).top[0], 'HIGH SQL_INJECTION (app.js:9)');

// anything from the code or the model is escaped in the HTML
triage.findings[2].context = '9: res.send("<script>alert(1)</script>")';
const html = renderReport(addSummary(build({ mode: 'full' }), {
  generated: true, summary: '<img src=x onerror=alert(1)>', next_steps: []
}, 'bedrock/test'));
assert.ok(!html.includes('<script>alert'));
assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
assert.ok(!html.includes('<img src=x'));

console.log('report tests passed');
