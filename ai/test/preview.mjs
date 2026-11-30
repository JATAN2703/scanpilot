// Writes build/report-preview.html from sample-app, to check how the report looks: node test/preview.mjs
// The SAST scan is real. Triage verdicts come from the answer key, and the pentest results
// and AI text are made up. Add --fallback to see the report without the AI text.
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import AdmZip from 'adm-zip';
import { scanZip } from '../../sast/scan.mjs';
import { withContext } from '../triage.mjs';
import { buildReport, fallbackSummary, addSummary } from '../report.mjs';
import { renderReport } from '../template.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.join(here, '../../sample-app');
const expected = JSON.parse(fs.readFileSync(path.join(here, 'expected.json'), 'utf-8'));

const zip = new AdmZip();
zip.addLocalFolder(appDir);
const sast = scanZip(zip.toBuffer());
const sources = {};
for (const file of new Set(sast.vulnerabilities.map(v => v.file))) {
  sources[file] = fs.readFileSync(path.join(appDir, file), 'utf-8');
}

const triage = {
  model: 'bedrock/amazon.nova-lite-v1:0',
  findings: withContext(sast.vulnerabilities, sources).map(f => {
    const answer = expected.findings.find(e => e.file === f.file && e.line === f.line && e.id === f.id);
    return {
      ...f,
      verdict: answer.real ? 'real' : 'false_positive',
      reason: answer.why,
      pentest_check: answer.real && f.id === 'SQL_INJECTION' ? 'SQL_INJECTION' : null
    };
  })
};

const pentest = {
  target_url: 'http://test-target.scanpilot.local:4000',
  results: [
    { id: 'SQL_INJECTION', name: 'SQL Injection', status: 'FAIL', severity: 'HIGH', details: 'Found 2 potential SQL injection issue(s).' },
    { id: 'SECURITY_HEADERS', name: 'Security Headers', status: 'FAIL', severity: 'MEDIUM', details: 'Found 4 security header issue(s).' },
    { id: 'AUTH_MISSING', name: 'Missing Authentication', status: 'WARNING', severity: 'HIGH', details: 'The endpoint returns data without requiring authentication. Verify if this is intentional.' },
    { id: 'SENSITIVE_DATA_EXPOSURE', name: 'Sensitive Data Exposure', status: 'PASS', severity: 'HIGH', details: 'No sensitive data exposure detected.' }
  ]
};

const report = buildReport({
  job_id: '20261130T160212043-a41f9c',
  target: 'test-target.scanpilot.local',
  run: { mode: 'full' },
  sast,
  triage,
  pentest
});

const ai = {
  generated: true,
  summary: 'The application has several directly exploitable flaws. The SQL injection in the users endpoint was confirmed against the live API and should be fixed first, followed by the eval call and the path traversal in the file route, which both let a caller run code or read files on the server. Two credentials are committed in the source and should be treated as leaked.',
  next_steps: [
    'Use parameterized queries in GET /users and GET /orders.',
    'Remove eval from POST /calc and parse the expression with a safe math library.',
    'Check that the requested file name stays inside the uploads folder.',
    'Rotate the API key and the database password, then load both from environment variables.',
    'Replace MD5 with bcrypt for passwords and use crypto.randomBytes for reset tokens.'
  ]
};
addSummary(report, process.argv.includes('--fallback') ? fallbackSummary(report) : ai, triage.model);

const out = path.join(here, '../../build/report-preview.html');
fs.mkdirSync(path.dirname(out), { recursive: true });
fs.writeFileSync(out, renderReport(report));
console.log(`wrote ${out}`);
