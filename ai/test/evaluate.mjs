// Runs triage on sample-app with the real model and scores it against expected.json.
// Needs AWS credentials (Learner Lab) and the same env vars as the Lambda (see model.mjs).
// The Lambda runtime already has the AWS SDK, so locally install it first:
//   npm install --no-save @aws-sdk/client-bedrock-runtime @aws-sdk/client-ssm
//   $env:MODEL_ID="<model id>"; node test/evaluate.mjs
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import AdmZip from 'adm-zip';
import { scanZip } from '../../sast/scan.mjs';
import { withContext, pickSources, buildPrompt, applyVerdicts, missedFindings } from '../triage.mjs';
import { askModel } from '../model.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.join(here, '../../sample-app');
const expected = JSON.parse(fs.readFileSync(path.join(here, 'expected.json'), 'utf-8'));

// same steps as the pipeline: SAST scan first, then triage
const zip = new AdmZip();
zip.addLocalFolder(appDir);
const { vulnerabilities } = scanZip(zip.toBuffer());

const files = {};
for (const entry of zip.getEntries()) {
  if (!entry.isDirectory) files[entry.entryName.replace(/\\/g, '/')] = entry.getData().toString('utf-8');
}
const sources = pickSources(files, new Set(vulnerabilities.map(v => v.file)));
const findings = withContext(vulnerabilities, files);

const started = Date.now();
const reply = await askModel(buildPrompt(findings, sources));
const seconds = ((Date.now() - started) / 1000).toFixed(1);
const results = applyVerdicts(findings, reply);
const aiFound = missedFindings(reply, findings, sources);

let realTotal = 0, realKept = 0, fpTotal = 0, fpRemoved = 0;
for (const r of results) {
  const answer = expected.findings.find(e => e.file === r.file && e.line === r.line && e.id === r.id);
  if (!answer) {
    console.log(`no answer key entry for ${r.id} ${r.file}:${r.line}`);
    continue;
  }
  const removed = r.verdict === 'false_positive';
  if (answer.real) {
    realTotal++;
    if (!removed) realKept++;
  } else {
    fpTotal++;
    if (removed) fpRemoved++;
  }
  const mark = removed === !answer.real ? 'ok   ' : 'WRONG';
  const where = `${r.file}:${r.line}`;
  console.log(`${mark} ${r.verdict.padEnd(14)} ${r.id.padEnd(18)} ${where.padEnd(20)} ` +
    `${(r.pentest_check || '-').padEnd(16)} ${r.reason || ''}`);
}

const pct = (a, b) => (b ? Math.round((100 * a) / b) : 0);
console.log(`\nmodel: ${process.env.PROVIDER || 'bedrock'}/${process.env.MODEL_ID}, took ${seconds}s`);
console.log(`false positives removed: ${fpRemoved}/${fpTotal} (${pct(fpRemoved, fpTotal)}%)`);
console.log(`real bugs kept:          ${realKept}/${realTotal} (${pct(realKept, realTotal)}%)`);

// bugs the scanner can't see: did the AI review find them? (a line or two off still counts)
const near = (a, b) => a.file === b.file && Math.abs(a.line - b.line) <= 2;
const missedKey = expected.missed_by_sast;
const caught = missedKey.filter(m => aiFound.some(f => near(f, m)));
console.log(`missed by SAST, found:   ${caught.length}/${missedKey.length} (${pct(caught.length, missedKey.length)}%)`);
for (const f of aiFound) {
  const known = missedKey.some(m => near(f, m)) ? 'expected' : 'extra   ';
  console.log(`  ${known} ${f.severity.padEnd(6)} ${`${f.file}:${f.line}`.padEnd(20)} ` +
    `${(f.pentest_check || '-').padEnd(16)} ${f.name}: ${f.reason}`);
}
