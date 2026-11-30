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
import { withContext, buildPrompt, applyVerdicts } from '../triage.mjs';
import { askModel } from '../model.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.join(here, '../../sample-app');
const expected = JSON.parse(fs.readFileSync(path.join(here, 'expected.json'), 'utf-8'));

// same steps as the pipeline: SAST scan first, then triage
const zip = new AdmZip();
zip.addLocalFolder(appDir);
const { vulnerabilities } = scanZip(zip.toBuffer());

const sources = {};
for (const file of new Set(vulnerabilities.map(v => v.file))) {
  sources[file] = fs.readFileSync(path.join(appDir, file), 'utf-8');
}
const findings = withContext(vulnerabilities, sources);

const started = Date.now();
const reply = await askModel(buildPrompt(findings));
const seconds = ((Date.now() - started) / 1000).toFixed(1);
const results = applyVerdicts(findings, reply);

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
