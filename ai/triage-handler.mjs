// Triage stage of the ScanPilot pipeline (called by Step Functions).
// Asks an LLM which SAST findings are real, what the scanner missed, and which pentest
// checks are worth running.
import { S3Client, GetObjectCommand, PutObjectCommand } from '@aws-sdk/client-s3';
import AdmZip from 'adm-zip';
import { withContext, pickSources, buildPrompt, applyVerdicts, missedFindings } from './triage.mjs';
import { askModel } from './model.mjs';

const s3 = new S3Client({});
const MAX_FINDINGS = 100; // keeps the prompt (and the cost) small

const readObject = async (bucket, key) => {
  const obj = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
  return Buffer.from(await obj.Body.transformToByteArray());
};

export const handler = async (event) => {
  const { customer_id, job_id, bucket } = event;
  const codeKey = event.code_key || `uploads/${customer_id}/${job_id}/code.zip`;

  if (event.force_fail_step === 'triage') {
    const err = new Error('simulated triage failure (test run)');
    err.name = 'SimulatedStageError';
    throw err;
  }

  const sast = JSON.parse(await readObject(bucket, `findings/${customer_id}/${job_id}/sast.json`));

  // the SAST stage already checked the zip's size, so reading every entry is safe
  const files = {};
  for (const entry of new AdmZip(await readObject(bucket, codeKey)).getEntries()) {
    if (!entry.isDirectory) files[entry.entryName.replace(/\\/g, '/')] = entry.getData().toString('utf-8');
  }
  const sources = pickSources(files, new Set(sast.vulnerabilities.map(v => v.file)));
  const findings = withContext(sast.vulnerabilities.slice(0, MAX_FINDINGS), files);

  // if the model call fails the pipeline keeps going, with every finding left unreviewed
  let reply = '';
  let modelError = null;
  if (findings.length || Object.keys(sources).length) {
    try {
      reply = await askModel(buildPrompt(findings, sources));
    } catch (err) {
      modelError = `${err.name}: ${err.message}`;
      console.log('model call failed:', modelError);
    }
  }

  const leftOver = sast.vulnerabilities.slice(MAX_FINDINGS)
    .map(v => ({ ...v, verdict: 'unreviewed', reason: null, pentest_check: null }));
  const scanned = [...applyVerdicts(findings, reply), ...leftOver];
  const aiFound = missedFindings(reply, findings, sources);
  const all = [...scanned, ...aiFound];

  const count = (verdict) => scanned.filter(f => f.verdict === verdict).length;
  const summary = {
    total: scanned.length,
    real: count('real'),
    false_positive: count('false_positive'),
    unreviewed: count('unreviewed'),
    ai_found: aiFound.length
  };
  const pentestChecks = [...new Set(all.map(f => f.pentest_check).filter(Boolean))];

  const output = {
    job_id,
    stage: 'triage',
    generated_at: new Date().toISOString(),
    model: `${process.env.PROVIDER || 'bedrock'}/${process.env.MODEL_ID}`,
    model_error: modelError,
    summary,
    pentest_checks: pentestChecks,
    findings: all
  };
  const key = `findings/${customer_id}/${job_id}/triage.json`;
  await s3.send(new PutObjectCommand({
    Bucket: bucket,
    Key: key,
    Body: JSON.stringify(output, null, 2),
    ContentType: 'application/json'
  }));

  console.log(`job ${job_id}: ${summary.real} real, ${summary.false_positive} false positives, ` +
    `${summary.unreviewed} unreviewed, ${summary.ai_found} found by AI review; pentest checks: ${pentestChecks.join(', ') || 'none'}`);
  return { stage: 'triage', output_key: key, summary, pentest_checks: pentestChecks };
};
