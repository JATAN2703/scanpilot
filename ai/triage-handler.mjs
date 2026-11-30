// Triage stage of the ScanPilot pipeline (called by Step Functions).
// Asks an LLM which SAST findings are real and which pentest checks are worth running.
import { S3Client, GetObjectCommand, PutObjectCommand } from '@aws-sdk/client-s3';
import AdmZip from 'adm-zip';
import { withContext, buildPrompt, applyVerdicts } from './triage.mjs';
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

  // only unzip the files that have findings (the SAST stage already checked the sizes)
  const flagged = new Set(sast.vulnerabilities.map(v => v.file));
  const sources = {};
  for (const entry of new AdmZip(await readObject(bucket, codeKey)).getEntries()) {
    const name = entry.entryName.replace(/\\/g, '/');
    if (flagged.has(name)) sources[name] = entry.getData().toString('utf-8');
  }

  const findings = withContext(sast.vulnerabilities.slice(0, MAX_FINDINGS), sources);

  // if the model call fails the pipeline keeps going, with every finding left unreviewed
  let reply = '';
  let modelError = null;
  if (findings.length) {
    try {
      reply = await askModel(buildPrompt(findings));
    } catch (err) {
      modelError = `${err.name}: ${err.message}`;
      console.log('model call failed:', modelError);
    }
  }

  const leftOver = sast.vulnerabilities.slice(MAX_FINDINGS)
    .map(v => ({ ...v, verdict: 'unreviewed', reason: null, pentest_check: null }));
  const all = [...applyVerdicts(findings, reply), ...leftOver];

  const count = (verdict) => all.filter(f => f.verdict === verdict).length;
  const summary = {
    total: all.length,
    real: count('real'),
    false_positive: count('false_positive'),
    unreviewed: count('unreviewed')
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
    `${summary.unreviewed} unreviewed; pentest checks: ${pentestChecks.join(', ') || 'none'}`);
  return { stage: 'triage', output_key: key, summary, pentest_checks: pentestChecks };
};
