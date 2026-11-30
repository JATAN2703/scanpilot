// Report stage of the ScanPilot pipeline (called by Step Functions).
// Builds report.json and report.html from the earlier stages' outputs in S3.
import { S3Client, GetObjectCommand, PutObjectCommand } from '@aws-sdk/client-s3';
import { buildReport, buildSummaryPrompt, parseSummary, fallbackSummary, addSummary, shortSummary } from './report.mjs';
import { renderReport } from './template.mjs';
import { askModel } from './model.mjs';

const s3 = new S3Client({});

// a stage that didn't run has no file, which is fine
const readJson = async (bucket, key) => {
  try {
    const obj = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
    return JSON.parse(await obj.Body.transformToString());
  } catch (err) {
    if (err.name === 'NoSuchKey') return null;
    throw err;
  }
};

export const handler = async (event) => {
  const { customer_id, job_id, bucket } = event;
  const run = event.run || {}; // the whole run state, so the report knows what ran and what failed

  if (event.force_fail_step === 'report') {
    const err = new Error('simulated report failure (test run)');
    err.name = 'SimulatedStageError';
    throw err;
  }

  const folder = `findings/${customer_id}/${job_id}`;
  const [sast, triage, pentest] = await Promise.all(
    ['sast', 'triage', 'pentest'].map(stage => readJson(bucket, `${folder}/${stage}.json`))
  );
  const report = buildReport({ job_id, target: event.target, run, sast, triage, pentest });

  // the model only writes the summary and next steps; if it fails, the fallback text is used
  const model = `${process.env.PROVIDER || 'bedrock'}/${process.env.MODEL_ID}`;
  let ai = null;
  if (report.issues.length) {
    try {
      ai = parseSummary(await askModel(buildSummaryPrompt(report)));
      if (!ai) console.log('could not parse the model reply, using the fallback summary');
    } catch (err) {
      console.log('model call failed, using the fallback summary:', `${err.name}: ${err.message}`);
    }
  }
  addSummary(report, ai || fallbackSummary(report), model);

  const base = `reports/${customer_id}/${job_id}`;
  const put = (key, body, type) => s3.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: body, ContentType: type }));
  await Promise.all([
    put(`${base}/report.json`, JSON.stringify(report, null, 2), 'application/json'),
    put(`${base}/report.html`, renderReport(report), 'text/html; charset=utf-8')
  ]);

  const summary = shortSummary(report);
  console.log(`job ${job_id}: ${summary.real} issues (${summary.high} high, ${summary.confirmed} confirmed), ` +
    `${summary.filtered} filtered, AI summary: ${report.ai.generated ? 'yes' : 'fallback'}`);
  return { stage: 'report', output_key: `${base}/report.html`, json_key: `${base}/report.json`, summary };
};
