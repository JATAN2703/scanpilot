// HTML template for the report. Everything that comes from findings or the model goes
// through esc(), because it can contain customer code or text an attacker controls.
const esc = (value) => String(value ?? '')
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&#39;');

const SEVERITY = { HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' };
const STATUS = {
  confirmed: '<span class="status confirmed">Confirmed by pentest</span>',
  pentest: '<span class="status">Found by pentest</span>',
  static: '<span class="status muted">Code only</span>'
};
const RESULT = { FAIL: 'Fail', WARNING: 'Warning', PASS: 'Pass', ERROR: 'Error' };

const severity = (s) => `<span class="sev sev-${esc(s).toLowerCase()}">${esc(SEVERITY[s] || s)}</span>`;

const formatDate = (iso) => new Date(iso).toLocaleString('en-GB', {
  timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric', hour: '2-digit', minute: '2-digit'
}) + ' UTC';

// context lines look like "14: code"; the flagged line is highlighted
const codeBlock = (context, line) => {
  if (!context) return '';
  const rows = context.split('\n').map(text => {
    const match = text.match(/^(\d+): ?(.*)$/);
    const num = match ? Number(match[1]) : '';
    const code = match ? match[2] : text;
    return `<span class="line${num === line ? ' hit' : ''}"><span class="ln">${num}</span>${esc(code)}</span>`;
  });
  return `<pre class="code">${rows.join('')}</pre>`;
};

const findingRows = (issues) => issues.map((f, i) => `
      <tr class="row">
        <td class="num">${i + 1}</td>
        <td>${severity(f.severity)}</td>
        <td><strong>${esc(f.title)}</strong><div class="muted small">${esc(f.description)}</div></td>
        <td class="mono">${esc(f.location)}</td>
        <td>${STATUS[f.status] || ''}</td>
      </tr>
      <tr class="detail">
        <td></td>
        <td colspan="4">
          <dl>
            ${f.why ? `<dt>Why it matters</dt><dd>${esc(f.why)}</dd>` : ''}
            ${f.fix ? `<dt>How to fix</dt><dd>${esc(f.fix)}</dd>` : ''}
          </dl>
          ${codeBlock(f.code, f.line)}
        </td>
      </tr>`).join('');

const findingsTable = (issues) => `
  <div class="scroll">
    <table class="findings">
      <thead><tr><th>#</th><th>Severity</th><th>Issue</th><th>Location</th><th>Status</th></tr></thead>
      <tbody>${findingRows(issues)}</tbody>
    </table>
  </div>`;

const pentestSection = (pentest) => {
  if (!pentest.ran) {
    return `<p class="muted">${esc(pentest.note || 'The pentest did not run for this job.')}</p>`;
  }
  const rows = pentest.results.map(r => `
      <tr>
        <td><strong>${esc(r.name)}</strong><div class="muted small mono">${esc(r.id)}</div></td>
        <td><span class="result result-${esc(r.status).toLowerCase()}">${esc(RESULT[r.status] || r.status)}</span></td>
        <td>${esc(r.details)}</td>
      </tr>`).join('');
  return `
  <p class="muted">Live checks against <span class="mono">${esc(pentest.target)}</span>. The triage model chose which checks to run.</p>
  <div class="scroll">
    <table>
      <thead><tr><th>Check</th><th>Result</th><th>Details</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
};

const filteredSection = (filtered) => {
  if (!filtered.length) return '<p class="muted">No findings were filtered out.</p>';
  const rows = filtered.map(f => `
      <tr>
        <td>${esc(f.title)}<div class="muted small">${esc(f.description)}</div></td>
        <td class="mono">${esc(f.location)}</td>
        <td>${esc(f.why)}</td>
      </tr>`).join('');
  return `
  <p class="muted">The scanner flagged these, but the triage model judged them safe. Review them if anything looks wrong.</p>
  <div class="scroll">
    <table>
      <thead><tr><th>Issue</th><th>Location</th><th>Reason</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
};

// the two sections the model writes; the fallback text is built from the numbers instead
const aiSections = (ai) => `
  <section>
    <h2>Summary</h2>
    <p>${esc(ai.summary)}</p>
    ${ai.next_steps.length ? `
    <h3>Recommended next steps</h3>
    <ol class="steps">${ai.next_steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : ''}
    ${ai.generated ? '<p class="note">Written by the AI model from the findings below. Check it before acting on it.</p>' : ''}
  </section>`;

export const renderReport = (report) => {
  const s = report.summary;
  const partial = report.status === 'PARTIAL';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ScanPilot report ${esc(report.job_id)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root {
    --ink: #1b1f24; --muted: #5d6570; --rule: #e4e6ea; --soft: #f6f7f9; --bg: #ffffff;
    --accent: #1d3b5c; --high: #b42318; --medium: #a15c07; --low: #4b5563; --pass: #1f6f43;
    --sans: 'IBM Plex Sans', -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    --mono: 'IBM Plex Mono', ui-monospace, Consolas, 'Courier New', monospace;
  }
  * { box-sizing: border-box; }
  html { background: var(--bg); }
  body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.6 var(--sans); }
  main { max-width: 900px; margin: 0 auto; padding: 56px 24px 120px; }
  h1 { font-size: 26px; font-weight: 600; margin: 4px 0 6px; letter-spacing: -0.01em; }
  h2 { font-size: 17px; font-weight: 600; margin: 0 0 12px; }
  h3 { font-size: 14px; font-weight: 600; margin: 20px 0 6px; }
  p { margin: 0 0 10px; }
  section { border-top: 1px solid var(--rule); padding: 28px 0 8px; }
  .eyebrow { font-size: 12px; font-weight: 500; letter-spacing: 0.08em; text-transform: uppercase; color: var(--accent); }
  .meta { color: var(--muted); font-size: 13px; overflow-wrap: anywhere; }
  .head > div { min-width: 0; }
  .head { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; margin-bottom: 28px; }
  .state { font-size: 13px; font-weight: 500; white-space: nowrap; padding-top: 6px; }
  .state::before { content: ''; display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 7px; background: var(--pass); }
  .state.partial::before { background: var(--medium); }
  .stats { display: grid; grid-template-columns: repeat(4, 1fr); border-top: 1px solid var(--rule); }
  .stat { padding: 18px 0 22px; }
  .stat + .stat { padding-left: 20px; border-left: 1px solid var(--rule); }
  .stat b { display: block; font-size: 28px; font-weight: 500; font-variant-numeric: tabular-nums; line-height: 1.2; }
  .stat span { font-size: 13px; color: var(--muted); }
  .steps { margin: 0; padding-left: 20px; }
  .steps li { margin-bottom: 4px; }
  .note { font-size: 12px; color: var(--muted); margin-top: 14px; }
  .scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th { text-align: left; font-size: 12px; font-weight: 500; color: var(--muted); padding: 8px 12px 8px 0; border-bottom: 1px solid var(--ink); }
  td { padding: 12px 12px 12px 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
  tbody tr:last-child td { border-bottom: none; }
  .findings .row td { border-bottom: none; padding-bottom: 4px; }
  .findings .detail td { padding-top: 0; padding-bottom: 20px; }
  .num { color: var(--muted); font-variant-numeric: tabular-nums; width: 28px; }
  dl { margin: 4px 0 10px; display: grid; grid-template-columns: 110px 1fr; gap: 4px 12px; font-size: 14px; }
  dt { color: var(--muted); }
  dd { margin: 0; }
  .mono { font-family: var(--mono); font-size: 13px; }
  .small { font-size: 13px; }
  .muted { color: var(--muted); }
  .sev, .result { font-size: 12px; font-weight: 600; letter-spacing: 0.02em; white-space: nowrap; }
  .sev::before { content: ''; display: inline-block; width: 7px; height: 7px; margin-right: 6px; border-radius: 1px; background: currentColor; }
  .sev-high, .result-fail { color: var(--high); }
  .sev-medium, .result-warning { color: var(--medium); }
  .sev-low, .result-error { color: var(--low); }
  .result-pass { color: var(--pass); }
  .status { font-size: 13px; white-space: nowrap; }
  .status.confirmed { color: var(--accent); font-weight: 600; }
  .code { font: 12.5px/1.6 var(--mono); background: var(--soft); border-left: 2px solid var(--rule); margin: 0; padding: 8px 0; overflow-x: auto; }
  .code .line { display: block; padding-right: 12px; min-height: 1.6em; }
  .code .ln { display: inline-block; width: 3.5em; padding-right: 1em; text-align: right; color: #9aa1ab; user-select: none; }
  .code .hit { background: #fdf1e3; }
  .code .hit .ln { color: var(--medium); }
  footer { border-top: 1px solid var(--rule); margin-top: 32px; padding-top: 16px; font-size: 12px; color: var(--muted); }
  @media (max-width: 640px) {
    main { padding: 32px 16px 48px; }
    .head { flex-direction: column; gap: 4px; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .stat:nth-child(3) { padding-left: 0; border-left: none; }
    dl { grid-template-columns: minmax(0, 1fr); }
  }
  @media print {
    main { padding: 0; max-width: none; }
    body { font-size: 12px; }
    tr, .code { break-inside: avoid; }
    a { color: inherit; text-decoration: none; }
  }
</style>
</head>
<body>
<main>
  <div class="head">
    <div>
      <div class="eyebrow">ScanPilot</div>
      <h1>Security report</h1>
      <div class="meta">${formatDate(report.generated_at)} &middot; job <span class="mono">${esc(report.job_id)}</span> &middot; target <span class="mono">${esc(report.target)}</span></div>
    </div>
    <div class="state${partial ? ' partial' : ''}">${partial ? 'Partial, a stage failed' : 'Complete'}</div>
  </div>

  <div class="stats">
    <div class="stat"><b>${s.real}</b><span>issues to fix</span></div>
    <div class="stat"><b>${s.high}</b><span>high severity</span></div>
    <div class="stat"><b>${s.confirmed}</b><span>confirmed by pentest</span></div>
    <div class="stat"><b>${s.filtered}</b><span>false positives filtered</span></div>
  </div>
${aiSections(report.ai)}
  <section>
    <h2>Findings</h2>
    ${report.issues.length ? findingsTable(report.issues) : '<p class="muted">No issues to fix.</p>'}
  </section>
${report.unreviewed.length ? `
  <section>
    <h2>Not reviewed</h2>
    <p class="muted">The triage model gave no answer for these, so they are listed as the scanner reported them.</p>
    ${findingsTable(report.unreviewed)}
  </section>` : ''}
  <section>
    <h2>Pentest results</h2>
    ${pentestSection(report.pentest)}
  </section>

  <section>
    <h2>Filtered as false positives</h2>
    ${filteredSection(report.filtered)}
  </section>

  <section>
    <h2>Method</h2>
    <dl>
      ${report.stages.map(st => `<dt>${esc(st.name)}</dt><dd>${esc(st.note)}</dd>`).join('')}
    </dl>
  </section>

  <footer>Generated by ScanPilot. Severity labels come from the scanner; real or false positive labels come from an AI model and can be wrong.</footer>
</main>
</body>
</html>
`;
};
