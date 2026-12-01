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
  ai: '<span class="status ai">Found by AI review</span>',
  static: '<span class="status muted">Code only</span>'
};
const RESULT = { FAIL: 'Fail', WARNING: 'Warning', PASS: 'Pass', ERROR: 'Error' };

const severity = (s) => `<span class="pill sev-${esc(s).toLowerCase()}">${esc(SEVERITY[s] || s)}</span>`;
const pad = (n) => String(n).padStart(2, '0');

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

// one tbody per finding, so a printed page never splits a finding from its details
const findingsTable = (issues, prefix) => `
  <div class="scroll">
    <table class="findings">
      <thead><tr><th>ID</th><th>Severity</th><th>Issue</th><th>Location</th><th>Status</th></tr></thead>
      ${issues.map((f, i) => `
      <tbody>
        <tr class="row">
          <td class="id mono">${prefix}-${pad(i + 1)}</td>
          <td>${severity(f.severity)}</td>
          <td><strong>${esc(f.title)}</strong><div class="muted small">${esc(f.description)}</div></td>
          <td class="mono">${esc(f.location)}</td>
          <td>${STATUS[f.status] || ''}</td>
        </tr>
        <tr class="detail">
          <td></td>
          <td colspan="4">
            <dl class="explain">
              ${f.why ? `<dt>Why it matters</dt><dd>${esc(f.why)}</dd>` : ''}
              ${f.fix ? `<dt>How to fix</dt><dd>${esc(f.fix)}</dd>` : ''}
            </dl>
            ${codeBlock(f.code, f.line)}
          </td>
        </tr>
      </tbody>`).join('')}
    </table>
  </div>`;

const severityBar = ({ high, medium, low }) => {
  const total = high + medium + low;
  if (!total) return '';
  const parts = [['high', high], ['medium', medium], ['low', low]];
  return `
  <div class="dist">
    <div class="bar" role="img" aria-label="${high} high, ${medium} medium, ${low} low">
      ${parts.filter(([, n]) => n).map(([key, n]) => `<span class="seg sev-${key}" style="flex: ${Number(n)}"></span>`).join('')}
    </div>
    <div class="legend">
      ${parts.map(([key, n]) => `<span class="sev-${key}"><i></i>${SEVERITY[key.toUpperCase()]} <b>${Number(n)}</b></span>`).join('')}
    </div>
  </div>`;
};

const pentestSection = (pentest) => {
  if (!pentest.ran) {
    return `<p class="muted">${esc(pentest.note || 'The pentest did not run for this job.')}</p>`;
  }
  const rows = pentest.results.map(r => `
      <tr>
        <td><strong>${esc(r.name)}</strong><div class="muted small mono">${esc(r.id)}</div></td>
        <td><span class="pill result-${esc(r.status).toLowerCase()}">${esc(RESULT[r.status] || r.status)}</span></td>
        <td>${esc(r.details)}</td>
      </tr>`).join('');
  return `
  <p class="lead">Live checks against <span class="mono">${esc(pentest.target)}</span>. The triage model chose which checks to run.</p>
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
  <p class="lead">The scanner flagged these, but the triage model judged them safe. Review them if anything looks wrong.</p>
  <div class="scroll">
    <table>
      <thead><tr><th>Issue</th><th>Location</th><th>Reason</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
};

// the model writes the summary and next steps; the fallback text is built from the numbers
const summarySection = (ai) => `
    <p class="summary">${esc(ai.summary)}</p>
    ${ai.next_steps.length ? `
    <h3>Recommended next steps</h3>
    <ol class="steps">${ai.next_steps.map(s => `<li>${esc(s)}</li>`).join('')}</ol>` : ''}
    ${ai.generated ? '<p class="note">Written by the AI model from the findings below. Check it before acting on it.</p>' : ''}`;

export const renderReport = (report) => {
  const s = report.summary;
  const partial = report.status === 'PARTIAL';

  const sections = [
    ['Summary', summarySection(report.ai)],
    ['Findings', report.issues.length ? findingsTable(report.issues, 'F') : '<p class="muted">No issues to fix.</p>'],
    report.unreviewed.length && ['Not reviewed', `
    <p class="lead">The triage model gave no answer for these, so they are listed as the scanner reported them.</p>
    ${findingsTable(report.unreviewed, 'U')}`],
    ['Pentest results', pentestSection(report.pentest)],
    ['Filtered as false positives', filteredSection(report.filtered)],
    ['Method', `
    <dl class="explain method">
      ${report.stages.map(st => `<dt>${esc(st.name)}</dt><dd>${esc(st.note)}</dd>`).join('')}
    </dl>`]
  ].filter(Boolean);

  return `<!doctype html>
<html lang="en" data-theme="light">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ScanPilot security report ${esc(report.job_id)}</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500&family=IBM+Plex+Sans:wght@400;500;600&display=swap" rel="stylesheet">
<script>
  // saved choice first, then the system setting. Runs before the page draws, so no flash.
  try {
    document.documentElement.dataset.theme = localStorage.getItem('scanpilot-theme')
      || (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light');
  } catch (e) {}
</script>
<style>
  :root {
    --bg: #ffffff; --surface: #f7f8fa; --ink: #16191d; --muted: #5d6570; --faint: #9aa1ab;
    --rule: #e3e6ea; --strong: #16191d; --accent: #1d3b5c; --hit: #fdf1e3;
    --high: #b42318; --medium: #a15c07; --low: #556070; --pass: #1f6f43;
    --sans: 'IBM Plex Sans', -apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
    --mono: 'IBM Plex Mono', ui-monospace, Consolas, 'Courier New', monospace;
    color-scheme: light;
  }
  /* screen only, so paper is always light */
  @media screen {
    :root[data-theme="dark"] {
      --bg: #0e1114; --surface: #161a1f; --ink: #e4e7eb; --muted: #9aa3ad; --faint: #5f6873;
      --rule: #252a31; --strong: #8a929c; --accent: #9cbde6; --hit: #33281a;
      --high: #f2766b; --medium: #e3a65a; --low: #a3acb8; --pass: #5cc08a;
      color-scheme: dark;
    }
  }
  * { box-sizing: border-box; }
  html { background: var(--bg); }
  body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.6 var(--sans); }

  .toolbar { position: sticky; top: 0; z-index: 1; background: var(--bg); border-bottom: 1px solid var(--rule); }
  .toolbar-inner { max-width: 960px; margin: 0 auto; padding: 10px 24px; display: flex; align-items: center; justify-content: space-between; gap: 12px; }
  .brand { font-weight: 600; font-size: 14px; letter-spacing: 0.01em; display: flex; align-items: center; gap: 8px; }
  .brand::before { content: ''; width: 12px; height: 12px; border-radius: 3px; background: var(--accent); }
  .actions { display: flex; gap: 8px; }
  button { font: 500 13px var(--sans); color: var(--ink); background: var(--bg); border: 1px solid var(--rule); border-radius: 6px; padding: 6px 12px; cursor: pointer; }
  button:hover { background: var(--surface); }
  button:focus-visible { outline: 2px solid var(--accent); outline-offset: 2px; }

  main { max-width: 960px; margin: 0 auto; padding: 48px 24px 120px; }
  .title { display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; padding-bottom: 20px; border-bottom: 2px solid var(--strong); }
  .title > div { min-width: 0; }
  .eyebrow { font-size: 12px; font-weight: 500; letter-spacing: 0.1em; text-transform: uppercase; color: var(--muted); }
  h1 { font-size: 30px; font-weight: 600; margin: 4px 0 0; letter-spacing: -0.015em; line-height: 1.2; }
  .badge { font-size: 13px; font-weight: 500; white-space: nowrap; border: 1px solid var(--rule); border-radius: 999px; padding: 3px 12px 3px 10px; }
  .badge::before { content: ''; display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 7px; background: var(--pass); }
  .badge.partial::before { background: var(--medium); }

  .facts { display: grid; grid-template-columns: auto auto 1fr; gap: 0 40px; margin: 16px 0 32px; }
  .facts dt { font-size: 12px; color: var(--muted); }
  .facts dd { margin: 0; font-size: 14px; overflow-wrap: anywhere; }

  .stats { display: grid; grid-template-columns: repeat(5, 1fr); border: 1px solid var(--rule); border-radius: 8px; background: var(--surface); }
  .stat { padding: 16px 18px 18px; }
  .stat + .stat { border-left: 1px solid var(--rule); }
  .stat b { display: block; font-size: 30px; font-weight: 500; font-variant-numeric: tabular-nums; line-height: 1.2; }
  .stat span { font-size: 13px; color: var(--muted); }
  .stat.high b { color: var(--high); }

  .dist { margin: 18px 0 8px; }
  .bar { display: flex; gap: 2px; height: 8px; border-radius: 4px; overflow: hidden; background: var(--rule); }
  .seg { background: currentColor; }
  .legend { display: flex; gap: 20px; margin-top: 8px; font-size: 13px; color: var(--muted); }
  .legend i { display: inline-block; width: 8px; height: 8px; border-radius: 2px; margin-right: 6px; background: currentColor; }
  .legend span { display: inline-flex; align-items: center; }
  .legend b { color: var(--ink); font-weight: 600; margin-left: 4px; }

  section { padding: 36px 0 4px; }
  h2 { display: flex; align-items: baseline; gap: 12px; font-size: 18px; font-weight: 600; margin: 0 0 14px; padding-bottom: 10px; border-bottom: 1px solid var(--rule); }
  h2 .idx { font: 500 13px var(--mono); color: var(--faint); }
  h3 { font-size: 14px; font-weight: 600; margin: 22px 0 6px; }
  p { margin: 0 0 10px; }
  .summary { font-size: 16px; line-height: 1.65; }
  .lead { color: var(--muted); font-size: 14px; }
  .steps { margin: 0; padding-left: 22px; }
  .steps li { margin-bottom: 5px; padding-left: 4px; }
  .note { font-size: 12px; color: var(--muted); margin-top: 14px; }

  .scroll { overflow-x: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th { text-align: left; font-size: 12px; font-weight: 500; color: var(--muted); padding: 8px 12px 8px 0; border-bottom: 1px solid var(--strong); }
  td { padding: 12px 12px 12px 0; border-bottom: 1px solid var(--rule); vertical-align: top; }
  tbody:last-child tr:last-child td { border-bottom: none; }
  .findings .row td { border-bottom: none; padding-bottom: 4px; }
  .findings .detail td { padding-top: 0; padding-bottom: 22px; }
  .id { color: var(--muted); width: 52px; white-space: nowrap; }

  .explain { margin: 4px 0 10px; display: grid; grid-template-columns: 120px 1fr; gap: 4px 12px; font-size: 14px; }
  .explain dt { color: var(--muted); }
  .explain dd { margin: 0; }
  .mono { font-family: var(--mono); font-size: 13px; }
  .small { font-size: 13px; }
  .muted { color: var(--muted); }

  .pill { display: inline-block; font-size: 12px; font-weight: 600; white-space: nowrap; padding: 1px 8px; border-radius: 4px;
          background: color-mix(in srgb, currentColor 12%, transparent); }
  .sev-high, .result-fail { color: var(--high); }
  .sev-medium, .result-warning { color: var(--medium); }
  .sev-low, .result-error { color: var(--low); }
  .result-pass { color: var(--pass); }
  .status { font-size: 13px; white-space: nowrap; }
  .status.confirmed { color: var(--accent); font-weight: 600; }
  .status.ai { color: var(--accent); }

  .code { font: 12.5px/1.6 var(--mono); background: var(--surface); border: 1px solid var(--rule); border-radius: 6px; margin: 0; padding: 8px 0; overflow-x: auto; }
  .code .line { display: block; padding-right: 12px; min-height: 1.6em; }
  .code .ln { display: inline-block; width: 3.5em; padding-right: 1em; text-align: right; color: var(--faint); user-select: none; }
  .code .hit { background: var(--hit); }
  .code .hit .ln { color: var(--medium); }

  footer { border-top: 1px solid var(--rule); margin-top: 40px; padding-top: 16px; font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; gap: 16px; }

  @media (max-width: 640px) {
    .toolbar-inner { padding: 8px 16px; }
    main { padding: 28px 16px 48px; }
    .title { flex-direction: column; align-items: flex-start; gap: 10px; }
    .facts { grid-template-columns: minmax(0, 1fr); gap: 8px; }
    .stats { grid-template-columns: repeat(2, 1fr); }
    .stat:nth-child(odd) { border-left: none; }
    .stat:nth-child(n+3) { border-top: 1px solid var(--rule); }
    .explain { grid-template-columns: minmax(0, 1fr); }
    footer { flex-direction: column; }
  }

  @page { size: A4; margin: 16mm 14mm; }
  @media print {
    .toolbar { display: none; }
    main { padding: 0; max-width: none; }
    body { font-size: 11.5px; }
    * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
    section { break-inside: auto; }
    h2 { break-after: avoid; }
    tbody, .code, .stats { break-inside: avoid; }
    .scroll { overflow: visible; }
  }
</style>
</head>
<body>
<header class="toolbar">
  <div class="toolbar-inner">
    <span class="brand">ScanPilot</span>
    <div class="actions">
      <button type="button" id="theme">Dark mode</button>
      <button type="button" id="print">Print / Save PDF</button>
    </div>
  </div>
</header>

<main>
  <div class="title">
    <div>
      <div class="eyebrow">Security assessment</div>
      <h1>Security report</h1>
    </div>
    <span class="badge${partial ? ' partial' : ''}">${partial ? 'Partial, a stage failed' : 'Complete'}</span>
  </div>

  <dl class="facts">
    <div><dt>Generated</dt><dd>${formatDate(report.generated_at)}</dd></div>
    <div><dt>Target</dt><dd class="mono">${esc(report.target)}</dd></div>
    <div><dt>Job</dt><dd class="mono">${esc(report.job_id)}</dd></div>
  </dl>

  <div class="stats">
    <div class="stat"><b>${s.real}</b><span>issues to fix</span></div>
    <div class="stat high"><b>${s.high}</b><span>high severity</span></div>
    <div class="stat"><b>${s.confirmed}</b><span>confirmed by pentest</span></div>
    <div class="stat"><b>${s.ai_found || 0}</b><span>found by AI review</span></div>
    <div class="stat"><b>${s.filtered}</b><span>false positives filtered</span></div>
  </div>
${severityBar(s)}
${sections.map(([title, body], i) => `
  <section>
    <h2><span class="idx">${pad(i + 1)}</span>${title}</h2>
    ${body}
  </section>`).join('')}

  <footer>
    <span>Severity comes from the scanner. Real or false positive labels come from an AI model and can be wrong.</span>
    <span class="mono">ScanPilot &middot; ${esc(report.job_id)}</span>
  </footer>
</main>

<script>
  const root = document.documentElement;
  const themeButton = document.getElementById('theme');
  const showTheme = () => { themeButton.textContent = root.dataset.theme === 'dark' ? 'Light mode' : 'Dark mode'; };

  themeButton.addEventListener('click', () => {
    root.dataset.theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    try { localStorage.setItem('scanpilot-theme', root.dataset.theme); } catch (e) {}
    showTheme();
  });
  document.getElementById('print').addEventListener('click', () => window.print());
  showTheme();
</script>
</body>
</html>
`;
};
