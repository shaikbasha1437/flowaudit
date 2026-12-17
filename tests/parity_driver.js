// Runs the browser demo engine (docs/*.js) under Node and prints results as JSON
// (used by tests/test_demo.py to check the browser demo against the Python package).
const fs = require('fs');
const path = require('path');
const A = require(path.join(__dirname, '..', 'docs', 'flowaudit.js'));

const job = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const out = { version: A.VERSION, cases: [] };
for (const c of job.cases) {
  try {
    const file = A.auditText(c.text, c.path, c.disabled === undefined ? null : c.disabled);
    const result = A.buildResult([file], c.failOn || 'error');
    const reports = {};
    for (const f of ['text', 'json', 'markdown', 'sarif', 'html']) reports[f] = A.render(result, f);
    out.cases.push({ file, result, reports });
  } catch (e) {
    out.cases.push({ error: e.name === 'WorkflowError' || (e.constructor && e.constructor.name === 'WorkflowError') ? 'WorkflowError' : 'UNEXPECTED ' + (e.stack || e), message: e.message });
  }
}
process.stdout.write(JSON.stringify(out));
