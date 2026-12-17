/* Demo page wiring for flowaudit. */
(function () {
  'use strict';
  var A = window.FLOWAUDIT;
  var SAMPLES = window.FLOWAUDIT_SAMPLES;
  var RULES = window.FLOWAUDIT_RULES;
  var $ = function (id) { return document.getElementById(id); };
  var source = $('source'), preset = $('preset'), severity = $('severity'), failon = $('failon');
  var SEV_RANK = { error: 0, warning: 1, info: 2 };

  $('ver').textContent = A.VERSION;

  SAMPLES.presets.forEach(function (p) {
    var o = document.createElement('option');
    o.value = p.id;
    o.textContent = p.name;
    preset.appendChild(o);
  });
  var custom = document.createElement('option');
  custom.value = 'custom';
  custom.textContent = 'Your own workflow';
  preset.appendChild(custom);

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }

  function visible(f) {
    var s = severity.value;
    if (s === 'all') return true;
    if (s === 'info') return f.severity === 'info';
    return SEV_RANK[f.severity] <= SEV_RANK[s];
  }

  var lastResult = null;

  function run() {
    var text = source.value;
    var errBox = $('error');
    errBox.hidden = true;
    var file;
    try {
      file = A.auditText(text, 'workflow.yml', null);
    } catch (e) {
      errBox.hidden = false;
      errBox.textContent = 'Cannot audit this workflow: ' + (e && e.message ? e.message : e);
      file = { path: 'workflow.yml', findings: [], suppressed: [], warnings: [] };
    }
    var result = A.buildResult([file], failon.value);
    lastResult = result;
    renderSummary(result);
    renderIssues(file);
    renderSource(text, file);
    renderReport();
  }

  function score(label, value, cls) {
    var d = el('div', 'score ' + (cls || ''));
    d.appendChild(el('span', 'label', label));
    d.appendChild(el('span', 'num', String(value)));
    return d;
  }

  function renderSummary(result) {
    var box = $('summary');
    box.textContent = '';
    var s = result.summary;
    box.appendChild(score('errors', s.error, 'sev-error'));
    box.appendChild(score('warnings', s.warning, 'sev-warning'));
    box.appendChild(score('info', s.info, 'sev-info'));
    box.appendChild(score('suppressed', s.suppressed, ''));
    var g = score('result', result.failed ? 'FAIL' : 'PASS', 'gate ' + (result.failed ? 'fail' : 'pass'));
    g.appendChild(el('span', 'sub', 'fail-on ' + result.fail_on));
    box.appendChild(g);
  }

  function renderIssues(file) {
    var tbody = $('results').querySelector('tbody');
    tbody.textContent = '';
    var shown = file.findings.filter(visible);
    $('issue-count').textContent = shown.length === file.findings.length ?
      '(' + file.findings.length + ')' : '(' + shown.length + ' of ' + file.findings.length + ')';
    if (!shown.length) {
      var tr = el('tr');
      var td = el('td', 'empty', file.findings.length ? 'No issues at this severity.' : 'No issues found.');
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
    }
    shown.forEach(function (f) {
      var tr = el('tr');
      tr.appendChild(el('td', 'sev-' + f.severity, f.severity));
      var r = el('td'); r.appendChild(el('code', '', f.rule)); tr.appendChild(r);
      tr.appendChild(el('td', '', f.category));
      var loc = el('td');
      var b = el('button', 'linebtn', f.line + ':' + f.column);
      b.type = 'button';
      b.setAttribute('aria-label', 'Go to line ' + f.line + ', column ' + f.column);
      b.addEventListener('click', function () { jumpTo(f.line); });
      loc.appendChild(b);
      tr.appendChild(loc);
      var msg = el('td');
      msg.appendChild(el('div', '', f.message));
      msg.appendChild(el('div', 'fix', 'Fix: ' + f.fix));
      tr.appendChild(msg);
      tbody.appendChild(tr);
    });
    file.suppressed.forEach(function (f) {
      var tr = el('tr', 'suppressed');
      tr.appendChild(el('td', '', f.severity));
      var r = el('td'); r.appendChild(el('code', '', f.rule)); tr.appendChild(r);
      tr.appendChild(el('td', '', f.category));
      tr.appendChild(el('td', '', f.line + ':' + f.column));
      tr.appendChild(el('td', '', 'Suppressed by ' + f.suppressed_by + ': ' + f.message));
      tbody.appendChild(tr);
    });
    file.warnings.forEach(function (w) {
      var tr = el('tr');
      var td = el('td', 'warn', w);
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
    });
  }

  function renderSource(text, file) {
    var box = $('highlight');
    box.textContent = '';
    var lines = text.split('\n');
    var marks = {};
    file.findings.filter(visible).forEach(function (f) {
      var cur = marks[f.line];
      if (cur === undefined || SEV_RANK[f.severity] < SEV_RANK[cur.sev]) {
        marks[f.line] = { sev: f.severity, cols: [] };
      }
    });
    file.findings.filter(visible).forEach(function (f) {
      if (marks[f.line]) marks[f.line].cols.push(f.column);
    });
    lines.forEach(function (line, i) {
      var n = i + 1;
      var row = el('div', 'srcline' + (marks[n] ? ' has ' + marks[n].sev : ''));
      row.id = 'L' + n;
      row.appendChild(el('span', 'ln', String(n)));
      var codeEl = el('span', 'code');
      var cols = marks[n] ? marks[n].cols.slice().sort(function (a, b) { return a - b; }) : [];
      if (cols.length) {
        var first = Math.max(1, cols[0]);
        var chars = Array.from(line);
        codeEl.appendChild(document.createTextNode(chars.slice(0, first - 1).join('')));
        var rest = chars.slice(first - 1);
        var m = el('mark', '', rest.length ? rest.join('') : ' ');
        codeEl.appendChild(m);
      } else {
        codeEl.textContent = line;
      }
      row.appendChild(codeEl);
      var count = file.findings.filter(function (f) { return f.line === n && visible(f); }).length;
      if (count) row.appendChild(el('span', 'badge', count + (count === 1 ? ' issue' : ' issues')));
      box.appendChild(row);
    });
  }

  function jumpTo(line) {
    var row = $('L' + line);
    if (!row) return;
    var box = $('highlight');
    box.scrollTop = row.offsetTop - box.offsetTop - 40;
    var prev = box.querySelector('.srcline.current');
    if (prev) prev.classList.remove('current');
    row.classList.add('current');
    box.scrollIntoView({ block: 'nearest' });
  }

  function renderReport() {
    if (!lastResult) return;
    $('report').textContent = A.render(lastResult, $('format').value);
  }

  function loadPreset() {
    var p = SAMPLES.presets.filter(function (x) { return x.id === preset.value; })[0];
    if (p) source.value = p.yaml;
    run();
  }

  preset.addEventListener('change', loadPreset);
  source.addEventListener('input', function () { preset.value = 'custom'; run(); });
  severity.addEventListener('change', run);
  failon.addEventListener('change', run);
  $('format').addEventListener('change', renderReport);
  $('clear').addEventListener('click', function () { source.value = ''; preset.value = 'custom'; run(); source.focus(); });
  $('file').addEventListener('change', function (ev) {
    var f = ev.target.files && ev.target.files[0];
    if (!f) return;
    var reader = new FileReader();
    reader.onload = function () { source.value = String(reader.result); preset.value = 'custom'; run(); };
    reader.onerror = function () { var e = $('error'); e.hidden = false; e.textContent = 'Could not read that file.'; };
    reader.readAsText(f);
  });
  $('copy').addEventListener('click', function () {
    var text = lastResult ? A.render(lastResult, 'markdown') : '';
    var status = $('copy-status');
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand('copy'); } catch (e) { ok = false; }
      document.body.removeChild(ta);
      status.textContent = ok ? 'Markdown report copied.' : 'Copy failed; select the report and copy it manually.';
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { status.textContent = 'Markdown report copied.'; }, fallback);
    } else fallback();
  });

  var rbody = $('rules').querySelector('tbody');
  RULES.forEach(function (r) {
    var tr = el('tr');
    var id = el('td'); id.appendChild(el('code', '', r.id)); tr.appendChild(id);
    tr.appendChild(el('td', 'sev-' + r.severity, r.severity));
    tr.appendChild(el('td', '', r.category));
    tr.appendChild(el('td', '', r.description));
    rbody.appendChild(tr);
  });
  $('rule-count').textContent = '(' + RULES.length + ')';

  source.value = SAMPLES.presets[0].yaml;
  run();
})();
