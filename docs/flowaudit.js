// flowaudit browser engine: a JavaScript port of the Python package (flowaudit.audit,
// flowaudit.report). Findings and reports are identical to the Python output.
(function (root) {
  'use strict';
  var isNode = (typeof module !== 'undefined' && module.exports);
  var Y = isNode ? require('./yaml.js') : root.FlowauditYaml;
  var RULES_LIST = isNode ? require('./rules.js') : root.FLOWAUDIT_RULES;

  var VERSION = '0.1.0';
  var REPO = 'https://github.com/shaikbasha1437/flowaudit';
  var SEV_ORDER = { error: 0, warning: 1, info: 2 };
  var RULES = {};
  RULES_LIST.forEach(function (r) { RULES[r.id] = r; });

  function WorkflowError(msg) { this.message = msg; this.name = 'WorkflowError'; }
  WorkflowError.prototype = Object.create(Error.prototype);

  // ---- source helpers --------------------------------------------------------------------------
  function Source(text) {
    text = text.replace(/^\ufeff/, '');
    this.text = text;
    this.lines = text.split('\n');
    var starts = [0];
    for (var i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
    this.starts = starts;
  }
  Source.prototype.lineOf = function (index) {
    var lo = 0, hi = this.starts.length - 1;
    while (lo < hi) {
      var mid = Math.floor((lo + hi + 1) / 2);
      if (this.starts[mid] <= index) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };

  var UNTRUSTED = [
    'github\\.event\\.issue\\.title',
    'github\\.event\\.issue\\.body',
    'github\\.event\\.pull_request\\.title',
    'github\\.event\\.pull_request\\.body',
    'github\\.event\\.pull_request\\.head\\.ref',
    'github\\.event\\.pull_request\\.head\\.label',
    'github\\.event\\.comment\\.body',
    'github\\.event\\.review\\.body',
    'github\\.event\\.review_comment\\.body',
    'github\\.event\\.commits(?:\\[.*?\\]|\\.\\*)\\.message',
    'github\\.event\\.head_commit\\.message',
    'github\\.event\\.head_commit\\.author\\.(?:email|name)',
    'github\\.event\\.discussion\\.title',
    'github\\.event\\.discussion\\.body',
    'github\\.head_ref',
    'github\\.event\\.pages(?:\\[.*?\\]|\\.\\*)\\.page_name'
  ];
  var UNTRUSTED_RE = new RegExp('(?<![\\w.])(?:' + UNTRUSTED.join('|') + ')(?![\\w])', 'i');

  function untrustedIn(expr) {
    var m = UNTRUSTED_RE.exec(expr);
    return m ? m[0] : null;
  }

  // ---- comments and suppression ----------------------------------------------------------------
  var IGNORE_RE = /^flowaudit-ignore(-next-line)?\s*(?::\s*(.*?))?\s*$/;

  function scanComments(src) {
    var out = [];
    var lines = src.lines;
    var blockIndent = null;
    var i = 0;
    while (i < lines.length) {
      var raw = lines[i].replace(/\r$/, '');
      var stripped = raw.trim();
      var indent = raw.length - raw.replace(/^ +/, '').length;
      if (blockIndent !== null) {
        if (stripped === '' || indent >= blockIndent) { i++; continue; }
        blockIndent = null;
      }
      var quote = null;
      var j = 0;
      var found = -1;
      while (j < raw.length) {
        var ch = raw[j];
        if (quote === '"') {
          if (ch === '\\') { j += 2; continue; }
          if (ch === '"') quote = null;
        } else if (quote === "'") {
          if (ch === "'" && j + 1 < raw.length && raw[j + 1] === "'") { j += 2; continue; }
          if (ch === "'") quote = null;
        } else {
          if ((ch === "'" || ch === '"') && (j === 0 || ' \t:,[{-'.indexOf(raw[j - 1]) >= 0)) {
            quote = ch;
          } else if (ch === '#' && (j === 0 || raw[j - 1] === ' ' || raw[j - 1] === '\t')) {
            found = j;
            break;
          }
        }
        j++;
      }
      if (found >= 0) out.push([i + 1, raw.slice(found + 1).trim()]);
      var code = found >= 0 ? raw.slice(0, found) : raw;
      if (/(?:^|\s)[|>][+-]?[0-9]?[+-]?\s*$/.test(code) && quote === null) {
        blockIndent = indent + 1;
      }
      i++;
    }
    return out;
  }

  function parseSuppressions(src) {
    var directives = [];
    var warnings = [];
    scanComments(src).forEach(function (c) {
      var line = c[0], comment = c[1];
      var m = IGNORE_RE.exec(comment);
      if (!m) return;
      var rules = null;
      if (m[2] !== undefined && m[2].trim()) {
        rules = {};
        m[2].trim().split(/[,\s]+/).forEach(function (part) {
          if (!part) return;
          if (!RULES[part]) warnings.push("line " + line + ": unknown rule '" + part + "' in suppression comment");
          rules[part] = true;
        });
      }
      directives.push({ line: line, next: !!m[1], rules: rules });
    });
    return [directives, warnings];
  }

  // ---- workflow helpers ------------------------------------------------------------------------
  var PR_TRIGGERS = ['pull_request', 'pull_request_target', 'issue_comment'];
  var UNTRUSTED_TRIGGERS = ['pull_request', 'pull_request_target', 'issue_comment', 'pull_request_review', 'pull_request_review_comment'];
  var WRITE_SCOPES = ['contents', 'packages', 'id-token', 'security-events'];
  var SHA40 = /^[0-9a-fA-F]{40}$/;
  var SECRET_KEY = /(?:password|passwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key)/i;
  var TOKEN_VALUE = [
    /\bgh[pousr]_[A-Za-z0-9]{20,}/,
    /\bgithub_pat_[A-Za-z0-9_]{20,}/,
    /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/,
    /\bxox[abposr]-[0-9A-Za-z-]{10,}/,
    /\bsk-[A-Za-z0-9_-]{20,}/,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----/
  ];
  var PLACEHOLDER = /^(?:example|placeholder|changeme|dummy|none|null|redacted|xxx+|\*+|<[^>]*>|\$\{\{.*)$/i;

  function isStr(n) { return n !== null && n !== undefined && n.kind === 'scalar' && typeof n.value === 'string'; }

  function triggers(root) {
    var on = root.get('on');
    var entry = root.entry('on');
    var key = entry ? entry[0] : null;
    if (on === null || on === undefined) return [[], key];
    if (on.kind === 'scalar') return [[String(on.value)], key];
    if (on.kind === 'seq') return [on.items.filter(function (i) { return i.kind === 'scalar'; }).map(function (i) { return String(i.value); }), key];
    if (on.kind === 'map') return [on.pairs.filter(function (p) { return p[0].kind === 'scalar'; }).map(function (p) { return String(p[0].value); }), key];
    return [[], key];
  }

  function isTrue(n) {
    if (!n) return false;
    if (n.kind === 'scalar') {
      if (n.value === true) return true;
      if (typeof n.value === 'string' && (n.style === "'" || n.style === '"') && n.value.toLowerCase() === 'true') return true;
    }
    return false;
  }
  function isFalse(n) {
    if (!n) return false;
    if (n.kind === 'scalar') {
      if (n.value === false) return true;
      if (typeof n.value === 'string' && (n.style === "'" || n.style === '"') && n.value.toLowerCase() === 'false') return true;
    }
    return false;
  }
  function scalarStr(n) { return isStr(n) ? n.value : null; }
  function sortedUnique(arr) { var s = {}; arr.forEach(function (x) { s[x] = true; }); return Object.keys(s).sort(); }
  function intersect(a, b) { return a.filter(function (x) { return b.indexOf(x) >= 0; }); }

  function pyRepr(s) {
    // Python repr() for a string, as used in error messages
    var q = (s.indexOf("'") >= 0 && s.indexOf('"') < 0) ? '"' : "'";
    var out = '';
    for (var i = 0; i < s.length; i++) {
      var c = s[i];
      if (c === '\\') out += '\\\\';
      else if (c === q) out += '\\' + c;
      else if (c === '\n') out += '\\n';
      else if (c === '\r') out += '\\r';
      else if (c === '\t') out += '\\t';
      else out += c;
    }
    return q + out + q;
  }

  // ---- auditor ---------------------------------------------------------------------------------
  function Auditor(text, path, disabled) {
    this.src = new Source(text);
    this.path = path;
    this.disabled = disabled || {};
    this.findings = [];
    try {
      this.root = Y.parseWorkflow(text, path);
    } catch (e) {
      if (e instanceof Y.WorkflowError) { var w = new WorkflowError(e.message); throw w; }
      throw e;
    }
  }

  Auditor.prototype.add = function (rule, line, message, column) {
    var r = RULES[rule];
    this.findings.push({
      rule: rule, severity: r.severity, category: r.category, line: line,
      column: column === undefined ? 1 : column, message: message, fix: r.fix
    });
  };

  Auditor.prototype.offset = function (node) {
    var base = node.line - 1 < this.src.starts.length ? this.src.starts[node.line - 1] : 0;
    return base + node.column - 1;
  };

  Auditor.prototype.scalarRegionEnd = function (node) {
    var text = this.src.text;
    var start = this.offset(node);
    var lines = this.src.lines;
    var li = node.line - 1;
    var first = li < lines.length ? lines[li] : '';
    var rest = text.slice(start);
    var s = rest.replace(/^ +/, '');
    var keyIndent = first.length - first.replace(/^ +/, '').length;
    if (s[0] === '|' || s[0] === '>') {
      var idx = li + 1, endLine = li;
      while (idx < lines.length) {
        var ln = lines[idx];
        if (ln.trim() === '') { idx++; continue; }
        var ind = ln.length - ln.replace(/^ +/, '').length;
        if (ind <= keyIndent) break;
        endLine = idx;
        idx++;
      }
      if (endLine + 1 < this.src.starts.length) return this.src.starts[endLine + 1];
      return text.length;
    }
    if (s[0] === "'" || s[0] === '"') {
      var q = s[0];
      var i = rest.length - s.length + 1;
      while (i < rest.length) {
        var c = rest[i];
        if (q === '"' && c === '\\') { i += 2; continue; }
        if (c === q) {
          if (q === "'" && i + 1 < rest.length && rest[i + 1] === "'") { i += 2; continue; }
          return start + i + 1;
        }
        i++;
      }
      return text.length;
    }
    var idx2 = li + 1, endLine2 = li;
    while (idx2 < lines.length) {
      var ln2 = lines[idx2];
      if (ln2.trim() === '') { idx2++; continue; }
      var ind2 = ln2.length - ln2.replace(/^ +/, '').length;
      if (ind2 <= keyIndent || ln2.replace(/^ +/, '')[0] === '#') break;
      if (/^\s*-\s/.test(ln2) || /^\s*[^\s:]+:(\s|$)/.test(ln2)) break;
      endLine2 = idx2;
      idx2++;
    }
    var nl = text.indexOf('\n', this.src.starts[endLine2]);
    return nl < 0 ? text.length : nl;
  };

  Auditor.prototype.exprSpans = function (node) {
    var text = this.src.text;
    var start = this.offset(node);
    var end = this.scalarRegionEnd(node);
    var re = /\$\{\{([\s\S]*?)\}\}/g;
    re.lastIndex = start;
    var out = [];
    var m;
    while ((m = re.exec(text)) !== null) {
      if (m.index >= end) break;
      if (m.index + m[0].length > end) break;
      out.push([this.src.lineOf(m.index), m[1], m.index]);
      if (m[0].length === 0) re.lastIndex++;
    }
    return out;
  };

  Auditor.prototype.run = function () {
    var root = this.root;
    var t = triggers(root);
    this.trig = t[0];
    this.onKey = t[1];
    var jobs = root.get('jobs');
    var jobsMap;
    if (jobs === null || jobs === undefined || jobs.kind === 'null') jobsMap = [];
    else if (jobs.kind !== 'map') throw new WorkflowError(this.path + ": 'jobs' must be a mapping");
    else jobsMap = jobs.pairs;

    this.checkPermissionsTop(root, jobsMap);
    this.checkConcurrency(root);
    this.checkWorkflowRun(root, jobsMap);
    this.checkSecretsEverywhere(root);
    this.checkSecretMap(root.get('env'));

    var self = this;
    jobsMap.forEach(function (pair) {
      if (pair[1].kind !== 'map') return;
      self.checkJob(pair[0], pair[1]);
    });
    return this.finish();
  };

  function cmpStr(a, b) { return a < b ? -1 : a > b ? 1 : 0; }

  Auditor.prototype.finish = function () {
    var ps = parseSuppressions(this.src);
    var directives = ps[0], warnings = ps[1];
    var active = [], suppressed = [];
    var seen = {};
    var self = this;
    this.findings.forEach(function (f) {
      var key = f.rule + '\u0000' + f.line + '\u0000' + f.message;
      if (seen[key]) return;
      seen[key] = true;
      if (self.disabled[f.rule]) {
        var g0 = Object.assign({}, f); g0.suppressed_by = '--ignore'; suppressed.push(g0); return;
      }
      var by = suppressedBy(f, directives);
      if (by) { var g = Object.assign({}, f); g.suppressed_by = by; suppressed.push(g); }
      else active.push(f);
    });
    function order(a, b) {
      return (a.line - b.line) || (SEV_ORDER[a.severity] - SEV_ORDER[b.severity]) || cmpStr(a.rule, b.rule) ||
        (a.column - b.column) || cmpStr(a.message, b.message);
    }
    active.sort(order);
    suppressed.sort(order);
    return { path: this.path, findings: active, suppressed: suppressed, warnings: warnings };
  };

  function suppressedBy(f, directives) {
    for (var i = 0; i < directives.length; i++) {
      var d = directives[i];
      var target = d.next ? d.line + 1 : d.line;
      if (target === f.line && (d.rules === null || d.rules[f.rule])) {
        return d.next ? 'ignore-next-line comment' : 'ignore comment';
      }
    }
    return null;
  }

  Auditor.prototype.permWriteAll = function (node, where) {
    if (node.kind === 'scalar' && node.value === 'write-all') {
      this.add('permissions-write-all', node.line, 'permissions: write-all ' + where + '.', node.column);
      return true;
    }
    return false;
  };

  Auditor.prototype.broadWrites = function (node) {
    var out = [];
    if (node.kind === 'map') {
      node.pairs.forEach(function (p) {
        var k = p[0], v = p[1];
        if (k.kind === 'scalar' && WRITE_SCOPES.indexOf(k.value) >= 0 && v.kind === 'scalar' && v.value === 'write') out.push([String(k.value), k]);
      });
    }
    return out;
  };

  Auditor.prototype.checkPermissionsTop = function (root, jobsMap) {
    var top = root.get('permissions');
    var self = this;
    if (top !== null && top !== undefined) {
      if (!this.permWriteAll(top, 'on the workflow')) {
        this.broadWrites(top).forEach(function (sw) {
          self.add('permissions-broad-write', sw[1].line, 'permissions: ' + sw[0] + ': write applies to every job in the workflow.', sw[1].column);
        });
      }
      return;
    }
    var missing = [];
    jobsMap.forEach(function (pair) {
      if (pair[1].kind === 'map' && pair[1].has('permissions')) return;
      missing.push(pair[0]);
    });
    if (!jobsMap.length) {
      var entry = root.entry('jobs');
      var line = entry ? entry[0].line : 1;
      this.add('permissions-missing', line, 'The workflow does not declare permissions:.');
      return;
    }
    missing.forEach(function (jkey) {
      self.add('permissions-missing', jkey.line, "Job '" + jkey.value + "' has no permissions: and the workflow has no top-level permissions:.", jkey.column);
    });
  };

  Auditor.prototype.checkConcurrency = function (root) {
    if (this.trig.indexOf('pull_request') < 0) return;
    var conc = root.get('concurrency');
    var ok = false;
    if (conc && conc.kind === 'map') ok = isTrue(conc.get('cancel-in-progress'));
    if (ok) return;
    var entry = root.entry('concurrency') || root.entry('on');
    var line = entry ? entry[0].line : 1;
    var msg = (conc === null || conc === undefined)
      ? 'pull_request workflow has no concurrency: group, so superseded runs are not cancelled.'
      : 'concurrency: is set but cancel-in-progress: true is not, so superseded runs are not cancelled.';
    this.add('missing-concurrency', line, msg);
  };

  Auditor.prototype.checkWorkflowRun = function (root, jobsMap) {
    if (this.trig.indexOf('workflow_run') < 0) return;
    var guarded = false;
    var downloads = [];
    var guardRe = /workflow_run\.(?:conclusion|head_branch|head_repository)/;
    jobsMap.forEach(function (pair) {
      var job = pair[1];
      if (job.kind !== 'map') return;
      var cond = scalarStr(job.get('if'));
      if (cond && guardRe.test(cond)) guarded = true;
      var steps = job.get('steps');
      if (steps && steps.kind === 'seq') {
        steps.items.forEach(function (st) {
          if (st.kind !== 'map') return;
          var sc = scalarStr(st.get('if'));
          if (sc && guardRe.test(sc)) guarded = true;
          var uses = scalarStr(st.get('uses'));
          if (uses && /^actions\/download-artifact(?:@|$)/.test(uses.trim())) downloads.push(st.entry('uses')[0]);
        });
      }
    });
    var entry = root.entry('on');
    var line = entry ? entry[0].line : 1;
    if (!guarded) this.add('workflow-run-unguarded', line, 'workflow_run trigger has no if: guard on workflow_run.conclusion or head_branch.');
    var self = this;
    downloads.forEach(function (k) {
      self.add('workflow-run-artifact', k.line, 'workflow_run workflow downloads artifacts with actions/download-artifact.', k.column);
    });
  };

  function walk(n, out) {
    out.push(n);
    n.items.forEach(function (i) { walk(i, out); });
    n.pairs.forEach(function (p) { walk(p[0], out); walk(p[1], out); });
    return out;
  }

  Auditor.prototype.checkSecretsEverywhere = function (root) {
    var self = this;
    walk(root, []).forEach(function (node) {
      if (node.kind === 'scalar' && typeof node.value === 'string' && node.value.indexOf('${{') >= 0) {
        self.exprSpans(node).forEach(function (sp) {
          if (/toJSON\(\s*secrets\s*\)/i.test(sp[1])) {
            self.add('secrets-tojson', sp[0], 'toJSON(secrets) exposes every secret in one value.');
          }
        });
      }
    });
  };

  Auditor.prototype.checkJob = function (jkey, job) {
    var jname = String(jkey.value);
    var reusable = job.has('uses');
    var perms = job.get('permissions');
    var self = this;
    if (perms !== null && perms !== undefined) {
      if (!this.permWriteAll(perms, "on job '" + jname + "'")) {
        var bad = intersect(this.trig, UNTRUSTED_TRIGGERS);
        if (bad.length) {
          this.broadWrites(perms).forEach(function (sw) {
            self.add('permissions-broad-write', sw[1].line, "Job '" + jname + "' has " + sw[0] + ': write and the workflow runs on ' + sortedUnique(bad).join(', ') + '.', sw[1].column);
          });
        }
      }
    }
    if (reusable) {
      var sec = job.get('secrets');
      if (sec && sec.kind === 'scalar' && sec.value === 'inherit') {
        var k = job.entry('secrets')[0];
        this.add('secrets-inherit', k.line, "Job '" + jname + "' passes secrets: inherit to a reusable workflow.", k.column);
      }
      var ue = job.entry('uses');
      this.checkUses(job, ue[1], ue[0]);
    } else {
      if (!job.has('timeout-minutes')) this.add('missing-timeout', jkey.line, "Job '" + jname + "' has no timeout-minutes.", jkey.column);
    }
    if (isTrue(job.get('continue-on-error'))) {
      var kc = job.entry('continue-on-error')[0];
      this.add('continue-on-error', kc.line, "Job '" + jname + "' has continue-on-error: true.", kc.column);
    }
    this.checkIf(job);
    this.checkRunner(jkey, job);
    this.checkImages(job);
    this.checkSecretMap(job.get('env'));
    var steps = job.get('steps');
    if (!steps || steps.kind !== 'seq') return;
    steps.items.forEach(function (st, idx) {
      if (st.kind === 'map') self.checkStep(jname, idx, st);
    });
  };

  Auditor.prototype.checkRunner = function (jkey, job) {
    var bad = sortedUnique(intersect(this.trig, PR_TRIGGERS));
    if (!bad.length) return;
    var ro = job.get('runs-on');
    if (ro === null || ro === undefined) return;
    var labels = [];
    var target = ro;
    if (ro.kind === 'map') {
      var labelsNode = ro.get('labels');
      if (labelsNode !== null && labelsNode !== undefined) target = labelsNode;
      else {
        var group = ro.get('group');
        if (group !== null && group !== undefined) {
          var kg = ro.entry('group')[0];
          this.add('self-hosted-untrusted-trigger', kg.line, "Job '" + jkey.value + "' runs on a runner group and the workflow is triggered by " + bad.join(', ') + '.', kg.column);
        }
        return;
      }
    }
    if (target.kind === 'scalar') labels = [String(target.value)];
    else if (target.kind === 'seq') labels = target.items.filter(function (i) { return i.kind === 'scalar'; }).map(function (i) { return String(i.value); });
    if (labels.some(function (lb) { return lb.trim().toLowerCase() === 'self-hosted'; })) {
      var k = job.entry('runs-on')[0];
      this.add('self-hosted-untrusted-trigger', k.line, "Job '" + jkey.value + "' uses a self-hosted runner and the workflow is triggered by " + bad.join(', ') + '.', k.column);
    }
  };

  Auditor.prototype.imageFloating = function (image) {
    var img = image.trim();
    if (img.indexOf('${{') >= 0) return false;
    if (img.indexOf('@sha256:') >= 0) return false;
    var slash = img.lastIndexOf('/');
    var colon = img.lastIndexOf(':');
    if (colon > slash) {
      var tag = img.slice(colon + 1);
      return tag === 'latest' || tag === '';
    }
    return true;
  };

  Auditor.prototype.checkImages = function (job) {
    var cont = job.get('container');
    if (cont !== null && cont !== undefined) {
      var imgNode = cont.kind === 'scalar' ? cont : cont.get('image');
      var img = scalarStr(imgNode);
      if (img !== null && imgNode && this.imageFloating(img)) {
        this.add('unpinned-image', imgNode.line, "Container image '" + img + "' is not pinned to a version or digest.", imgNode.column);
      }
      if (cont.kind === 'map') this.checkSecretMap(cont.get('env'));
    }
    var services = job.get('services');
    if (services && services.kind === 'map') {
      var self = this;
      services.pairs.forEach(function (p) {
        var svc = p[1];
        if (svc.kind === 'scalar') {
          if (self.imageFloating(String(svc.value))) self.add('unpinned-image', svc.line, "Service image '" + svc.value + "' is not pinned to a version or digest.", svc.column);
        } else if (svc.kind === 'map') {
          var in_ = svc.get('image');
          var im = scalarStr(in_);
          if (im !== null && in_ && self.imageFloating(im)) self.add('unpinned-image', in_.line, "Service image '" + im + "' is not pinned to a version or digest.", in_.column);
        }
      });
    }
  };

  Auditor.prototype.checkIf = function (node) {
    var entry = node.entry('if');
    if (!entry) return;
    var v = entry[1];
    if (v.kind !== 'scalar' || typeof v.value !== 'string') return;
    var text = v.value.trim();
    var reason = null;
    if ((v.style === "'" || v.style === '"') && text.indexOf('${{') < 0) {
      if (text.toLowerCase() === 'false' || text.toLowerCase() === 'true') {
        reason = 'if: "' + text + '" is a string, and any non-empty string is true.';
      }
    }
    if (reason === null && (text[0] === "'" || text[0] === '"') && text.indexOf('${{') >= 0) {
      reason = 'if: wraps the ${{ }} expression in extra quotes, so it is a non-empty string and always true.';
    }
    if (reason === null) {
      var m = /^\$\{\{\s*(['"])([\s\S]*?)\1\s*\}\}$/.exec(text);
      if (m) reason = 'if: ${{ }} contains only a quoted string literal, which is always true.';
    }
    if (reason) this.add('if-condition-trap', v.line, reason, v.column);
  };

  Auditor.prototype.checkStep = function (jname, idx, st) {
    var label = scalarStr(st.get('name')) || ('step ' + (idx + 1));
    this.checkIf(st);
    if (isTrue(st.get('continue-on-error'))) {
      var k = st.entry('continue-on-error')[0];
      this.add('continue-on-error', k.line, "'" + label + "' in job '" + jname + "' has continue-on-error: true.", k.column);
    }
    var usesEntry = st.entry('uses');
    if (usesEntry) {
      this.checkUses(st, usesEntry[1], usesEntry[0]);
      var uses = scalarStr(usesEntry[1]) || '';
      if (/^actions\/checkout(?:@|$)/.test(uses.trim())) this.checkCheckout(st);
    }
    this.checkSecretMap(st.get('env'));
    this.checkSecretMap(st.get('with'));
    var run = st.get('run');
    if (run && run.kind === 'scalar' && typeof run.value === 'string') this.checkRun(run, label);
  };

  Auditor.prototype.checkCheckout = function (st) {
    var with_ = st.get('with');
    var pc = with_ ? with_.get('persist-credentials') : null;
    if (!isFalse(pc)) {
      var k = st.entry('uses')[0];
      this.add('checkout-persist-credentials', k.line, 'actions/checkout does not set persist-credentials: false.', k.column);
    }
    if (this.trig.indexOf('pull_request_target') >= 0 && with_) {
      var ref = with_.get('ref');
      var repo = with_.get('repository');
      var refS = scalarStr(ref) || '';
      var repoS = scalarStr(repo) || '';
      var pat = /pull_request\.head\.(?:sha|ref)|github\.head_ref|pull_request\.head\.repo/;
      var refHit = pat.test(refS);
      if (refHit || /pull_request\.head\.repo\.full_name/.test(repoS)) {
        var node = (refHit && ref) ? ref : repo;
        this.add('pull-request-target-checkout', node.line, 'pull_request_target workflow checks out the pull request head' + (refS ? ' (ref: ' + refS.trim() + ').' : '.'), node.column);
      }
    }
  };

  Auditor.prototype.checkUses = function (owner, val, key) {
    var uses = scalarStr(val);
    if (uses === null) return;
    var u = uses.trim();
    var line = val.line;
    if (u.indexOf('./') === 0 || u.indexOf('../') === 0) return;
    if (u.indexOf('${{') >= 0) return;
    if (u.indexOf('docker://') === 0) {
      var img = u.slice('docker://'.length);
      if (this.imageFloating(img)) this.add('unpinned-docker-action', line, "docker:// action '" + u + "' is not pinned to a digest or fixed tag.", val.column);
      return;
    }
    var ref, name;
    var at = u.lastIndexOf('@');
    if (at < 0) { ref = ''; name = u; }
    else { name = u.slice(0, at); ref = u.slice(at + 1); }
    if (SHA40.test(ref)) return;
    var ownerName = name.split('/')[0].toLowerCase();
    var shown = ref ? ref : '(no ref)';
    if ((ownerName === 'actions' || ownerName === 'github') && name.indexOf('/') >= 0) {
      this.add('unpinned-first-party-action', line, "'" + u + "' is pinned to " + shown + ', a mutable tag or branch.', val.column);
    } else {
      this.add('unpinned-action', line, "'" + u + "' is pinned to " + shown + ', a mutable tag or branch.', val.column);
    }
  };

  Auditor.prototype.checkSecretMap = function (m) {
    if (!m || m.kind !== 'map') return;
    var self = this;
    m.pairs.forEach(function (p) {
      var k = p[0], v = p[1];
      if (v.kind !== 'scalar' || typeof v.value !== 'string') return;
      var val = v.value;
      if (val.indexOf('${{') >= 0) return;
      if (TOKEN_VALUE.some(function (r) { return r.test(val); })) {
        self.add('hardcoded-secret', v.line, "'" + k.value + "' looks like a hardcoded credential.", v.column);
        return;
      }
      if (k.kind === 'scalar' && typeof k.value === 'string' && SECRET_KEY.test(k.value)) {
        var v2 = val.trim();
        if (v2.length >= 8 && !PLACEHOLDER.test(v2) && v2.indexOf(' ') < 0) {
          self.add('hardcoded-secret', v.line, "'" + k.value + "' has a hardcoded value that looks like a credential.", v.column);
        }
      }
    });
  };

  Auditor.prototype.checkRun = function (run, label) {
    var self = this;
    var spans = this.exprSpans(run);
    spans.forEach(function (sp) {
      var line = sp[0], body = sp[1];
      var bad = untrustedIn(body);
      if (bad) {
        self.add('template-injection', line, 'Untrusted value ' + bad + " is interpolated into the run: script of '" + label + "'.");
        var srcLine = line - 1 < self.src.lines.length ? self.src.lines[line - 1] : '';
        if (/GITHUB_(?:ENV|PATH)\b/.test(srcLine)) {
          self.add('github-env-injection', line, 'Untrusted value ' + bad + ' is written to GITHUB_ENV or GITHUB_PATH in ' + "'" + label + "'.");
        }
      }
      if (/\bsecrets\./i.test(body) && !/toJSON\(\s*secrets/i.test(body)) {
        self.add('secrets-echo', line, 'A secret is interpolated directly into the run: script of ' + "'" + label + "'.");
      }
    });
    var script = String(run.value);
    script.split('\n').forEach(function (sline) {
      var re = /::(set-output|save-state|add-path|set-env)\b/g;
      var m;
      while ((m = re.exec(sline)) !== null) {
        var cmd = m[1];
        var ln = self.findScriptLine(run, sline);
        if (cmd === 'set-env' || cmd === 'add-path') self.add('deprecated-env-command', ln, 'Disabled workflow command ::' + cmd + " is used in '" + label + "'.");
        else self.add('deprecated-workflow-command', ln, 'Deprecated workflow command ::' + cmd + " is used in '" + label + "'.");
      }
      if (/\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:\/\S+\/)?(?:ba|z|da)?sh\b/.test(sline)) {
        var ln2 = self.findScriptLine(run, sline);
        self.add('remote-script-pipe', ln2, "A remote script is piped into a shell in '" + label + "'.");
      }
    });
  };

  Auditor.prototype.findScriptLine = function (run, sline) {
    var needle = sline.trim();
    var start = this.offset(run);
    var end = this.scalarRegionEnd(run);
    var region = this.src.text.slice(start, end);
    var pos = needle ? region.indexOf(needle) : -1;
    if (pos < 0) return run.line;
    return this.src.lineOf(start + pos);
  };

  function auditText(text, path, disabled) {
    path = path === undefined ? 'workflow.yml' : path;
    var dis = {};
    if (disabled) {
      if (Array.isArray(disabled)) disabled.forEach(function (d) { dis[d] = true; });
      else Object.keys(disabled).forEach(function (d) { dis[d] = true; });
    }
    return new Auditor(text, path, dis).run();
  }

  // ---- reports ---------------------------------------------------------------------------------
  function summarize(files) {
    var counts = { error: 0, warning: 0, info: 0 };
    var suppressed = 0;
    files.forEach(function (f) {
      f.findings.forEach(function (x) { counts[x.severity]++; });
      suppressed += f.suppressed.length;
    });
    counts.suppressed = suppressed;
    counts.files = files.length;
    return counts;
  }
  function gateHit(files, failOn) {
    if (failOn === 'none') return false;
    var limit = SEV_ORDER[failOn];
    return files.some(function (f) { return f.findings.some(function (x) { return SEV_ORDER[x.severity] <= limit; }); });
  }
  function buildResult(files, failOn) {
    failOn = failOn || 'error';
    return { tool: 'flowaudit', version: VERSION, fail_on: failOn, failed: gateHit(files, failOn), summary: summarize(files), files: files };
  }
  function plural(n, word) { return n + ' ' + word + (n === 1 ? '' : 's'); }
  function summaryLine(s) {
    return s.error + ' error, ' + s.warning + ' warning, ' + s.info + ' info in ' + plural(s.files, 'file') + ' (' + s.suppressed + ' suppressed)';
  }
  function where(f) { return f.line + ':' + f.column; }
  function ljust(s, w) { while (s.length < w) s += ' '; return s; }
  function rjust(s, w) { while (s.length < w) s = ' ' + s; return s; }

  function renderText(result) {
    var lines = [];
    result.files.forEach(function (f) {
      lines.push(f.path);
      var active = f.findings;
      if (!active.length) lines.push(f.suppressed.length ? '  No unsuppressed issues found.' : '  No issues found.');
      var width = 0;
      active.forEach(function (x) { width = Math.max(width, x.severity.length); });
      active.forEach(function (x) {
        lines.push('  ' + rjust(where(x), 8) + '  ' + ljust(x.severity.toUpperCase(), width) + '  ' + x.rule + '  [' + x.category + ']');
        lines.push('  ' + rjust('', 8) + '  ' + ljust('', width) + '  ' + x.message);
        lines.push('  ' + rjust('', 8) + '  ' + ljust('', width) + '  Fix: ' + x.fix);
      });
      if (f.suppressed.length) {
        lines.push('  Suppressed:');
        f.suppressed.forEach(function (x) {
          lines.push('    ' + where(x) + '  ' + x.severity.toUpperCase() + '  ' + x.rule + '  (' + x.suppressed_by + ')');
        });
      }
      f.warnings.forEach(function (w) { lines.push('  warning: ' + w); });
      lines.push('');
    });
    lines.push('Summary: ' + summaryLine(result.summary));
    lines.push('Result: ' + (result.failed ? 'FAIL' : 'PASS') + ' (fail-on ' + result.fail_on + ')');
    return lines.join('\n') + '\n';
  }

  // Python json.dumps(indent=2, ensure_ascii=False)
  function pyJson(value, indent, level) {
    level = level || 0;
    var pad = '', padIn = '';
    for (var i = 0; i < indent * level; i++) pad += ' ';
    for (var j = 0; j < indent * (level + 1); j++) padIn += ' ';
    if (value === null || value === undefined) return 'null';
    if (typeof value === 'boolean') return value ? 'true' : 'false';
    if (typeof value === 'number') return String(value);
    if (typeof value === 'string') return JSON.stringify(value);
    if (Array.isArray(value)) {
      if (!value.length) return '[]';
      return '[\n' + value.map(function (v) { return padIn + pyJson(v, indent, level + 1); }).join(',\n') + '\n' + pad + ']';
    }
    var keys = Object.keys(value);
    if (!keys.length) return '{}';
    return '{\n' + keys.map(function (k) { return padIn + JSON.stringify(k) + ': ' + pyJson(value[k], indent, level + 1); }).join(',\n') + '\n' + pad + '}';
  }

  function renderJson(result) { return pyJson(result, 2) + '\n'; }

  var BT = String.fromCharCode(96);
  function md(text) { return String(text).split('|').join('\\|').split('\n').join(' '); }
  function code(text) { return BT + md(text).split(BT).join("'") + BT; }

  function renderMarkdown(result) {
    var s = result.summary;
    var verdict = result.failed ? 'fail' : 'pass';
    var lines = [
      '## flowaudit: workflow audit (' + verdict + ')',
      '',
      '**' + s.error + ' error**, ' + s.warning + ' warning, ' + s.info + ' info in ' + plural(s.files, 'file') + ', ' + s.suppressed + ' suppressed.',
      ''
    ];
    result.files.forEach(function (f) {
      lines.push('### ' + code(f.path));
      lines.push('');
      if (f.findings.length) {
        lines.push('| Severity | Rule | Category | Line | Issue | Fix |');
        lines.push('| --- | --- | --- | --- | --- | --- |');
        f.findings.forEach(function (x) {
          lines.push('| ' + x.severity + ' | ' + code(x.rule) + ' | ' + x.category + ' | ' + where(x) + ' | ' + md(x.message) + ' | ' + md(x.fix) + ' |');
        });
      } else {
        lines.push('No unsuppressed issues found.');
      }
      if (f.suppressed.length) { lines.push(''); lines.push('Suppressed: ' + f.suppressed.length); }
      f.warnings.forEach(function (w) { lines.push('- Warning: ' + md(w)); });
      lines.push('');
    });
    lines.push('Gate: ' + verdict + ' (fail-on ' + code(result.fail_on) + ').');
    return lines.join('\n') + '\n';
  }

  var SARIF_LEVEL = { error: 'error', warning: 'warning', info: 'note' };
  function renderSarif(result) {
    var rules = RULES_LIST.map(function (r) {
      return {
        id: r.id,
        shortDescription: { text: r.description },
        helpUri: REPO + '#rules',
        defaultConfiguration: { level: SARIF_LEVEL[r.severity] },
        properties: { severity: r.severity, category: r.category }
      };
    });
    var index = {};
    RULES_LIST.forEach(function (r, i) { index[r.id] = i; });
    var results = [];
    result.files.forEach(function (f) {
      f.findings.forEach(function (x) {
        results.push({
          ruleId: x.rule,
          ruleIndex: index[x.rule],
          level: SARIF_LEVEL[x.severity],
          message: { text: x.message + ' Fix: ' + x.fix },
          locations: [{ physicalLocation: { artifactLocation: { uri: f.path }, region: { startLine: x.line, startColumn: x.column } } }],
          properties: { severity: x.severity, category: x.category }
        });
      });
    });
    var doc = {
      '$schema': 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [{ tool: { driver: { name: 'flowaudit', version: VERSION, informationUri: REPO, rules: rules } }, results: results }]
    };
    return pyJson(doc, 2) + '\n';
  }

  function esc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#x27;');
  }

  function renderHtml(result) {
    var s = result.summary;
    var verdict = result.failed ? 'FAIL' : 'PASS';
    var out = [
      '<!doctype html>', '<html lang="en">', '<head>', '<meta charset="utf-8">',
      '<meta name="viewport" content="width=device-width, initial-scale=1">',
      '<title>flowaudit workflow audit report</title>', '<style>',
      'body{font-family:system-ui,sans-serif;margin:0;color:#1c1f26;background:#fff}',
      'main{max-width:1100px;margin:0 auto;padding:16px}',
      'table{border-collapse:collapse;width:100%;font-size:14px}',
      'th,td{border-bottom:1px solid #d0d4dc;padding:6px 8px;text-align:left;vertical-align:top}',
      'th{background:#f1f3f8}',
      '.error{color:#b00020;font-weight:600}.warning{color:#7a5200;font-weight:600}.info{color:#1a4fa0}',
      '.pass{color:#1a7f37}.fail{color:#b00020}',
      'code{background:#f1f3f8;padding:1px 4px;border-radius:4px}',
      '</style>', '</head>', '<body>', '<main>', '<h1>flowaudit workflow audit report</h1>',
      '<p>' + s.error + ' error, ' + s.warning + ' warning, ' + s.info + ' info in ' + plural(s.files, 'file') +
        ', ' + s.suppressed + ' suppressed. Result: <strong class="' + verdict.toLowerCase() + '">' + verdict + '</strong>' +
        ' (fail-on ' + esc(result.fail_on) + ').</p>'
    ];
    result.files.forEach(function (f) {
      out.push('<h2><code>' + esc(f.path) + '</code></h2>');
      if (f.findings.length) {
        out.push('<table>');
        out.push('<thead><tr><th scope="col">Severity</th><th scope="col">Rule</th><th scope="col">Category</th><th scope="col">Line</th><th scope="col">Issue</th><th scope="col">Suggested fix</th></tr></thead>');
        out.push('<tbody>');
        f.findings.forEach(function (x) {
          out.push('<tr><td class="' + x.severity + '">' + x.severity + '</td><td><code>' + esc(x.rule) + '</code></td>' +
            '<td>' + esc(x.category) + '</td><td>' + where(x) + '</td><td>' + esc(x.message) + '</td>' +
            '<td>' + esc(x.fix) + '</td></tr>');
        });
        out.push('</tbody>', '</table>');
      } else {
        out.push('<p>No unsuppressed issues found.</p>');
      }
      if (f.suppressed.length) out.push('<p>Suppressed: ' + f.suppressed.length + '</p>');
      f.warnings.forEach(function (w) { out.push('<p>Warning: ' + esc(w) + '</p>'); });
    });
    out.push('<p>Generated by <a href="' + REPO + '">flowaudit</a> ' + esc(VERSION) + '.</p>', '</main>', '</body>', '</html>');
    return out.join('\n') + '\n';
  }

  function render(result, fmt) {
    return { text: renderText, json: renderJson, markdown: renderMarkdown, sarif: renderSarif, html: renderHtml }[fmt](result);
  }

  var api = {
    VERSION: VERSION, RULES: RULES_LIST, auditText: auditText, buildResult: buildResult, render: render,
    WorkflowError: WorkflowError, summarize: summarize
  };
  if (isNode) module.exports = api; else root.FLOWAUDIT = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
