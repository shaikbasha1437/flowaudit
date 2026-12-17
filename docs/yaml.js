// Line-aware YAML reader for the flowaudit browser demo.
// Uses the vendored js-yaml 4 library (MIT, see vendor/js-yaml.LICENSE) with its JSON schema,
// and rebuilds a tree that matches flowaudit/loader.py in Python: same values, and the same
// 1-based line and column for every node.
(function (root) {
  'use strict';
  var y = (typeof module !== 'undefined' && module.exports) ? require('./vendor/js-yaml.min.js') : root.jsyaml;

  function WorkflowError(msg) { this.message = msg; this.name = 'WorkflowError'; }
  WorkflowError.prototype = Object.create(Error.prototype);

  function Node(kind, line, column, value, style) {
    this.kind = kind; this.line = line; this.column = column;
    this.value = value === undefined ? null : value;
    this.style = style || null;
    this.items = []; this.pairs = []; this.alias = false;
    this.start = 0; this.end = 0;
  }
  Node.prototype.entry = function (key) {
    if (this.kind !== 'map') return null;
    for (var i = 0; i < this.pairs.length; i++) {
      var k = this.pairs[i][0];
      if (k.kind === 'scalar' && typeof k.value === 'string' && k.value === key) return this.pairs[i];
    }
    return null;
  };
  Node.prototype.get = function (key) { var e = this.entry(key); return e ? e[1] : null; };
  Node.prototype.has = function (key) { return this.entry(key) !== null; };
  Node.prototype.keys = function () {
    if (this.kind !== 'map') return [];
    var out = [];
    for (var i = 0; i < this.pairs.length; i++) {
      var k = this.pairs[i][0];
      if (k.kind === 'scalar') out.push(String(k.value));
    }
    return out;
  };

  function clone(n, depth) {
    depth = depth || 0;
    if (depth > 100) throw new WorkflowError('circular alias');
    var c = new Node(n.kind, n.line, n.column, n.value, n.style);
    c.alias = true; c.start = n.start; c.end = n.end;
    c.items = n.items.map(function (i) { return clone(i, depth + 1); });
    c.pairs = n.pairs.map(function (p) { return [clone(p[0], depth + 1), clone(p[1], depth + 1)]; });
    return c;
  }

  // Find the alias name used at a node start position: skip spaces, line breaks, comments and
  // anchors, then expect '*name'. Returns null if this is not an alias.
  function aliasNameAt(text, pos) {
    var i = pos;
    while (i < text.length) {
      var c = text[i];
      if (c === ' ' || c === '\t' || c === '\n' || c === '\r') { i++; continue; }
      break;
    }
    if (text[i] !== '*') return null;
    var j = i + 1;
    while (j < text.length && !/[\s,\[\]{}]/.test(text[j])) j++;
    return text.slice(i + 1, j);
  }

  function buildTree(text) {
    var stack = [];
    var rootNode;
    var anchors = {};
    var lineStarts = [0];
    for (var i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) lineStarts.push(i + 1);
    function lineOf(pos) {
      var lo = 0, hi = lineStarts.length - 1;
      while (lo < hi) { var mid = Math.floor((lo + hi + 1) / 2); if (lineStarts[mid] <= pos) lo = mid; else hi = mid - 1; }
      return lo;
    }
    function styleOf(pos, end) {
      var s = text.slice(pos, end);
      var t = s.replace(/^[ \t\r\n]+/, '');
      // skip anchors and tags
      while (t[0] === '&' || t[0] === '!') { t = t.replace(/^[^ \t\r\n]+/, '').replace(/^[ \t\r\n]+/, ''); }
      if (t[0] === '|') return '|';
      if (t[0] === '>') return '>';
      if (t[0] === "'") return "'";
      if (t[0] === '"') return '"';
      return null;
    }
    var docs = 0;
    y.load(text, {
      schema: y.JSON_SCHEMA,
      listener: function (type, st) {
        if (type === 'open') { stack.push({ pos: st.position, children: [], anchor: null }); return; }
        var fr = stack.pop();
        // js-yaml reports the position just before the node (often on the preceding space or
        // line break); move forward over whitespace so the position is the node's first character,
        // which is what PyYAML reports. Alias nodes keep the raw position for the '*' check.
        var rawPos = fr.pos;
        var sp = fr.pos;
        while (sp < text.length && (text.charCodeAt(sp) === 32 || text.charCodeAt(sp) === 9)) sp++;
        fr.pos = sp;
        var li = lineOf(fr.pos);
        var line = li + 1;
        var column = fr.pos - lineStarts[li] + 1;
        var node;
        if (st.kind === 'scalar') {
          node = new Node(st.result === null ? 'null' : 'scalar', line, column, st.result, styleOf(fr.pos, st.position));
        } else if (st.kind === 'sequence') {
          node = new Node('seq', line, column); node.items = fr.children;
        } else if (st.kind === 'mapping') {
          node = new Node('map', line, column);
          var seen = {};
          for (var k = 0; k + 1 < fr.children.length; k += 2) {
            var key = fr.children[k], val = fr.children[k + 1];
            if (key.kind === 'scalar' || key.kind === 'null') {
              var kk = key.value === null ? 'null' : (typeof key.value) + ':' + String(key.value);
              if (seen[kk]) throw new WorkflowError("duplicated mapping key '" + key.value + "' (line " + key.line + ")");
              seen[kk] = true;
            }
            node.pairs.push([key, val]);
          }
        } else {
          // empty value (null) or alias
          var name = aliasNameAt(text, rawPos);
          if (name !== null) {
            var target = anchors[name];
            if (!target) throw new WorkflowError('unknown alias *' + name + ' (line ' + line + ')');
            node = clone(target);
          } else {
            node = new Node('null', line, column, null, null);
          }
        }
        node.start = fr.pos; node.end = st.position;
        if (st.anchor) anchors[st.anchor] = node;
        if (stack.length === 0) rootNode = node; else stack[stack.length - 1].children.push(node);
      }
    });
    return rootNode;
  }

  function countDocs(text) {
    // js-yaml throws on multiple documents with load(); detect separately for the message.
    return 0;
  }

  var MAX_BYTES = 5 * 1024 * 1024;

  function utf8Length(s) {
    var n = 0;
    for (var i = 0; i < s.length; i++) {
      var c = s.charCodeAt(i);
      if (c < 0x80) n += 1;
      else if (c < 0x800) n += 2;
      else if (c >= 0xd800 && c <= 0xdbff) { n += 4; i++; }
      else n += 3;
    }
    return n;
  }

  function parseWorkflow(text, label) {
    label = label || 'workflow';
    if (utf8Length(text) > MAX_BYTES) throw new WorkflowError(label + ' is larger than ' + (MAX_BYTES / (1024 * 1024)) + ' MB');
    text = text.replace(/^\ufeff/, '');
    var root;
    try {
      root = buildTree(text);
    } catch (e) {
      if (e instanceof WorkflowError) throw e;
      if (e && e.name === 'YAMLException') {
        var where = e.mark ? ' (line ' + (e.mark.line + 1) + ', column ' + (e.mark.column + 1) + ')' : '';
        var problem = e.reason || 'invalid YAML';
        throw new WorkflowError('invalid YAML: ' + problem + where);
      }
      throw e;
    }
    if (root === undefined || root === null || (root.kind === 'null')) throw new WorkflowError(label + ' is empty');
    if (root.kind !== 'map') throw new WorkflowError(label + ' is not a mapping; a workflow is a YAML mapping');
    if (!root.has('jobs')) throw new WorkflowError(label + " has no 'jobs' key; is it a GitHub Actions workflow?");
    return root;
  }

  var api = { parseWorkflow: parseWorkflow, WorkflowError: WorkflowError, Node: Node, buildTree: buildTree };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.FlowauditYaml = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
