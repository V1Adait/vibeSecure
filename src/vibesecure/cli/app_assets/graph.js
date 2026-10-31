// The graph view: a force-directed map of a scan, drawn on a canvas. Names, paths and finding titles come from the scanned
// repository, so they are only ever drawn with fillText or put on the page with textContent, never as HTML.
(function () {
  'use strict';

  var COLORS = {
    Module: '#6b7be0', LLMCall: '#2fb8a0', Package: '#e0589a', Class: '#7cc43f', Prompt: '#f0a030', ModelConfig: '#a284e6',
    Function: '#4aa3e8', Operation: '#9aa4b2', Source: '#35bcd3', RuntimeInput: '#2a9fc0', Credential: '#e5484d', LogSink: '#b9a07a',
    Tool: '#f27f3d', Agent: '#d24ccb', SharedState: '#7388ff', ApprovalGate: '#2ea66f', ControlLoop: '#8c7bd6', Component: '#6f8fb0',
    DeployTarget: '#5b8def', CIWorkflow: '#7d8a99'
  };
  var SEV = { critical: '#c22d3a', high: '#e0642a', medium: '#d09a12', low: '#5b7fb5', info: '#8a8f98' };
  var HUBS = { Package: 1, Agent: 1, Tool: 1, Credential: 1, ApprovalGate: 1, DeployTarget: 1, ControlLoop: 1, SharedState: 1 };
  var d3ready = null;
  // how each kind of link is drawn and what it means, for the legend
  var EDGES = {
    passes_untrusted_to: ['#e0642a', 'untrusted data flows to'], invokes: ['#8fa0c0', 'calls'], guarded_by: ['#2ea66f', 'guarded by a gate'],
    delegates_to: ['#8c5bd6', 'hands work to a tool'], egresses_to: ['#d24ccb', 'sends data out to'], writes_to: ['#1f9fa8', 'writes to'],
    reads_input: ['#35a5c9', 'reads input from'], spawns: ['#b08a4a', 'starts'], imports: ['#a0a8b8', 'imports'], 'in': ['#c3cad8', 'is in the same file']
  };
  // the focused view is laid out in columns, so a missing gate shows as a gap
  var COLUMNS = [
    { title: 'INPUTS', kinds: { Source: 1, RuntimeInput: 1 } },
    { title: 'HANDLERS', kinds: { Function: 1, Class: 1, Module: 1 } },
    { title: 'MODEL CALLS', kinds: { LLMCall: 1, Agent: 1, ControlLoop: 1, Prompt: 1, ModelConfig: 1 } },
    { title: 'TOOLS & SINKS', kinds: { Tool: 1, ApprovalGate: 1, Operation: 1, SharedState: 1, Package: 1, LogSink: 1, Credential: 1, DeployTarget: 1, CIWorkflow: 1 } }
  ];
  function columnOf(type) {
    for (var i = 0; i < COLUMNS.length; i++) if (COLUMNS[i].kinds[type]) return i;
    return 1;
  }

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  function color(type) { return COLORS[type] || '#8a93a3'; }

  function loadD3() {
    if (window.d3) return Promise.resolve();
    if (!d3ready) d3ready = new Promise(function (ok, bad) {
      var s = document.createElement('script');
      s.src = '/d3.bundle.js';
      s.onload = ok; s.onerror = function () { d3ready = null; bad(new Error('d3')); };
      document.head.appendChild(s);
    });
    return d3ready;
  }

  // one soft-glow sprite per colour, drawn scaled: cheap enough for a thousand nodes per frame
  var sprites = {};
  function sprite(c) {
    if (sprites[c]) return sprites[c];
    var s = 64, cv = document.createElement('canvas'); cv.width = cv.height = s;
    var g = cv.getContext('2d');
    var halo = g.createRadialGradient(s / 2, s / 2, 4, s / 2, s / 2, s / 2);
    halo.addColorStop(0, c + '4d'); halo.addColorStop(1, c + '00');
    g.fillStyle = halo; g.beginPath(); g.arc(s / 2, s / 2, s / 2, 0, 6.2832); g.fill();
    var core = g.createRadialGradient(s / 2 - 3, s / 2 - 3, 1, s / 2, s / 2, 11);
    core.addColorStop(0, '#ffffffcc'); core.addColorStop(0.35, c + 'ff'); core.addColorStop(1, c + 'ee');
    g.fillStyle = core; g.beginPath(); g.arc(s / 2, s / 2, 10, 0, 6.2832); g.fill();
    sprites[c] = cv;
    return cv;
  }

  // mount(host, data, opts): draw the map in `host`.
  //   opts.runs / opts.runId / opts.onPick(id): the list of scanned projects; opts.onAsk(text): a question for the chat.
  function mount(host, data, opts) {
    return loadD3().then(function () { return start(host, data, opts); });
  }

  function start(host, data, opts) {
    var d3 = window.d3;
    host.replaceChildren();
    var root = el('div', 'gmap');
    var canvas = el('canvas', 'gcanvas');
    root.appendChild(canvas);
    host.appendChild(root);
    var ctx = canvas.getContext('2d');

    // The focused view (model calls, tools, gates and the untrusted paths to them) is the default when the scan has one. It is laid
    // out in fixed columns, with rows ordered to cut crossings; inputs and library calls are grouped, parallel links merged into one
    // line with a count, and a node's own path can be shown alone. The full graph keeps the force layout.
    var focusMode = opts.focus !== undefined ? opts.focus : (data.totals.focus_nodes || 0) >= 3;
    var fullNodes = data.nodes.map(function (n) { return Object.assign({}, n, { r: Math.min(15, 2.6 + Math.sqrt(n.degree || 0) * 1.05 + (n.findings ? 1.5 : 0)) }); });
    var fullById = {};
    fullNodes.forEach(function (n) { fullById[n.id] = n; });
    var TELLING = { passes_untrusted_to: 1, guarded_by: 1, delegates_to: 1, egresses_to: 1, writes_to: 1, reads_input: 1, invokes: 1, spawns: 1 };

    var nodes = [], links = [], byId = {}, neighbours = {}, sim = null, groupOf = {};
    var view = { path: null, expanded: {} };   // path: the node id whose path is shown alone
    var state = { hidden: {}, labels: true, links: true, onlyFindings: false, hover: null, selected: null, found: null, tf: d3.zoomIdentity, w: 0, h: 0 };
    var COL_GAP = 400, ROW_GAP = 34, TOP_PAD = 215, counts = null, pathNote = null, regroup = null, takeaway = null;
    var RANK = { none: 0, info: 1, low: 2, medium: 3, high: 4, critical: 5 };

    function libraryOf(n) { return n.type === 'Operation' && n.label.indexOf('.') > 0 ? n.label.split('.')[0] : null; }
    function groupKey(n) {
      if (n.type === 'Source' || n.type === 'RuntimeInput') return 'grp:' + n.type;
      var lib = libraryOf(n);
      return lib ? 'grp:' + lib : null;
    }
    function groupLabel(key, members) {
      if (key === 'grp:Source') return 'Untrusted text (' + members.length + ')';
      if (key === 'grp:RuntimeInput') return 'Environment inputs (' + members.length + ')';
      return key.slice(4) + ' calls (' + members.length + ')';
    }

    // the nodes one view draws: the focus set, or one node's path
    function pathSet(id) {
      var out = {}, order = { Source: 0, RuntimeInput: 0, Operation: 1, LLMCall: 1, Tool: 1, ApprovalGate: 1, Function: 2, Class: 3, Module: 4 };
      var incoming = {}, outgoing = {};
      data.edges.forEach(function (e) {
        if (!TELLING[e.type] || !fullById[e.s] || !fullById[e.t]) return;
        (outgoing[e.s] = outgoing[e.s] || []).push(e.t); (incoming[e.t] = incoming[e.t] || []).push(e.s);
      });
      out[id] = fullById[id];
      function walk(map, depth) {
        var frontier = [id];
        for (var d = 0; d < depth; d++) {
          var next = [];
          frontier.forEach(function (x) {
            (map[x] || []).map(function (y) { return fullById[y]; })
              .sort(function (a, b) { return (order[a.type] === undefined ? 5 : order[a.type]) - (order[b.type] === undefined ? 5 : order[b.type]); })
              .slice(0, 4).forEach(function (y) { if (!out[y.id]) { out[y.id] = y; next.push(y.id); } });
          });
          frontier = next;
        }
      }
      walk(incoming, 3); walk(outgoing, 2);
      return Object.keys(out).map(function (k) { return out[k]; });
    }

    // the one route worth looking at first: the sink that untrusted text reaches, worst finding first, then most flows
    function worstRoute() {
      var into = {};
      data.edges.forEach(function (e) {
        if (e.type !== 'passes_untrusted_to' || !fullById[e.t] || !fullById[e.t].focus) return;
        into[e.t] = (into[e.t] || 0) + 1;
      });
      var best = null, bestScore = -1;
      Object.keys(into).forEach(function (id) {
        var n = fullById[id], score = (RANK[n.severity] || 0) * 100 + into[id];
        if (score > bestScore) { best = n; bestScore = score; }
      });
      return best ? { sink: best, flows: into[best.id] } : null;
    }

    function rebuild() {
      if (sim) { sim.stop(); sim = null; }
      var base = !focusMode ? fullNodes : view.path ? pathSet(view.path) : fullNodes.filter(function (n) { return n.focus; });
      var inBase = {};
      base.forEach(function (n) { inBase[n.id] = n; });
      groupOf = {};
      var display = [];
      if (focusMode && !view.path) {
        var buckets = {}, made = {};
        base.forEach(function (n) { var key = groupKey(n); if (key) (buckets[key] = buckets[key] || []).push(n); });
        base.forEach(function (n) {
          var key = groupKey(n);
          var small = key && buckets[key].length < 3 && n.type !== 'Source' && n.type !== 'RuntimeInput';
          if (!key || small || view.expanded[key]) { display.push(n); return; }
          groupOf[n.id] = key;
          if (made[key]) return;
          var ms = buckets[key], worst = '', cnt = 0;
          ms.forEach(function (m) { cnt += m.findings || 0; if ((RANK[m.severity] || 0) > (RANK[worst] || 0)) worst = m.severity; });
          made[key] = Object.assign({}, ms[0], {
            id: key, group: true, members: ms, label: groupLabel(key, ms), findings: cnt, severity: worst, titles: [],
            degree: ms.length * 2, r: Math.min(20, 9 + Math.sqrt(ms.length) * 2.2)
          });
          display.push(made[key]);
        });
      } else display = base.slice();
      nodes = display.map(function (n) { return focusMode && !n.group ? Object.assign(n, { r: Math.min(16, 7 + Math.sqrt(n.degree || 0) * 0.8 + ((RANK[n.severity] || 0) >= 4 ? 4 : n.findings ? 1.5 : 0)) }) : n; });
      byId = {};
      nodes.forEach(function (n) { byId[n.id] = n; });
      if (focusMode) {
        var merged = {};
        data.edges.forEach(function (e) {
          if (!inBase[e.s] || !inBase[e.t] || e.type === 'imports' || (view.path && !TELLING[e.type])) return;
          var s = groupOf[e.s] || e.s, t = groupOf[e.t] || e.t;
          if (s === t || !byId[s] || !byId[t]) return;
          var key = s + '\u0001' + t + '\u0001' + e.type;
          if (!merged[key]) merged[key] = { source: s, target: t, type: e.type, count: 0 };
          merged[key].count++;
        });
        links = Object.keys(merged).map(function (key) { return merged[key]; });
      } else {
        links = data.members.concat(data.edges).filter(function (e) { return byId[e.s] && byId[e.t]; }).map(function (e) { return { source: e.s, target: e.t, type: e.type, count: 1 }; });
      }
      neighbours = {};
      links.forEach(function (l) {
        (neighbours[l.source] = neighbours[l.source] || []).push(l.target);
        (neighbours[l.target] = neighbours[l.target] || []).push(l.source);
      });
      if (focusMode) {
        layoutColumns();
        var route = view.path ? null : worstRoute();
        var routeIds = {};
        if (route) pathSet(route.sink.id).forEach(function (n) { routeIds[groupOf[n.id] || n.id] = 1; });
        links.forEach(function (l) {
          var sid = l.source, tid = l.target;
          l.source = byId[sid]; l.target = byId[tid];
          l.hot = (RANK[l.source.severity] || 0) >= 3 || (RANK[l.target.severity] || 0) >= 3;
          l.route = !!route && !!routeIds[sid] && !!routeIds[tid] && !!TELLING[l.type] && l.type !== 'invokes';
        });
        if (takeaway) takeaway.update(route);
      } else {
        sim = d3.forceSimulation(nodes)
          .force('link', d3.forceLink(links).id(function (n) { return n.id; }).distance(function (l) { return l.type === 'in' ? 30 : 74; }).strength(function (l) { return l.type === 'in' ? 0.9 : 0.22; }))
          .force('charge', d3.forceManyBody().strength(-46).distanceMax(300))
          .force('x', d3.forceX().strength(0.035)).force('y', d3.forceY().strength(0.035))
          .force('collide', d3.forceCollide().radius(function (n) { return n.r + 2.5; }))
          .alphaDecay(0.035).stop();
        for (var i = 0; i < 160; i++) sim.tick();   // settle before the first frame so the picture opens composed
        sim.on('tick', draw);
      }
      state.hover = null; state.selected = null; state.found = null;
      if (counts) counts.textContent = nodes.length.toLocaleString() + ' of ' + data.totals.nodes.toLocaleString() + ' nodes';
      if (pathNote) { pathNote.hidden = !view.path; if (view.path && fullById[view.path]) pathNote.firstChild.textContent = 'Path of ' + fullById[view.path].label; }
      if (regroup) regroup.hidden = !Object.keys(view.expanded).some(function (key) { return view.expanded[key]; });
      if (state.w) fit(); else draw();
    }

    // fixed columns; rows evenly spaced and ordered by the barycentre of their neighbours to cut crossings
    function layoutColumns() {
      var cols = COLUMNS.map(function () { return []; });
      nodes.slice().sort(function (a, b) { return a.type < b.type ? -1 : a.type > b.type ? 1 : a.label < b.label ? -1 : 1; })
        .forEach(function (n) { cols[columnOf(n.type)].push(n); });
      var tallest = Math.max.apply(null, cols.map(function (c) { return c.length; }).concat([1]));
      var height = Math.max(tallest, 4) * ROW_GAP;
      if (state.w) {   // spread the columns so the picture has the same shape as the free canvas
        var aw = state.w - (state.w > 1000 ? 290 : 20) - 40, ah = state.h - TOP_PAD - 24;
        COL_GAP = Math.max(250, Math.min(560, (aw / Math.max(ah, 200) * height - 200) / (COLUMNS.length - 1)));
      }
      function place() {
        cols.forEach(function (c, ci) {
          c.forEach(function (n, i) { n.x = (ci - (COLUMNS.length - 1) / 2) * COL_GAP; n.y = c.length === 1 ? 0 : ((i + 0.5) / c.length - 0.5) * height; });
        });
      }
      place();
      for (var sweep = 0; sweep < 8; sweep++) {
        var order = cols.map(function (_, i) { return i; });
        if (sweep % 2) order.reverse();
        order.forEach(function (ci) {
          var c = cols[ci];
          c.forEach(function (n) {
            var ys = (neighbours[n.id] || []).map(function (id) { return byId[id]; }).filter(function (m) { return m && columnOf(m.type) !== ci; }).map(function (m) { return m.y; });
            n.bary = ys.length ? ys.reduce(function (a, b) { return a + b; }, 0) / ys.length : n.y;
          });
          c.sort(function (a, b) { return a.bary - b.bary; });
        });
        place();
      }
    }

    function visible(n) {
      if (state.hidden[n.type]) return false;
      if (state.onlyFindings && !n.findings) return false;
      return true;
    }

    // ---- sizing, fit and zoom ----
    function resize() {
      var r = root.getBoundingClientRect(), dpr = window.devicePixelRatio || 1;
      state.w = r.width; state.h = r.height;
      canvas.width = Math.max(1, Math.round(r.width * dpr)); canvas.height = Math.max(1, Math.round(r.height * dpr));
      draw();
    }
    function fit() {
      if (!nodes.length || !state.w) return;
      var x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
      nodes.forEach(function (n) { if (n.x < x0) x0 = n.x; if (n.x > x1) x1 = n.x; if (n.y < y0) y0 = n.y; if (n.y > y1) y1 = n.y; });
      // fit into the space the panels leave free: right of the project card, below the search bar and the column headers
      var padL = state.w > 1000 ? 290 : 20, padT = focusMode ? TOP_PAD : 170, aw = state.w - padL - 40, ah = state.h - padT - 24;
      var k = Math.min(focusMode ? 1.8 : 1.1, 0.94 * Math.min(aw / Math.max(1, x1 - x0 + 160), ah / Math.max(1, y1 - y0 + 60)));
      var t = d3.zoomIdentity.translate(padL + aw / 2 - k * (x0 + x1) / 2, padT + ah / 2 - k * (y0 + y1) / 2).scale(k);
      d3.select(canvas).call(zoom.transform, t);
    }
    var zoom = d3.zoom().scaleExtent([0.15, 10]).on('zoom', function (e) { state.tf = e.transform; draw(); });
    d3.select(canvas).call(zoom).on('dblclick.zoom', null);

    function at(ev) {
      var r = canvas.getBoundingClientRect(), px = ev.clientX - r.left, py = ev.clientY - r.top, best = null, bestD = Infinity, k = state.tf.k;
      nodes.forEach(function (n) {
        if (!visible(n)) return;
        var dx = n.x * k + state.tf.x - px, dy = n.y * k + state.tf.y - py, d = Math.sqrt(dx * dx + dy * dy);
        if (d <= Math.max(n.r * k + 4, 9) && d < bestD) { best = n; bestD = d; }
      });
      return best;
    }

    // ---- drawing ----
    function faded(n) {
      var focus = state.hover || state.selected;
      if (!focus) return false;
      return n !== focus && (neighbours[focus.id] || []).indexOf(n.id) < 0;
    }
    function showLabel(n) {
      if (n === state.hover || n === state.selected || n === state.found) return true;
      if (!state.labels) return false;
      if (focusMode) return !!(view.path || n.group || columnOf(n.type) === 3 || (RANK[n.severity] || 0) >= 3 || n.type === 'Tool' || n.type === 'ApprovalGate' || n.type === 'Agent');
      return !!(HUBS[n.type] || (n.type === 'Module' && (n.degree || 0) >= 8) || (n.severity === 'critical' && n.findings));
    }

    // a curve from a to b that leaves and arrives horizontally, so links between columns do not cut across the nodes
    function edgePath(a, b) {
      var dx = b.x - a.x, c1x, c2x;
      if (Math.abs(dx) < 1) { c1x = a.x + 70; c2x = b.x + 70; } else { c1x = a.x + dx / 2; c2x = a.x + dx / 2; }
      ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.bezierCurveTo(c1x, a.y, c2x, b.y, b.x, b.y);
      return { x: (a.x + 3 * c1x + 3 * c2x + b.x) / 8, y: (4 * a.y + 4 * b.y) / 8, dirx: b.x - c2x };
    }

    function draw() {
      var dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, state.w, state.h);
      ctx.save();
      ctx.translate(state.tf.x, state.tf.y); ctx.scale(state.tf.k, state.tf.k);
      var k = state.tf.k, focus = state.hover || state.selected, pills = [];

      if (state.links) {
        ctx.lineCap = 'round';
        links.forEach(function (l) {
          var a = l.source, b = l.target;
          if (!visible(a) || !visible(b)) return;
          var hot = focus && (a === focus || b === focus), style = EDGES[l.type];
          if (focusMode) {
            // grey and faint unless the link is tied to a finding, is on a path shown alone, or touches the node under the pointer
            var strong = hot || l.hot || l.route || !!view.path;
            ctx.strokeStyle = l.route ? '#e0642a' : strong && style ? style[0] : '#a9b2c3';
            ctx.globalAlpha = focus ? (hot || l.route ? 0.95 : 0.07) : l.route ? 1 : strong ? 0.8 : 0.22;
            ctx.lineWidth = ((l.route ? 3.2 : strong ? 1.8 : 1) + Math.min(3, Math.log(l.count || 1))) / Math.sqrt(k);
            var mid = edgePath(a, b); ctx.stroke();
            var ux = mid.dirx >= 0 ? 1 : -1, s = 6 / Math.sqrt(k), px = b.x - ux * (b.r + 3), py = b.y;
            ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(px - ux * s, py - s * 0.55); ctx.lineTo(px - ux * s, py + s * 0.55); ctx.closePath();
            ctx.fillStyle = ctx.strokeStyle; ctx.fill();
            if (l.count > 1 && (!focus || hot)) pills.push([mid.x, mid.y, l.count]);
          } else {
            ctx.strokeStyle = hot ? 'rgba(60,80,130,.55)' : l.type === 'passes_untrusted_to' ? 'rgba(224,100,42,.5)' : l.type === 'in' ? 'rgba(90,110,160,.10)' : 'rgba(90,110,160,.17)';
            ctx.lineWidth = (hot ? 1.4 : 0.7) / Math.sqrt(k);
            ctx.globalAlpha = focus && !hot ? 0.35 : 1;
            ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          }
          ctx.globalAlpha = 1;
        });
      }

      nodes.forEach(function (n) {
        if (!visible(n)) return;
        ctx.globalAlpha = faded(n) ? 0.22 : 1;
        var size = n.r * 2 * 2.1;   // the sprite's halo is wider than its core
        ctx.drawImage(sprite(color(n.type)), n.x - size / 2, n.y - size / 2, size, size);
        if (n.findings && n.severity !== 'low' && n.severity !== 'info') {   // a ring in the severity colour: thick for critical and high
          var loud = n.severity === 'critical' || n.severity === 'high';
          ctx.strokeStyle = SEV[n.severity]; ctx.lineWidth = (loud ? 4 : 1.6) / Math.sqrt(k);
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + (loud ? 6 : 2.5), 0, 6.2832); ctx.stroke();
          if (loud) { ctx.globalAlpha *= 0.16; ctx.fillStyle = SEV[n.severity]; ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 17, 0, 6.2832); ctx.fill(); ctx.globalAlpha = 1; }
          if (focusMode && loud) {   // the count of findings, on the ring
            var bx = n.x + (n.r + 6) * 0.72, by = n.y - (n.r + 6) * 0.72, br = 7 / Math.sqrt(k);
            ctx.fillStyle = SEV[n.severity]; ctx.beginPath(); ctx.arc(bx, by, br, 0, 6.2832); ctx.fill();
            ctx.fillStyle = '#fff'; ctx.font = (9 / Math.sqrt(k)) + 'px system-ui, sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
            ctx.fillText(String(Math.min(n.findings, 99)), bx, by + 0.5);
          }
        }
        if (n.group) {   // a dashed ring says "click to open"
          ctx.strokeStyle = '#4a5160'; ctx.setLineDash([3 / Math.sqrt(k), 3 / Math.sqrt(k)]); ctx.lineWidth = 1.2 / Math.sqrt(k);
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 2, 0, 6.2832); ctx.stroke(); ctx.setLineDash([]);
        }
        if (n === state.selected || n === state.found) {
          ctx.strokeStyle = '#17181a'; ctx.lineWidth = 1.4 / Math.sqrt(k);
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 4.5, 0, 6.2832); ctx.stroke();
        }
      });
      ctx.globalAlpha = 1;

      // labels, count pills and column headers in screen space so they stay readable at any zoom; a label that would sit on another is skipped
      ctx.restore();
      ctx.textBaseline = 'middle';
      ctx.font = '600 10px system-ui, -apple-system, "Segoe UI", sans-serif'; ctx.textAlign = 'center';
      if (focusMode && nodes.length) {   // pinned above the nodes, never behind them
        ctx.fillStyle = '#7b8496'; ctx.font = '600 11px system-ui, -apple-system, "Segoe UI", sans-serif'; ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
        COLUMNS.forEach(function (c, i) {
          var x = ((i - (COLUMNS.length - 1) / 2) * COL_GAP) * k + state.tf.x;
          if (x < 280 && state.w > 1000) return;
          ctx.fillText(c.title, x, TOP_PAD - 26);
        });
      }
      ctx.font = '11px system-ui, -apple-system, "Segoe UI", sans-serif';
      var taken = [];
      nodes.filter(function (n) { return visible(n) && showLabel(n) && !faded(n); })
        .sort(function (a, b) { return (b === state.hover) - (a === state.hover) || (b.findings ? 1 : 0) - (a.findings ? 1 : 0) || (b.degree || 0) - (a.degree || 0); })
        .forEach(function (n) {
          var x = n.x * k + state.tf.x, y = n.y * k + state.tf.y - n.r * k - 9;
          if (x < -40 || y < -20 || x > state.w + 40 || y > state.h + 20) return;
          var w = ctx.measureText(n.label).width + 12, box = [x - w / 2 - 4, y - 13, x + w / 2 + 4, y + 13];  // padded so two names never touch
          var forced = n === state.hover || n === state.selected || n === state.found;
          if (!forced && taken.some(function (t) { return box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1]; })) return;
          taken.push(box);
          ctx.fillStyle = 'rgba(255,255,255,.94)'; ctx.strokeStyle = '#dfe3ea'; ctx.lineWidth = 1;
          roundRect(x - w / 2, y - 9, w, 18, 6); ctx.fill(); ctx.stroke();
          ctx.fillStyle = '#2a2f3a'; ctx.textAlign = 'center'; ctx.fillText(n.label, x, y);
        });
      ctx.font = '600 10px system-ui, -apple-system, "Segoe UI", sans-serif'; ctx.textAlign = 'center';
      pills.forEach(function (p) {   // a count sits on the middle of its line and steps aside from any name
        var x = p[0] * k + state.tf.x, y = p[1] * k + state.tf.y, tries = [0, -14, 14, -28, 28];
        for (var t = 0; t < tries.length; t++) {
          var box = [x - 16, y + tries[t] - 10, x + 16, y + tries[t] + 10];
          if (!taken.some(function (b) { return box[0] < b[2] && box[2] > b[0] && box[1] < b[3] && box[3] > b[1]; })) {
            ctx.fillStyle = '#ffffff'; ctx.strokeStyle = '#c9cfdb'; ctx.lineWidth = 1; roundRect(x - 14, y + tries[t] - 8, 28, 16, 8); ctx.fill(); ctx.stroke();
            ctx.fillStyle = '#4a5160'; ctx.textBaseline = 'middle'; ctx.fillText('\u00d7' + p[2], x, y + tries[t]);
            taken.push(box);
            return;
          }
        }
      });
    }
    function roundRect(x, y, w, h, r) {
      ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
      ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
    }

    function toggleGroup(key) { view.expanded[key] = !view.expanded[key]; rebuild(); }
    function showPath(id) { if (!fullById[id]) return; view.path = id; rebuild(); select(null); }
    function overview() { view.path = null; rebuild(); select(null); }

    // ---- pointer: hover, click, drag (dragging only in the force layout) ----
    var tip = el('div', 'gtip'); tip.hidden = true; root.appendChild(tip);
    canvas.addEventListener('pointermove', function (ev) {
      var n = at(ev);
      if (n !== state.hover) { state.hover = n; canvas.style.cursor = n ? 'pointer' : 'grab'; draw(); }
      if (n) { tip.hidden = false; tip.textContent = n.group ? n.label + ' · click to open' : n.type + ' · ' + n.label; var r = root.getBoundingClientRect(); tip.style.left = (ev.clientX - r.left + 14) + 'px'; tip.style.top = (ev.clientY - r.top + 14) + 'px'; }
      else tip.hidden = true;
    });
    canvas.addEventListener('pointerleave', function () { state.hover = null; tip.hidden = true; draw(); });
    function linkAt(ev) {
      var r = canvas.getBoundingClientRect(), px = ev.clientX - r.left, py = ev.clientY - r.top, k = state.tf.k, best = null, bestD = 7;
      links.forEach(function (l) {
        var a = l.source, b = l.target, dx = b.x - a.x, c1 = Math.abs(dx) < 1 ? a.x + 70 : a.x + dx / 2, c2 = Math.abs(dx) < 1 ? b.x + 70 : a.x + dx / 2;
        for (var i = 0; i <= 16; i++) {
          var t = i / 16, u = 1 - t, x = u * u * u * a.x + 3 * u * u * t * c1 + 3 * u * t * t * c2 + t * t * t * b.x, y = u * u * u * a.y + 3 * u * u * t * a.y + 3 * u * t * t * b.y + t * t * t * b.y;
          var d = Math.hypot(x * k + state.tf.x - px, y * k + state.tf.y - py);
          if (d < bestD) { best = l; bestD = d; }
        }
      });
      return best;
    }
    canvas.addEventListener('click', function (ev) {
      var n = at(ev);
      if (n && n.group) { toggleGroup(n.id); return; }
      if (!n && focusMode && !view.path) { var l = linkAt(ev); if (l) { var t = l.target.group ? l.target.members[0] : l.target; showPath(t.id); return; } }
      select(n);
    });
    d3.select(canvas).call(d3.drag().container(canvas)
      .subject(function (ev) { if (!sim) return null; var n = at(ev.sourceEvent); if (!n) return null; return { n: n, x: state.tf.applyX(n.x), y: state.tf.applyY(n.y) }; })
      .on('start', function (ev) { if (!ev.active) sim.alphaTarget(0.25).restart(); ev.subject.n.fx = ev.subject.n.x; ev.subject.n.fy = ev.subject.n.y; })
      .on('drag', function (ev) { var p = state.tf.invert([ev.x, ev.y]); ev.subject.n.fx = p[0]; ev.subject.n.fy = p[1]; })
      .on('end', function (ev) { if (!ev.active) sim.alphaTarget(0); ev.subject.n.fx = null; ev.subject.n.fy = null; }));

    rebuild();   // first layout; the panels below read what it built

    // ---- panels ----
    var detail = el('div', 'gpanel gdetail'); detail.hidden = true; root.appendChild(detail);
    function select(n) {
      state.selected = n; state.found = null; draw();
      detail.replaceChildren();
      detail.hidden = !n;
      if (!n) return;
      var head = el('div', 'gdetail-head');
      var dot = el('span', 'gdot'); dot.style.background = color(n.type); head.appendChild(dot);
      var titleEl = el('b', '', n.label); head.appendChild(titleEl);
      var close = el('button', 'gclose', '×'); close.type = 'button'; close.setAttribute('aria-label', 'Close');
      close.addEventListener('click', function () { select(null); });
      head.appendChild(close); detail.appendChild(head);
      var body = el('div', 'gdetail-body'); detail.appendChild(body);
      function list(title, items) {
        if (!items || !items.length) return;
        body.appendChild(el('div', 'gpanel-title', title));
        items.forEach(function (x) { body.appendChild(el('div', 'small', x.label + ' (' + x.type + ', ' + (EDGES[x.via] ? EDGES[x.via][1] : x.via) + ')')); });
      }
      function fill(d) {
        titleEl.textContent = d.title;
        if (d.about) body.appendChild(el('div', 'small muted', d.about));
        if (d.file) body.appendChild(el('div', 'mono small gdetail-id', d.file + (d.start_line ? ':' + d.start_line + (d.end_line > d.start_line ? '-' + d.end_line : '') : '')));
        if (d.found_by) body.appendChild(el('div', 'small muted', 'Found by: ' + d.found_by));
        if (d.snippet) body.appendChild(el('pre', 'gcode', d.snippet));
        if (d.findings.length) {
          body.appendChild(el('div', 'gpanel-title', 'FINDINGS (' + d.findings.length + ')'));
          d.findings.forEach(function (f) {
            var one = el('div', 'gdetail-finds'), tag = el('span', 'tag sev-' + f.severity); tag.appendChild(el('span', 'dot')); tag.appendChild(document.createTextNode(f.severity));
            one.appendChild(tag); one.appendChild(el('div', 'small', f.title)); if (f.message) one.appendChild(el('div', 'small muted', f.message));
            if (focusMode && view.path !== n.id) {
              var pb = el('button', 'btn gpathbtn', 'Show the path'); pb.type = 'button'; pb.addEventListener('click', function () { showPath(n.id); }); one.appendChild(pb);
            }
            body.appendChild(one);
          });
        }
        list('FED BY', d.fed_by); list('REACHES', d.reaches);
      }
      if (opts.fetchNode) {
        body.appendChild(el('div', 'small muted', 'Loading…'));
        opts.fetchNode(n.id).then(function (d) { if (state.selected !== n) return; body.replaceChildren(); fill(d); })
          .catch(function () { if (state.selected !== n) return; body.replaceChildren(el('div', 'small muted', n.type + ' · ' + n.label)); });
      } else body.appendChild(el('div', 'small muted', n.type + ' · ' + (neighbours[n.id] || []).length + ' links shown'));
      if (focusMode && view.path !== n.id) {
        var pbtn = el('button', 'btn', 'Show only its path'); pbtn.type = 'button'; pbtn.addEventListener('click', function () { showPath(n.id); }); detail.appendChild(pbtn);
      }
      if (opts.onAsk) {
        var ask = el('button', 'btn', 'Ask VibeSecure about this'); ask.type = 'button';
        ask.addEventListener('click', function () { opts.onAsk('Tell me about ' + n.label + ' (' + n.type + ', ' + n.id + '): what does it do and does it matter for security?'); });
        detail.appendChild(ask);
      }
    }

    // title card with the list of scanned projects
    var card = el('div', 'gpanel gcard');
    var run = (opts.runs || []).filter(function (r) { return r.id === opts.runId; })[0];
    var titleRow = el('div', 'gcard-title');
    var pick = el('button', 'gpick'); pick.type = 'button'; pick.setAttribute('aria-haspopup', 'listbox'); pick.setAttribute('aria-expanded', 'false');
    pick.appendChild(el('b', '', run ? run.repo : 'Graph'));
    pick.appendChild(el('span', 'gchev', '▾'));
    titleRow.appendChild(pick);
    card.appendChild(titleRow);
    var t = data.totals;
    counts = el('div', 'small muted', nodes.length.toLocaleString() + ' of ' + t.nodes.toLocaleString() + ' nodes');
    counts.title = (focusMode ? 'Focused: model calls, tools, gates and the paths from untrusted inputs to them. ' : 'The most relevant are drawn: everything with a medium or worse finding, then the most connected. ')
      + (t.left_out ? t.left_out.toLocaleString() + ' documentation-site and dev-only nodes are left out of both views, as the report leaves their findings out of its headline.' : '');
    card.appendChild(counts);
    card.appendChild(el('div', 'small gfocusline', focusMode ? 'Model calls, tools, gates and what feeds them.' : 'The full graph, without documentation-site and dev-only code.'));
    var take = el('div', 'gtake'); take.hidden = true;
    var takeText = el('div', 'small'), takeBtn = el('button', 'btn', 'Show this route'); takeBtn.type = 'button';
    take.appendChild(el('div', 'gpanel-title', 'WORTH A LOOK FIRST')); take.appendChild(takeText); take.appendChild(takeBtn);
    takeaway = {
      update: function (r) {
        take.hidden = !r;
        if (!r) return;
        takeText.textContent = r.flows + ' untrusted ' + (r.flows === 1 ? 'flow reaches ' : 'flows reach ') + r.sink.label + ' (' + r.sink.type + ')' + (r.sink.findings ? ', which has ' + r.sink.findings + ' finding' + (r.sink.findings > 1 ? 's' : '') + '.' : '.');
        takeBtn.onclick = function () { showPath(r.sink.id); };
      }
    };
    card.appendChild(take);
    pathNote = el('div', 'gpathnote'); pathNote.hidden = true;
    pathNote.appendChild(el('div', 'small', ''));
    var back = el('button', 'btn', 'Back to overview'); back.type = 'button'; back.addEventListener('click', overview); pathNote.appendChild(back);
    card.appendChild(pathNote);
    regroup = el('button', 'btn gregroup', 'Group inputs again'); regroup.type = 'button'; regroup.hidden = true;
    regroup.addEventListener('click', function () { view.expanded = {}; rebuild(); });
    card.appendChild(regroup);
    var key = el('div', 'gkey'), keyHead = el('button', 'gpanel-title gtoggle', 'KEY  +'); keyHead.type = 'button';
    var keyBody = el('div', 'gkey-body'); keyBody.hidden = true;
    keyHead.addEventListener('click', function () { keyBody.hidden = !keyBody.hidden; keyHead.textContent = keyBody.hidden ? 'KEY  +' : 'KEY  −'; });
    var seenTypes = {}; links.forEach(function (l) { seenTypes[l.type] = (seenTypes[l.type] || 0) + 1; });
    if (focusMode) keyBody.appendChild(el('div', 'small muted', 'Links are grey. They take a colour when tied to a finding, on a path shown alone, or under the pointer:'));
    Object.keys(EDGES).forEach(function (type) {
      if (!seenTypes[type] || type === 'in' && focusMode) return;
      var r = el('div', 'gkey-row'), sw = el('span', 'gswatch'); sw.style.background = EDGES[type][0];
      r.appendChild(sw); r.appendChild(el('span', 'small', EDGES[type][1])); keyBody.appendChild(r);
    });
    var rr = el('div', 'gkey-row'), ring = el('span', 'gswatch gring'); rr.appendChild(ring);
    rr.appendChild(el('span', 'small', 'red or orange ring: critical or high finding')); keyBody.appendChild(rr);
    if (focusMode) {
      keyBody.appendChild(el('div', 'small muted', 'Dashed ring: a group, click to open it. \u00d7N on a line: N merged flows.'));
    }
    var busiest = null, into = {};
    data.edges.forEach(function (e) {
      if (e.type !== 'passes_untrusted_to' || !fullById[e.t] || !fullById[e.t].focus) return;
      into[e.t] = (into[e.t] || 0) + 1;
      if (!busiest || into[e.t] > into[busiest.id]) busiest = fullById[e.t];
    });
    if (busiest && into[busiest.id] > 2) {
      var hub = el('button', 'gkey-hub small', 'Busiest: ' + busiest.label + ' (' + busiest.type + '), where ' + into[busiest.id] + ' untrusted flows arrive. Show its path.');
      hub.type = 'button'; hub.addEventListener('click', function () { if (focusMode) showPath(busiest.id); else focusOn(busiest); }); keyBody.appendChild(hub);
    }
    key.appendChild(keyHead); key.appendChild(keyBody); card.appendChild(key);
    var list = el('div', 'glist'); list.hidden = true; list.setAttribute('role', 'listbox');
    (opts.runs || []).forEach(function (r) {
      var row = el('button', 'glist-row' + (r.id === opts.runId ? ' on' : '')); row.type = 'button'; row.setAttribute('role', 'option');
      var line = el('div', 't'); line.appendChild(el('span', 'dot ' + r.status)); line.appendChild(el('span', '', r.repo));
      if (r.here) line.appendChild(el('span', 'soon', 'this project'));
      row.appendChild(line);
      row.appendChild(el('div', 'small muted', r.date ? new Date(r.date).toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) + ' · ' + r.target : r.target));
      row.addEventListener('click', function () { if (opts.onPick) opts.onPick(r.id); });
      list.appendChild(row);
    });
    card.appendChild(list);
    pick.addEventListener('click', function () { list.hidden = !list.hidden; pick.setAttribute('aria-expanded', String(!list.hidden)); });
    root.appendChild(card);

    // find / ask
    var bar = el('div', 'gpanel gsearch');
    var tabs = el('div', 'gtabs'), mode = 'find';
    var input = el('input'); input.type = 'search'; input.setAttribute('aria-label', 'Find or ask');
    var go = el('button', 'gogo', 'Go'); go.type = 'button';
    var results = el('div', 'gresults'); results.hidden = true;
    ['find', 'ask'].forEach(function (m) {
      var b = el('button', 'gtab' + (m === mode ? ' on' : ''), m === 'find' ? 'Find' : 'Ask'); b.type = 'button';
      b.addEventListener('click', function () {
        mode = m;
        Array.prototype.forEach.call(tabs.children, function (c) { c.classList.toggle('on', c === b); });
        input.placeholder = m === 'find' ? 'Find a node by name…' : 'Ask VibeSecure about this scan…';
        results.hidden = true;
      });
      tabs.appendChild(b);
    });
    input.placeholder = 'Find a node by name…';
    function matches(q) {
      q = q.toLowerCase();
      return fullNodes.filter(function (n) { return visible(n) && (n.label.toLowerCase().indexOf(q) >= 0 || n.id.toLowerCase().indexOf(q) >= 0); })
        .sort(function (a, b) { return (b.findings ? 1 : 0) - (a.findings ? 1 : 0) || (b.degree || 0) - (a.degree || 0); });
    }
    function focusOn(n) {
      results.hidden = true;
      var drawn = byId[n.id];
      if (!drawn && focusMode) {   // hidden in a group, or not in the focused view: open the group, or show the node's own path
        var key = groupOf[n.id];
        if (key) { view.expanded[key] = true; rebuild(); } else { showPath(n.id); select(byId[n.id] || null); return; }
        drawn = byId[n.id];
      }
      if (!drawn) return;
      n = drawn;
      state.found = n; select(n); state.found = n;
      var k = Math.max(state.tf.k, 1.6);
      d3.select(canvas).transition().duration(450).call(zoom.transform, d3.zoomIdentity.translate(state.w / 2 - k * n.x, state.h / 2 - k * n.y).scale(k));
    }
    function submit() {
      var q = input.value.trim();
      if (!q) return;
      if (mode === 'ask') { if (opts.onAsk) opts.onAsk(q); return; }
      var m = matches(q);
      results.replaceChildren();
      if (!m.length) { results.appendChild(el('div', 'small muted gnone', 'Nothing on the map matches.')); results.hidden = false; return; }
      m.slice(0, 8).forEach(function (n) {
        var b = el('button', 'gresult'); b.type = 'button';
        var d = el('span', 'gdot'); d.style.background = color(n.type); b.appendChild(d);
        b.appendChild(el('span', '', n.label)); b.appendChild(el('span', 'small muted', n.type));
        b.addEventListener('click', function () { focusOn(n); });
        results.appendChild(b);
      });
      results.hidden = false;
      if (m.length === 1) focusOn(m[0]);
    }
    input.addEventListener('keydown', function (e) { if (e.key === 'Enter') submit(); });
    go.addEventListener('click', submit);
    var row = el('div', 'gsearch-row'); row.appendChild(input); row.appendChild(go);
    bar.appendChild(tabs); bar.appendChild(row); bar.appendChild(results);
    root.appendChild(bar);

    // node kinds (click to hide or show)
    var legend = el('div', 'gpanel glegend');
    var legendHead = el('button', 'gpanel-title gtoggle', 'NODE TYPES  +'); legendHead.type = 'button';
    legendHead.setAttribute('aria-expanded', 'false');
    legend.appendChild(legendHead);
    var chips = el('div', 'gchips'); chips.hidden = true;
    legendHead.addEventListener('click', function () {
      chips.hidden = !chips.hidden;
      legendHead.textContent = chips.hidden ? 'NODE TYPES  +' : 'NODE TYPES  −';
      legendHead.setAttribute('aria-expanded', String(!chips.hidden));
    });
    var shown = {};
    nodes.forEach(function (n) { shown[n.type] = (shown[n.type] || 0) + 1; });
    Object.keys(shown).sort(function (a, b) { return shown[b] - shown[a]; }).forEach(function (type) {
      var c = el('button', 'gchip'); c.type = 'button'; c.setAttribute('aria-pressed', 'true');
      var d = el('span', 'gdot'); d.style.background = color(type); c.appendChild(d);
      var real = (data.type_counts || {})[type];   // the whole scan's count, so the legend never reads as the scan's total
      c.appendChild(el('span', '', type)); c.appendChild(el('span', 'small muted', real > shown[type] ? shown[type] + ' of ' + real : String(shown[type])));
      c.addEventListener('click', function () { state.hidden[type] = !state.hidden[type]; c.setAttribute('aria-pressed', String(!state.hidden[type])); draw(); });
      chips.appendChild(c);
    });
    legend.appendChild(chips);
    root.appendChild(legend);

    // view options
    var ctl = el('div', 'gpanel gcontrols');
    var ctlHead = el('button', 'gpanel-title gtoggle', 'CONTROLS  +'); ctlHead.type = 'button';
    var ctlBody = el('div', 'gcontrols-body'); ctlBody.hidden = true;
    function option(label, key) {
      var l = el('label', 'gopt'); var c = el('input'); c.type = 'checkbox'; c.checked = state[key];
      c.addEventListener('change', function () { state[key] = c.checked; draw(); });
      l.appendChild(c); l.appendChild(el('span', '', label)); ctlBody.appendChild(l);
    }
    var fl = el('label', 'gopt'); var fc = el('input'); fc.type = 'checkbox'; fc.checked = focusMode;
    fc.addEventListener('change', function () { destroy(); start(host, data, Object.assign({}, opts, { focus: fc.checked })); });
    fl.appendChild(fc); fl.appendChild(el('span', '', 'Focused view (untick for the full graph)')); ctlBody.appendChild(fl);
    option('Show names', 'labels'); option('Show links', 'links'); option('Only nodes with findings', 'onlyFindings');
    var reset = el('button', 'btn', 'Fit to screen'); reset.type = 'button'; reset.addEventListener('click', fit);
    ctlBody.appendChild(reset);
    ctlHead.addEventListener('click', function () { ctlBody.hidden = !ctlBody.hidden; ctlHead.textContent = ctlBody.hidden ? 'CONTROLS  +' : 'CONTROLS  −'; });
    ctl.appendChild(ctlHead); ctl.appendChild(ctlBody);
    root.appendChild(ctl);

    if (takeaway && focusMode && !view.path) takeaway.update(worstRoute());
    var ro = new ResizeObserver(function () { resize(); if (!state.fitted && state.w) { state.fitted = true; rebuild(); } });
    ro.observe(root);
    resize();
    function destroy() { if (sim) sim.stop(); ro.disconnect(); }
    return { destroy: destroy };
  }

  window.VSGraph = { mount: mount };
})();
