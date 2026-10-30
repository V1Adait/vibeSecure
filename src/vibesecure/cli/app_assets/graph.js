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
    { title: 'UNTRUSTED INPUT', kinds: { Source: 1, RuntimeInput: 1 } },
    { title: 'CODE THAT HANDLES IT', kinds: { Function: 1, Class: 1, Module: 1 } },
    { title: 'MODEL CALLS', kinds: { LLMCall: 1, Agent: 1, ControlLoop: 1, Prompt: 1, ModelConfig: 1 } },
    { title: 'TOOLS, GATES AND SINKS', kinds: { Tool: 1, ApprovalGate: 1, Operation: 1, SharedState: 1, Package: 1, LogSink: 1, Credential: 1, DeployTarget: 1, CIWorkflow: 1 } }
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

    // the focused view (model calls, tools, gates and the untrusted paths to them) is the default when the scan has one
    var focusMode = opts.focus !== undefined ? opts.focus : (data.totals.focus_nodes || 0) >= 3;
    var nodes = data.nodes.filter(function (n) { return !focusMode || n.focus; }).map(function (n) { return Object.assign({}, n, { r: Math.min(15, 2.6 + Math.sqrt(n.degree || 0) * 1.05 + (n.findings ? 1.5 : 0)) }); });
    var byId = {};
    nodes.forEach(function (n) { byId[n.id] = n; });
    var links = data.members.concat(data.edges).filter(function (e) { return byId[e.s] && byId[e.t]; })
      .map(function (e) { return { source: e.s, target: e.t, type: e.type }; });
    var neighbours = {};
    links.forEach(function (l) {
      (neighbours[l.source] = neighbours[l.source] || []).push(l.target);
      (neighbours[l.target] = neighbours[l.target] || []).push(l.source);
    });

    var state = { hidden: {}, labels: true, links: true, onlyFindings: false, hover: null, selected: null, found: null, tf: d3.zoomIdentity, w: 0, h: 0 };

    var COL_GAP = 380;
    function colX(n) { return (columnOf(n.type) - (COLUMNS.length - 1) / 2) * COL_GAP; }
    var sim = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id(function (n) { return n.id; })
        .distance(function (l) { return l.type === 'in' ? 30 : 74; }).strength(function (l) { return focusMode ? 0.05 : l.type === 'in' ? 0.9 : 0.22; }))
      .force('charge', d3.forceManyBody().strength(focusMode ? -260 : -46).distanceMax(focusMode ? 420 : 300))
      .force('x', d3.forceX(focusMode ? colX : 0).strength(focusMode ? 0.9 : 0.035)).force('y', d3.forceY().strength(focusMode ? 0.012 : 0.035))
      .force('collide', d3.forceCollide().radius(function (n) { return n.r + (focusMode ? 13 : 2.5); }))
      .alphaDecay(0.035).stop();
    for (var i = 0; i < 220; i++) sim.tick();   // settle before the first frame so the picture opens composed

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
      // fit into the space the panels leave free: right of the project card, below the search bar
      var padL = state.w > 1000 ? 290 : 20, padT = 170, aw = state.w - padL - 20, ah = state.h - padT - 20;
      var k = Math.min(1.1, 0.92 * Math.min(aw / Math.max(1, x1 - x0), ah / Math.max(1, y1 - y0)));
      var t = d3.zoomIdentity.translate(padL + aw / 2 - k * (x0 + x1) / 2, padT + ah / 2 - k * (y0 + y1) / 2).scale(k);
      d3.select(canvas).call(zoom.transform, t);
    }
    var zoom = d3.zoom().scaleExtent([0.15, 10]).on('zoom', function (e) { state.tf = e.transform; draw(); });
    d3.select(canvas).call(zoom).on('dblclick.zoom', null);

    function at(ev) {
      var r = canvas.getBoundingClientRect();
      var p = state.tf.invert([ev.clientX - r.left, ev.clientY - r.top]);
      var n = sim.find(p[0], p[1], 9 / state.tf.k + 4);
      return n && visible(n) ? n : null;
    }

    // ---- drawing ----
    function faded(n) {
      var focus = state.hover || state.selected;
      if (!focus) return false;
      return n !== focus && (neighbours[focus.id] || []).indexOf(n.id) < 0;
    }
    function showLabel(n) {
      return n === state.hover || n === state.selected || n === state.found || (state.labels && (HUBS[n.type] || focusMode || (n.type === 'Module' && (n.degree || 0) >= 8) || (n.severity === 'critical' && n.findings)));
    }

    function draw() {
      var dpr = window.devicePixelRatio || 1;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, state.w, state.h);
      ctx.save();
      ctx.translate(state.tf.x, state.tf.y); ctx.scale(state.tf.k, state.tf.k);
      var k = state.tf.k, focus = state.hover || state.selected;

      if (state.links) {
        ctx.lineCap = 'round';
        links.forEach(function (l) {
          var a = l.source, b = l.target;
          if (!visible(a) || !visible(b)) return;
          var hot = focus && (a === focus || b === focus);
          var risk = l.type === 'passes_untrusted_to', style = EDGES[l.type];
          ctx.strokeStyle = focusMode && style ? style[0] : risk ? 'rgba(224,100,42,.65)' : hot ? 'rgba(60,80,130,.55)' : l.type === 'in' ? 'rgba(90,110,160,.10)' : 'rgba(90,110,160,.17)';
          ctx.lineWidth = (risk ? 1.6 : hot ? 1.4 : focusMode ? 1 : 0.7) / Math.sqrt(k);
          ctx.globalAlpha = focus && !hot ? 0.2 : focusMode && !risk && l.type !== 'guarded_by' ? 0.55 : 1;
          ctx.beginPath(); ctx.moveTo(a.x, a.y); ctx.lineTo(b.x, b.y); ctx.stroke();
          if (focusMode) {   // an arrowhead near the target says which way it flows
            var dx = b.x - a.x, dy = b.y - a.y, len = Math.sqrt(dx * dx + dy * dy) || 1, ux = dx / len, uy = dy / len, s = 5 / Math.sqrt(k);
            var px = b.x - ux * (b.r + 3), py = b.y - uy * (b.r + 3);
            ctx.beginPath(); ctx.moveTo(px, py); ctx.lineTo(px - ux * s - uy * s * 0.6, py - uy * s + ux * s * 0.6); ctx.lineTo(px - ux * s + uy * s * 0.6, py - uy * s - ux * s * 0.6); ctx.closePath();
            ctx.fillStyle = ctx.strokeStyle; ctx.fill();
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
          ctx.strokeStyle = SEV[n.severity]; ctx.lineWidth = (loud ? 3 : 1.4) / Math.sqrt(k);
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + (loud ? 4 : 2.2), 0, 6.2832); ctx.stroke();
          if (loud) { ctx.globalAlpha *= 0.18; ctx.fillStyle = SEV[n.severity]; ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 9, 0, 6.2832); ctx.fill(); ctx.globalAlpha = 1; }
        }
        if (n === state.selected || n === state.found) {
          ctx.strokeStyle = '#17181a'; ctx.lineWidth = 1.4 / Math.sqrt(k);
          ctx.beginPath(); ctx.arc(n.x, n.y, n.r + 4.5, 0, 6.2832); ctx.stroke();
        }
      });
      ctx.globalAlpha = 1;

      // labels in screen space so they stay readable at any zoom; skip one that would sit on another
      ctx.restore();
      if (focusMode && nodes.length) {
        var top = Infinity;
        nodes.forEach(function (n) { if (n.y < top) top = n.y; });
        ctx.font = '600 10px system-ui, -apple-system, "Segoe UI", sans-serif'; ctx.textAlign = 'center'; ctx.fillStyle = '#9aa3b2';
        COLUMNS.forEach(function (c, i) { ctx.fillText(c.title, ((i - (COLUMNS.length - 1) / 2) * COL_GAP) * k + state.tf.x, (top - 44) * k + state.tf.y); });
      }
      ctx.font = '11px system-ui, -apple-system, "Segoe UI", sans-serif';
      ctx.textBaseline = 'middle';
      var taken = [];
      nodes.filter(function (n) { return visible(n) && showLabel(n) && !faded(n); })
        .sort(function (a, b) { return (b === state.hover) - (a === state.hover) || (b.degree || 0) - (a.degree || 0); })
        .forEach(function (n) {
          var x = n.x * k + state.tf.x, y = n.y * k + state.tf.y - n.r * k - 9;
          if (x < -40 || y < -20 || x > state.w + 40 || y > state.h + 20) return;
          var w = ctx.measureText(n.label).width + 12, box = [x - w / 2 - 4, y - 13, x + w / 2 + 4, y + 13];  // padded so two names never touch
          var forced = n === state.hover || n === state.selected || n === state.found;
          if (!forced && taken.some(function (t) { return box[0] < t[2] && box[2] > t[0] && box[1] < t[3] && box[3] > t[1]; })) return;
          taken.push(box);
          ctx.fillStyle = 'rgba(255,255,255,.92)'; ctx.strokeStyle = '#dfe3ea'; ctx.lineWidth = 1;
          roundRect(box[0], box[1], w, 18, 6); ctx.fill(); ctx.stroke();
          ctx.fillStyle = '#2a2f3a'; ctx.textAlign = 'center'; ctx.fillText(n.label, x, y);
        });
    }
    function roundRect(x, y, w, h, r) {
      ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
      ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
    }
    sim.on('tick', draw);

    // ---- pointer: hover, click, drag ----
    var tip = el('div', 'gtip'); tip.hidden = true; root.appendChild(tip);
    canvas.addEventListener('pointermove', function (ev) {
      var n = at(ev);
      if (n !== state.hover) { state.hover = n; canvas.style.cursor = n ? 'pointer' : 'grab'; draw(); }
      if (n) { tip.hidden = false; tip.textContent = n.type + ' · ' + n.label; var r = root.getBoundingClientRect(); tip.style.left = (ev.clientX - r.left + 14) + 'px'; tip.style.top = (ev.clientY - r.top + 14) + 'px'; }
      else tip.hidden = true;
    });
    canvas.addEventListener('pointerleave', function () { state.hover = null; tip.hidden = true; draw(); });
    canvas.addEventListener('click', function (ev) { select(at(ev)); });
    d3.select(canvas).call(d3.drag().container(canvas)
      .subject(function (ev) { var n = at(ev.sourceEvent); if (!n) return null; return { n: n, x: state.tf.applyX(n.x), y: state.tf.applyY(n.y) }; })
      .on('start', function (ev) { if (!ev.active) sim.alphaTarget(0.25).restart(); ev.subject.n.fx = ev.subject.n.x; ev.subject.n.fy = ev.subject.n.y; })
      .on('drag', function (ev) { var p = state.tf.invert([ev.x, ev.y]); ev.subject.n.fx = p[0]; ev.subject.n.fy = p[1]; })
      .on('end', function (ev) { if (!ev.active) sim.alphaTarget(0); ev.subject.n.fx = null; ev.subject.n.fy = null; }));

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
    var counts = el('div', 'small muted', nodes.length.toLocaleString() + ' of ' + t.nodes.toLocaleString() + ' nodes');
    counts.title = (focusMode ? 'Focused: model calls, tools, gates and the paths from untrusted inputs to them. ' : 'The most relevant are drawn: everything with a medium or worse finding, then the most connected. ')
      + (t.left_out ? t.left_out.toLocaleString() + ' documentation-site and front-end nodes (react, mermaid, katex ...) are left out of both views.' : '');
    card.appendChild(counts);
    card.appendChild(el('div', 'small gfocusline', focusMode ? 'Model calls, tools, gates and what feeds them.' : 'The full graph, without documentation-site and front-end code.'));
    var key = el('div', 'gkey'), keyHead = el('button', 'gpanel-title gtoggle', 'KEY  −'); keyHead.type = 'button';
    var keyBody = el('div', 'gkey-body');
    keyHead.addEventListener('click', function () { keyBody.hidden = !keyBody.hidden; keyHead.textContent = keyBody.hidden ? 'KEY  +' : 'KEY  −'; });
    var seenTypes = {}; links.forEach(function (l) { seenTypes[l.type] = (seenTypes[l.type] || 0) + 1; });
    Object.keys(EDGES).forEach(function (type) {
      if (!seenTypes[type] || type === 'in' && focusMode) return;
      var r = el('div', 'gkey-row'), sw = el('span', 'gswatch'); sw.style.background = EDGES[type][0];
      r.appendChild(sw); r.appendChild(el('span', 'small', EDGES[type][1])); keyBody.appendChild(r);
    });
    var rr = el('div', 'gkey-row'), ring = el('span', 'gswatch gring'); rr.appendChild(ring);
    rr.appendChild(el('span', 'small', 'red or orange ring: critical or high finding')); keyBody.appendChild(rr);
    var busiest = null, into = {};
    links.forEach(function (l) { if (l.type === 'passes_untrusted_to') { into[l.target.id] = (into[l.target.id] || 0) + 1; if (!busiest || into[l.target.id] > into[busiest.id]) busiest = l.target; } });
    if (busiest && into[busiest.id] > 2) {
      var hub = el('button', 'gkey-hub small', 'Busiest: ' + busiest.label + ' (' + busiest.type + '), where ' + into[busiest.id] + ' untrusted flows arrive');
      hub.type = 'button'; hub.addEventListener('click', function () { focusOn(busiest); }); keyBody.appendChild(hub);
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
        input.placeholder = m === 'find' ? 'Find anything on the map by name…' : 'Ask VibeSecure about this scan…';
        results.hidden = true;
      });
      tabs.appendChild(b);
    });
    input.placeholder = 'Find anything on the map by name…';
    function matches(q) {
      q = q.toLowerCase();
      return nodes.filter(function (n) { return visible(n) && (n.label.toLowerCase().indexOf(q) >= 0 || n.id.toLowerCase().indexOf(q) >= 0); })
        .sort(function (a, b) { return (b.findings ? 1 : 0) - (a.findings ? 1 : 0) || (b.degree || 0) - (a.degree || 0); });
    }
    function focusOn(n) {
      results.hidden = true;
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
      c.appendChild(el('span', '', type)); c.appendChild(el('span', 'small muted', String(shown[type])));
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

    var ro = new ResizeObserver(function () { resize(); if (!state.fitted && state.w) { state.fitted = true; fit(); } });
    ro.observe(root);
    resize();
    function destroy() { sim.stop(); ro.disconnect(); }
    return { destroy: destroy };
  }

  window.VSGraph = { mount: mount };
})();
