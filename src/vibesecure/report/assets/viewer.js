/* The vibeSecure graph page: molecules of atoms you can drag, zoom and click.
 * Data is the atom graph (graph/atoms.py) embedded in the page. Everything that comes from the scanned
 * repository is put on the page with textContent, never as HTML: the repository is untrusted. */
window.vibeMap = function () {
  'use strict';
  var D = JSON.parse(document.getElementById('data').textContent);
  var reduced = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var PALETTE = { inputs: '#f2c14e', entry: '#5b8cff', agents: '#b07cff', actions: '#ff7a59', memory: '#3fd1b0', secrets: '#f06292', infra: '#8fa3b8', deps: '#c6d35a' };
  var RING = { critical: '#ff4d4f', high: '#ff4d4f', medium: '#ffa940', low: '#ffa940', info: '#ffa940' };
  var POSTURE = { protected: ['Protected', 'ok'], unprotected: ['No control found', 'bad'], unknown: ['Not enough evidence', 'unk'] };
  var SAT_MAX = 12;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function mean(values) { return values.reduce(function (a, b) { return a + b; }, 0) / (values.length || 1); }
  function colour(mol) { return PALETTE[mol] || '#9aa4b2'; }

  var stage = document.getElementById('stage');
  if (!D.atoms.length) {
    stage.appendChild(el('p', 'empty', 'Nothing to draw: the scan found no routes, inputs, agents, tools, data or infrastructure to show.'));
    return;
  }

  // ------------------------------------------------------------------ data
  var molIndex = {};
  D.molecules.forEach(function (m, i) { molIndex[m.id] = i; });
  var anchorR = 150 + 75 * D.molecules.length;
  function anchor(mol) {
    var a = (2 * Math.PI * molIndex[mol]) / D.molecules.length - Math.PI / 2;
    return { x: anchorR * Math.cos(a), y: anchorR * Math.sin(a) };
  }
  var byId = {}, nodes = [], sats = [];
  D.atoms.forEach(function (a) {
    var n = { kind: 'atom', id: a.id, a: a, mol: a.molecule, r: Math.min(38, 9 + 3.8 * Math.log2(1 + a.members + a.links_total)) };
    var ang = Math.random() * 2 * Math.PI, an = anchor(a.molecule);
    n.x = an.x + 40 * Math.cos(ang); n.y = an.y + 40 * Math.sin(ang);
    byId[a.id] = n; nodes.push(n);
  });
  D.atoms.forEach(function (a) {
    var h = byId[a.id];
    a.parts.concat(a.nested).slice(0, SAT_MAX).forEach(function (text, i) {
      var s = { kind: 'sat', id: a.id + '#' + i, hub: h, mol: a.molecule, r: 3.2, text: text, x: h.x + Math.cos(i), y: h.y + Math.sin(i) };
      sats.push(s); nodes.push(s);
    });
  });
  var links = [];
  D.bonds.forEach(function (b) {
    var s = byId[b.source], t = byId[b.target];
    if (!s || !t) return;
    var same = s.mol === t.mol;
    links.push({ source: s, target: t, bond: b, dist: same ? 70 + s.r + t.r : 220 + s.r + t.r, str: same ? 0.3 : 0.008 });
  });
  sats.forEach(function (s) { links.push({ source: s.hub, target: s, dist: s.hub.r + 42, str: 0.9, sat: true }); });
  var neighbours = {};
  D.bonds.forEach(function (b) {
    (neighbours[b.source] = neighbours[b.source] || {})[b.target] = true;
    (neighbours[b.target] = neighbours[b.target] || {})[b.source] = true;
  });

  // ------------------------------------------------------------------ scene
  var svg = d3.select(stage).append('svg').attr('role', 'img').attr('aria-label', 'Graph of the system: atoms grouped into molecules');
  var world = svg.append('g');
  var gBlobs = world.append('g'), gBonds = world.append('g'), gSats = world.append('g'), gAtoms = world.append('g'), gMols = world.append('g');

  var blobs = gBlobs.selectAll('path').data(D.molecules).enter().append('path').attr('class', 'blob')
    .attr('fill', function (m) { return colour(m.id); }).attr('stroke', function (m) { return colour(m.id); });
  var molLabels = gMols.selectAll('text').data(D.molecules).enter().append('text').attr('class', 'mol-label').text(function (m) { return m.title; })
    .attr('fill', function (m) { return colour(m.id); });
  var bondSel = gBonds.selectAll('line').data(links.filter(function (l) { return !l.sat; })).enter().append('line')
    .attr('class', function (l) { return 'bond' + (l.bond.folded ? ' folded' : ''); })
    .attr('stroke-width', function (l) { return Math.min(6, 0.8 + 0.7 * Math.log2(1 + l.bond.strength)); });
  var satSel = gSats.selectAll('g').data(sats).enter().append('g').attr('class', 'sat');
  satSel.append('circle').attr('r', function (s) { return s.r; }).attr('fill', function (s) { return colour(s.mol); });
  satSel.append('text').attr('class', 'label').attr('dx', 6).attr('dy', 3).text(function (s) { return s.text.length > 70 ? s.text.slice(0, 69) + '…' : s.text; });

  var atomSel = gAtoms.selectAll('g').data(nodes.filter(function (n) { return n.kind === 'atom'; })).enter().append('g').attr('class', 'atom')
    .attr('tabindex', 0).attr('role', 'button').attr('aria-label', function (n) { return n.a.title + ', ' + n.a.role + ', ' + POSTURE[n.a.posture.state][0]; });
  atomSel.each(function (n) {
    var g = d3.select(this), a = n.a;
    var ring = a.worst ? RING[a.worst] : a.posture.state === 'unprotected' ? '#ffffff' : null;
    if (ring) g.append('circle').attr('class', a.worst ? 'ring' : 'ring soft').attr('r', n.r + 5).attr('stroke', ring);
    g.append('circle').attr('class', 'body' + (a.inferred ? ' inferred' : '')).attr('r', n.r).attr('fill', colour(a.molecule));
    g.append('text').attr('class', 'label').attr('y', n.r + 13).attr('text-anchor', 'middle').text(a.title.length > 46 ? a.title.slice(0, 45) + '…' : a.title);
  });
  var sizes = nodes.filter(function (n) { return n.kind === 'atom'; }).map(function (n) { return n.r; }).sort(function (x, y) { return x - y; });
  var hubCut = sizes[Math.floor(sizes.length * 0.7)] || 0;
  atomSel.classed('hub', function (n) { return n.r > hubCut || !!n.a.worst; });

  // ------------------------------------------------------------------ physics
  var sim = d3.forceSimulation(nodes)
    .force('link', d3.forceLink(links).distance(function (l) { return l.dist; }).strength(function (l) { return l.str; }))
    .force('charge', d3.forceManyBody().strength(function (n) { return n.kind === 'sat' ? -14 : -220 - n.r * 8; }))
    .force('collide', d3.forceCollide().radius(function (n) { return n.r + (n.kind === 'sat' ? 5 : 40); }).strength(0.9))
    .force('x', d3.forceX(function (n) { return anchor(n.mol).x; }).strength(0.08))
    .force('y', d3.forceY(function (n) { return anchor(n.mol).y; }).strength(0.08))
    .velocityDecay(reduced ? 0.7 : 0.26)  // low friction is the jelly: things overshoot and settle
    .stop();
  sim.tick(320);  // settle before the first frame so nothing flies in
  sim.alpha(0.02).alphaTarget(0).on('tick', draw).restart();

  function smooth(h) {
    var n = h.length, d = '';
    for (var i = 0; i < n; i++) {
      var p0 = h[(i - 1 + n) % n], p1 = h[i], p2 = h[(i + 1) % n], p3 = h[(i + 2) % n];
      if (i === 0) d += 'M' + p1[0] + ',' + p1[1];
      d += 'C' + (p1[0] + (p2[0] - p0[0]) / 6) + ',' + (p1[1] + (p2[1] - p0[1]) / 6) + ' ' + (p2[0] - (p3[0] - p1[0]) / 6) + ',' + (p2[1] - (p3[1] - p1[1]) / 6) + ' ' + p2[0] + ',' + p2[1];
    }
    return d + 'Z';
  }
  var members = {};
  D.molecules.forEach(function (m) { members[m.id] = nodes.filter(function (n) { return n.mol === m.id; }); });
  var hidden = {};
  function draw() {
    bondSel.attr('x1', function (l) { return l.source.x; }).attr('y1', function (l) { return l.source.y; })
      .attr('x2', function (l) { return l.target.x; }).attr('y2', function (l) { return l.target.y; });
    satSel.attr('transform', function (s) { return 'translate(' + s.x + ',' + s.y + ')'; });
    atomSel.attr('transform', function (n) { return 'translate(' + n.x + ',' + n.y + ')'; });
    blobs.attr('d', function (m) {
      var pts = [];
      members[m.id].forEach(function (n) {
        if (n.kind === 'sat' && !n.hub) return;
        var pad = n.r + (n.kind === 'sat' ? 9 : 16);
        for (var k = 0; k < 10; k++) pts.push([n.x + pad * Math.cos(k * Math.PI / 5), n.y + pad * Math.sin(k * Math.PI / 5)]);
      });
      var h = pts.length ? d3.polygonHull(pts) : null;
      return h ? smooth(h) : '';
    });
    molLabels.attr('x', function (m) { return mean(members[m.id].map(function (n) { return n.x; })); })
      .attr('y', function (m) { return Math.min.apply(null, members[m.id].map(function (n) { return n.y - n.r; })) - 24; });
  }
  draw();

  // dragging pulls the atom, and its neighbours follow through the bonds
  atomSel.call(d3.drag()
    .on('start', function (e, n) { if (!e.active) sim.alphaTarget(0.25).restart(); n.fx = n.x; n.fy = n.y; })
    .on('drag', function (e, n) { n.fx = e.x; n.fy = e.y; })
    .on('end', function (e, n) { if (!e.active) sim.alphaTarget(0); n.fx = null; n.fy = null; }));

  // ------------------------------------------------------------------ zoom
  var k = 1;
  var zoom = d3.zoom().scaleExtent([0.15, 6]).on('zoom', function (e) {
    world.attr('transform', e.transform);
    k = e.transform.k;
    svg.classed('z-mid', k > 1.1).classed('z-hi', k > 2.2);
    svg.selectAll('.label').attr('font-size', 11 / k);
    svg.selectAll('.mol-label').attr('font-size', Math.max(13, 17 / Math.sqrt(k)) / (k < 1 ? k : 1));
  });
  svg.call(zoom).on('dblclick.zoom', null);
  function size() { var r = stage.getBoundingClientRect(); return [r.width, r.height]; }
  function fit(animate) {
    var xs = [], ys = [];
    nodes.forEach(function (n) { if (!hidden[n.mol]) { xs.push(n.x - n.r - 30, n.x + n.r + 30); ys.push(n.y - n.r - 40, n.y + n.r + 30); } });
    if (!xs.length) return;
    var x0 = Math.min.apply(null, xs), x1 = Math.max.apply(null, xs), y0 = Math.min.apply(null, ys), y1 = Math.max.apply(null, ys), s = size();
    var scale = Math.min(2, 0.92 * Math.min(s[0] / (x1 - x0), s[1] / (y1 - y0)));
    var t = d3.zoomIdentity.translate(s[0] / 2 - scale * (x0 + x1) / 2, s[1] / 2 - scale * (y0 + y1) / 2).scale(scale);
    (animate && !reduced ? svg.transition().duration(600) : svg).call(zoom.transform, t);
  }
  function focusOn(n) {
    var s = size(), scale = Math.max(k, 1.4);
    var t = d3.zoomIdentity.translate(s[0] / 2 - scale * n.x, s[1] / 2 - scale * n.y).scale(scale);
    (reduced ? svg : svg.transition().duration(500)).call(zoom.transform, t);
  }
  fit(false);
  document.getElementById('fit').addEventListener('click', function () { fit(true); });

  // ------------------------------------------------------------------ selection and filters
  var selected = null, pathSet = null, query = '', findingsOnly = false;
  function apply() {
    var focus = null;
    if (selected) { focus = {}; focus[selected] = true; Object.keys(neighbours[selected] || {}).forEach(function (i) { focus[i] = true; }); }
    else if (pathSet) focus = pathSet;
    var q = query.trim().toLowerCase();
    function match(n) {
      return !q || (n.a.title + ' ' + n.a.role + ' ' + n.a.summary).toLowerCase().indexOf(q) >= 0;
    }
    function lit(n) {
      var a = n.a;
      if (findingsOnly && !(a.worst || a.posture.state === 'unprotected')) return false;
      return (!focus || focus[a.id]) && match(n);
    }
    atomSel.style('display', function (n) { return hidden[n.mol] ? 'none' : null; })
      .classed('dim', function (n) { return !lit(n); }).classed('sel', function (n) { return n.id === selected; });
    satSel.style('display', function (s) { return hidden[s.mol] ? 'none' : null; })
      .classed('dim', function (s) { return !lit(s.hub); }).classed('on', function (s) { return s.hub.id === selected; });
    bondSel.style('display', function (l) { return hidden[l.source.mol] || hidden[l.target.mol] ? 'none' : null; })
      .classed('dim', function (l) {
        if (selected) return l.source.id !== selected && l.target.id !== selected;
        if (pathSet) return !(pathSet[l.source.id] && pathSet[l.target.id]);
        return !(lit(l.source) && lit(l.target));
      }).classed('hot', function (l) { return selected && (l.source.id === selected || l.target.id === selected); });
    blobs.style('display', function (m) { return hidden[m.id] ? 'none' : null; });
    molLabels.style('display', function (m) { return hidden[m.id] ? 'none' : null; });
  }
  function select(id) {
    selected = id; pathSet = null;
    try { history.replaceState(null, '', id ? '#' + encodeURIComponent(id) : location.pathname + location.search); } catch (err) { /* file pages may refuse */ }
    if (id) showCard(byId[id].a); else showOverview();
    apply();
  }
  atomSel.on('click', function (e, n) { e.stopPropagation(); select(n.id); });
  atomSel.on('keydown', function (e, n) { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); select(n.id); } });
  svg.on('click', function () { select(null); });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') { select(null); document.getElementById('search').blur(); }
    else if (e.key === '/' && document.activeElement !== document.getElementById('search')) { e.preventDefault(); document.getElementById('search').focus(); }
  });

  var tip = document.getElementById('tip');
  atomSel.on('mouseenter', function (e, n) {
    tip.replaceChildren(el('strong', null, n.a.title), el('span', null, n.a.role + ' · ' + POSTURE[n.a.posture.state][0]));
    tip.style.display = 'block';
  }).on('mousemove', function (e) {
    var r = stage.getBoundingClientRect();
    tip.style.left = (e.clientX - r.left + 14) + 'px'; tip.style.top = (e.clientY - r.top + 14) + 'px';
  }).on('mouseleave', function () { tip.style.display = 'none'; });

  // top bar
  var chips = document.getElementById('chips');
  D.molecules.forEach(function (m) {
    var b = el('button', 'chip', m.title);
    b.type = 'button'; b.setAttribute('aria-pressed', 'true'); b.title = m.about;
    b.style.setProperty('--c', colour(m.id));
    b.addEventListener('click', function () {
      hidden[m.id] = !hidden[m.id];
      b.setAttribute('aria-pressed', hidden[m.id] ? 'false' : 'true');
      apply();
    });
    chips.appendChild(b);
  });
  var fo = document.getElementById('only');
  fo.addEventListener('click', function () { findingsOnly = !findingsOnly; fo.setAttribute('aria-pressed', findingsOnly ? 'true' : 'false'); apply(); });
  var search = document.getElementById('search');
  search.addEventListener('input', function () { query = search.value; apply(); });
  search.addEventListener('keydown', function (e) {
    if (e.key !== 'Enter') return;
    var q = search.value.trim().toLowerCase();
    var hit = nodes.filter(function (n) { return n.kind === 'atom' && !hidden[n.mol] && (n.a.title + ' ' + n.a.role).toLowerCase().indexOf(q) >= 0; })[0];
    if (hit) { select(hit.id); focusOn(hit); }
  });

  // legend
  var legend = document.getElementById('legend');
  legend.appendChild(el('h3', null, 'Molecules'));
  D.molecules.forEach(function (m) {
    var row = el('div', 'row'), dot = el('span', 'dot'); dot.style.background = colour(m.id);
    row.appendChild(dot); row.appendChild(el('span', null, m.title + ' (' + m.atoms.length + ')')); legend.appendChild(row);
  });
  legend.appendChild(el('h3', null, 'Rings and lines'));
  [['ring-red', 'Critical or high finding'], ['ring-amber', 'Medium or low finding'], ['ring-white', 'No control found'],
   ['dash-circle', 'Labelled by a model'], ['line-solid', 'Direct link (thicker = more links)'], ['line-dash', 'Through plain code']]
    .forEach(function (p) { var row = el('div', 'row'); row.appendChild(el('span', 'key ' + p[0])); row.appendChild(el('span', null, p[1])); legend.appendChild(row); });

  // ------------------------------------------------------------------ the side panel
  var panel = document.getElementById('panel');
  function section(title, body) { var s = el('section'); s.appendChild(el('h4', null, title)); s.appendChild(body); return s; }
  function atomLink(id, text) {
    var b = el('button', 'link', text); b.type = 'button';
    b.addEventListener('click', function () { select(id); focusOn(byId[id]); });
    return b;
  }
  function list(items) { var ul = el('ul'); items.forEach(function (t) { ul.appendChild(el('li', null, t)); }); return ul; }
  function showOverview() {
    var counts = { protected: 0, unprotected: 0, unknown: 0 };
    D.atoms.forEach(function (a) { counts[a.posture.state]++; });
    var box = el('div');
    box.appendChild(el('h2', null, 'Overview'));
    box.appendChild(el('p', 'sub', D.atoms.length + ' atoms in ' + D.molecules.length + ' molecules, drawn from the ' + D.graph_nodes.toLocaleString() + '-node repo map.'));
    var pc = el('div', 'badges');
    ['unprotected', 'unknown', 'protected'].forEach(function (s) { pc.appendChild(el('span', 'badge ' + POSTURE[s][1], counts[s] + ' ' + POSTURE[s][0].toLowerCase())); });
    box.appendChild(pc);
    box.appendChild(el('p', 'hint', 'Click an atom to see what it is, how it connects, how it is protected and what could go wrong. Drag atoms to pull the molecule; scroll to zoom; press / to search.'));
    if (D.paths.length) {
      var ul = el('ul', 'paths');
      D.paths.forEach(function (p) {
        var li = el('li'), b = el('button', 'link', '[' + p.severity + '] ' + p.title); b.type = 'button';
        b.addEventListener('click', function () {
          selected = null; pathSet = {}; p.nodes.forEach(function (i) { pathSet[i] = true; }); apply();
        });
        li.appendChild(b); li.appendChild(el('div', 'sub', p.nodes.map(function (i) { return byId[i] ? byId[i].a.title : i; }).join('  →  ')));
        ul.appendChild(li);
      });
      box.appendChild(section('Finding paths (' + D.paths.length + ')', ul));
    }
    D.notes.forEach(function (t) { box.appendChild(el('p', 'note', t)); });
    panel.replaceChildren(box);
  }
  function showCard(a) {
    var box = el('div');
    box.appendChild(el('h2', null, a.title));
    var tags = el('div', 'badges');
    var mol = D.molecules[molIndex[a.molecule]];
    tags.appendChild(el('span', 'badge role', a.role));
    tags.appendChild(el('span', 'badge mol', mol ? mol.title : a.molecule));
    if (a.inferred) tags.appendChild(el('span', 'badge unk', 'inferred'));
    box.appendChild(tags);

    var post = el('div', 'posture ' + POSTURE[a.posture.state][1]);
    post.appendChild(el('strong', null, POSTURE[a.posture.state][0]));
    post.appendChild(el('p', null, a.posture.why));
    if (a.posture.controls.length) post.appendChild(list(a.posture.controls));
    box.appendChild(section('Security posture', post));

    var what = el('div');
    what.appendChild(el('p', null, a.summary));
    if (a.where) what.appendChild(el('p', 'sub', 'Where: ' + a.where));
    what.appendChild(el('p', 'sub', a.found_by));
    box.appendChild(section('What it is', what));
    box.appendChild(section(a.posture.state === 'protected' ? 'What it guards against' : 'What could go wrong', el('p', null, a.risk)));

    if (a.findings.length) {
      var fl = el('ul', 'findings');
      a.findings.forEach(function (f) {
        var li = el('li'); li.appendChild(el('span', 'sev ' + f.severity, f.severity)); li.appendChild(el('span', null, ' ' + f.title));
        li.appendChild(el('div', 'sub', f.check_id + ' (' + f.layer + ')')); fl.appendChild(li);
      });
      var total = 0; Object.keys(a.finding_counts).forEach(function (s) { total += a.finding_counts[s]; });
      box.appendChild(section('Findings (' + total + ')', fl));
    }
    if (a.links.length) {
      var ul = el('ul', 'links');
      a.links.forEach(function (l) {
        var li = el('li');
        li.appendChild(el('span', 'rel', l.relation + ' '));
        li.appendChild(atomLink(l.atom, l.title));
        var note = [];
        if (l.strength > 1) note.push(l.strength + ' links');
        if (l.folded) note.push('through plain code');
        if (note.length) li.appendChild(el('span', 'sub', ' (' + note.join(', ') + ')'));
        ul.appendChild(li);
      });
      if (a.links_total > a.links.length) ul.appendChild(el('li', 'sub', '… and ' + (a.links_total - a.links.length) + ' more'));
      box.appendChild(section('Connections (' + a.links_total + ')', ul));
    }
    if (a.parts.length) box.appendChild(section('Includes (' + a.members + ')', list(a.parts)));
    if (a.nested.length) box.appendChild(section(a.nested_title + ' (' + a.nested_total + ')', list(a.nested)));
    var keys = Object.keys(a.attrs).sort();
    if (keys.length) {
      var dl = el('dl');
      keys.forEach(function (key) { dl.appendChild(el('dt', null, key.replace(/_/g, ' '))); dl.appendChild(el('dd', null, Array.isArray(a.attrs[key]) ? a.attrs[key].join(', ') : String(a.attrs[key]))); });
      box.appendChild(section('Details', dl));
    }
    panel.replaceChildren(box);
    panel.scrollTop = 0;
  }
  showOverview();
  apply();
  // a link like graph.html#<atom id> opens with that atom selected
  var wanted = decodeURIComponent(location.hash.slice(1));
  if (byId[wanted]) { select(wanted); focusOn(byId[wanted]); }
};
