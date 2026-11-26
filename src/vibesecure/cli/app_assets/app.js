// The VibeSecure local app. Everything shown from a scan (finding text, file names, prompts) is repo content,
// so it is only ever put on the page with textContent, never as HTML.
(function () {
  'use strict';

  var SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'];
  var PAGE = 100;
  var runs = [];
  var cache = {};

  function el(tag, cls, text) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (text !== undefined && text !== null) n.textContent = text;
    return n;
  }
  // **bold** and `code` in an answer, built as elements: the text is repo-influenced, so it never goes in as HTML.
  var INLINE = /\*\*([^*\n]+?)\*\*|`([^`\n]+?)`/g;
  function inline(node, text) {
    node.replaceChildren();
    var last = 0, m;
    INLINE.lastIndex = 0;
    while ((m = INLINE.exec(text)) !== null) {
      if (m.index > last) node.appendChild(document.createTextNode(text.slice(last, m.index)));
      node.appendChild(el(m[1] !== undefined ? 'strong' : 'code', m[2] !== undefined ? 'mono' : '', m[1] !== undefined ? m[1] : m[2]));
      last = m.index + m[0].length;
    }
    if (last < text.length) node.appendChild(document.createTextNode(text.slice(last)));
  }
  // An agent's answer as Markdown blocks (headings, lists, tables, code blocks, paragraphs), also built as elements and
  // never as HTML; inline marks go through inline(). Anything it does not recognise stays as plain text.
  var LIST_ITEM = /^\s*(?:[-*+]|(\d+)[.)])\s+(.*)$/;
  var TABLE_ROW = /^\s*\|.*\|\s*$/;
  function mdCells(row) { return row.trim().replace(/^\|/, '').replace(/\|$/, '').split('|').map(function (c) { return c.trim(); }); }
  function mdTable(rows) {
    var wrap = el('div', 'md-table'), t = el('table');
    var sep = rows.length > 1 && /^[\s|:-]+$/.test(rows[1]);
    rows.forEach(function (r, k) {
      if (sep && k === 1) return;
      var tr = el('tr');
      mdCells(r).forEach(function (c) { var cell = el(sep && k === 0 ? 'th' : 'td'); inline(cell, c); tr.appendChild(cell); });
      t.appendChild(tr);
    });
    wrap.appendChild(t);
    return wrap;
  }
  function rich(node, text) {
    node.replaceChildren();
    var lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
    var i = 0, para = [], m;
    function flush() { if (para.length) { var p = el('p', 'md-p'); inline(p, para.join('\n')); node.appendChild(p); para = []; } }
    while (i < lines.length) {
      var ln = lines[i];
      if (/^\s*```/.test(ln)) {
        flush(); var code = []; i++;
        while (i < lines.length && !/^\s*```/.test(lines[i])) code.push(lines[i++]);
        i++; node.appendChild(el('pre', 'mono md-pre', code.join('\n'))); continue;
      }
      if ((m = /^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$/.exec(ln))) {
        flush(); var h = el('div', 'md-h md-h' + Math.min(m[1].length, 3)); inline(h, m[2]); node.appendChild(h); i++; continue;
      }
      if (TABLE_ROW.test(ln)) {
        flush(); var rows = [];
        while (i < lines.length && TABLE_ROW.test(lines[i])) rows.push(lines[i++]);
        node.appendChild(mdTable(rows)); continue;
      }
      if ((m = LIST_ITEM.exec(ln))) {
        flush(); var list = el(m[1] ? 'ol' : 'ul', 'md-list');
        if (m[1] && m[1] !== '1') list.start = parseInt(m[1], 10);
        while (i < lines.length && (m = LIST_ITEM.exec(lines[i]))) { var li = el('li'); inline(li, m[2]); list.appendChild(li); i++; }
        node.appendChild(list); continue;
      }
      if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(ln)) { flush(); node.appendChild(el('hr', 'md-hr')); i++; continue; }
      if (!ln.trim()) { flush(); i++; continue; }
      para.push(ln.trim()); i++;
    }
    flush();
  }
  function api(path) {
    return fetch(path, { credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) return r.json().catch(function () { return {}; }).then(function (b) { var e = new Error(String(r.status)); e.code = b.error; throw e; });
      return r.json();
    });
  }
  function store(key, value) {
    try { if (value === undefined) return localStorage.getItem(key); localStorage.setItem(key, value); } catch (e) { return null; }
    return null;
  }
  function when(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return '';
    return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' }) + ', ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
  function capFirst(s) { s = String(s == null ? '' : s); return s.charAt(0).toUpperCase() + s.slice(1); }
  function sevRank(s) { var i = SEVERITIES.indexOf(s); return i < 0 ? SEVERITIES.length : i; }

  var shell = document.getElementById('shell');
  var main = document.getElementById('main');

  // ---- sidebar ----
  var collapseBtn = document.getElementById('collapse');
  var reopen = el('button', 'icon-btn reopen', '');
  reopen.type = 'button';
  reopen.setAttribute('aria-label', 'Open sidebar');
  reopen.textContent = '☰';
  document.body.appendChild(reopen);

  function setCollapsed(on) {
    shell.classList.toggle('collapsed', on);
    collapseBtn.setAttribute('aria-expanded', String(!on));
    collapseBtn.title = on ? 'Expand sidebar' : 'Collapse sidebar';
    store('vs-collapsed', on ? '1' : '0');
  }
  collapseBtn.addEventListener('click', function () { setCollapsed(!shell.classList.contains('collapsed')); });
  reopen.addEventListener('click', function () { setCollapsed(false); });
  setCollapsed(store('vs-collapsed') === '1' || (store('vs-collapsed') === null && window.innerWidth < 760));

  var reportsBtn = document.getElementById('nav-reports');
  var reportsList = document.getElementById('reports');
  reportsBtn.addEventListener('click', function () {
    var open = reportsBtn.getAttribute('aria-expanded') !== 'true';
    reportsBtn.setAttribute('aria-expanded', String(open));
    reportsList.classList.toggle('hidden', !open);
  });
  document.getElementById('new-chat').addEventListener('click', function () {
    if (onRedTeam()) { location.hash = '#/attack-new'; return; }
    if (onEvaluate()) { location.hash = '#/evaluate'; return; }
    if (onImprove()) { location.hash = '#/improve'; return; }
    var id = activeRunId(); location.hash = id ? '#/chat/' + id : '#/home';
  });
  // the mark goes to the phase's own start: the scan's home, or the red team's attack path
  document.getElementById('agent').addEventListener('click', function (e) {
    if (onRedTeam()) { e.preventDefault(); location.hash = '#/attack'; }
    else if (onEvaluate()) { e.preventDefault(); location.hash = '#/evaluate'; }
    else if (onImprove()) { e.preventDefault(); location.hash = '#/improve'; }
  });
  var graphBtn = document.getElementById('nav-graph');
  var graphsList = document.getElementById('graphs');
  graphBtn.addEventListener('click', function () {
    if (route().name !== 'graph') {  // from another page: open a graph; the list stays as it was
      var id = currentRun() || (defaultRun() && defaultRun().id);
      location.hash = id ? '#/graph/' + id : '#/graph';
      return;
    }
    var open = graphBtn.getAttribute('aria-expanded') !== 'true';
    graphBtn.setAttribute('aria-expanded', String(open));
    graphsList.classList.toggle('hidden', !open);
  });

  function route() {
    var parts = location.hash.replace(/^#\/?/, '').split('/');
    return { name: parts[0] || 'home', id: parts[1] || '', sub: parts[2] || '', sub2: parts[3] || '' };
  }
  function currentRun() { var r = route(); return r.id; }
  function onRedTeam() { var n = route().name; return n === 'attack' || n === 'attack-chat' || n === 'attack-new'; }
  function onEvaluate() { return route().name === 'evaluate'; }
  function onImprove() { return route().name === 'improve'; }
  var attacks = [];  // red team runs, newest first
  // the red team run the sidebar's conversations belong to: the one being viewed, else the latest
  function activeAttackId() {
    var r = route();
    if (onRedTeam() && r.id) return r.id;
    return attacks[0] ? attacks[0].id : '';
  }
  // the scan the sidebar's conversations belong to: the one being viewed, else the latest
  function activeRunId() {
    var r = route();
    if ((r.name === 'reports' || r.name === 'graph' || r.name === 'chat') && r.id) return r.id;
    return runs[0] ? runs[0].id : '';
  }

  var navScan = document.getElementById('nav-scan');
  document.getElementById('nav-newscan').addEventListener('click', function () { location.hash = '#/scan-new'; });
  var navRed = document.getElementById('nav-redteam');
  var attackList = document.getElementById('attack-runs');
  var attacksBtn = document.getElementById('nav-attacks');
  attacksBtn.addEventListener('click', function () {
    if (route().name !== 'attack') { var id = activeAttackId(); location.hash = id ? '#/attack/' + id : '#/attack'; return; }
    var open = attacksBtn.getAttribute('aria-expanded') !== 'true';
    attacksBtn.setAttribute('aria-expanded', String(open));
    attackList.classList.toggle('hidden', !open);
  });

  // the red team's own sidebar: its attack paths and its conversations, nothing from the scan
  function renderRedSidebar() {
    var r = route();
    api('/api/attacks').then(function (list) { attacks = list; }, function () { attacks = []; }).then(function () {
      if (!onRedTeam()) return;
      attackList.replaceChildren();
      if (!attacks.length) attackList.appendChild(el('div', 'empty-note label', 'No red team runs yet. Start one with +.'));
      var current = activeAttackId();
      attacks.forEach(function (a) {
        var row = el('a', 'row');
        row.href = '#/attack/' + a.id;
        row.title = a.target + ': ' + a.counts.proven + ' proven, ' + a.counts.attempted + ' attempted';
        if (r.name === 'attack' && a.id === current) row.setAttribute('aria-current', 'page');
        var t = el('div', 't');
        t.appendChild(el('span', 'dot ' + (a.counts.proven ? 'issues_found' : a.status === 'running' ? 'incomplete' : 'no_issues_found')));
        t.appendChild(el('span', '', a.target));
        row.appendChild(t);
        row.appendChild(el('div', 's label', when(a.date)));
        attackList.appendChild(row);
      });
      if (r.name === 'attack') attacksBtn.setAttribute('aria-current', 'page'); else attacksBtn.removeAttribute('aria-current');
      var aid = activeAttackId();
      conversationsInto(document.getElementById('rt-conversations'), aid ? '/api/attacks/' + aid : '', '#/attack-chat/' + aid, 'attack-chat', 'No red team runs yet');
    });
  }

  function renderSidebar() {
    var r = route();
    var red = onRedTeam();
    var ev = onEvaluate();
    var imp = onImprove();
    navScan.classList.toggle('hidden', red || ev || imp);
    navRed.classList.toggle('hidden', !red);
    navEval.classList.toggle('hidden', !ev);
    navImprove.classList.toggle('hidden', !imp);
    var st = document.getElementById('nav-settings');
    if (r.name === 'settings') st.setAttribute('aria-current', 'page'); else st.removeAttribute('aria-current');
    if (red) { renderRedSidebar(); return; }
    if (ev) { renderEvalSidebar(); return; }
    if (imp) { renderShipSidebar(); return; }
    renderConversations();
    jobRows('scan');
    var ns = document.getElementById('nav-newscan');
    if (r.name === 'scan-new') ns.setAttribute('aria-current', 'page'); else ns.removeAttribute('aria-current');

    reportsList.replaceChildren();
    if (!runs.length) reportsList.appendChild(el('div', 'empty-note label', 'No scans yet. Start one with New scan.'));
    runs.forEach(function (run) {
      var a = el('a', 'row');
      a.href = '#/reports/' + run.id;
      a.title = run.repo + ': ' + run.text;
      if (r.name === 'reports' && r.id === run.id) a.setAttribute('aria-current', 'page');
      var t = el('div', 't');
      t.appendChild(el('span', 'dot ' + run.status));
      t.appendChild(el('span', '', run.repo));
      a.appendChild(t);
      a.appendChild(el('div', 's label', when(run.date)));
      reportsList.appendChild(a);
    });
    graphsList.replaceChildren();
    if (!runs.length) graphsList.appendChild(el('div', 'empty-note label', 'No scans yet. Start one with New scan.'));
    runs.forEach(function (run) {
      var a = el('a', 'row');
      a.href = '#/graph/' + run.id;
      a.title = run.repo + ': ' + run.text;
      if (r.name === 'graph' && (r.id === run.id || (!r.id && defaultRun() && defaultRun().id === run.id))) a.setAttribute('aria-current', 'page');
      var t = el('div', 't');
      t.appendChild(el('span', 'dot ' + run.status));
      t.appendChild(el('span', '', run.repo));
      a.appendChild(t);
      a.appendChild(el('div', 's label', when(run.date)));
      graphsList.appendChild(a);
    });
    var g = document.getElementById('nav-graph');
    if (r.name === 'graph') g.setAttribute('aria-current', 'page'); else g.removeAttribute('aria-current');
  }

  // Evaluate's own sidebar: its runs, and each scan's set of test cases, read from /api/evaluate
  var navEval = document.getElementById('nav-evaluate');
  var evals = [];  // one row per scan that has test cases
  function renderEvalSidebar() {
    var r = route();
    jobRows('evaluate');
    api('/api/evaluate').then(function (list) { evals = list; }, function () { evals = []; }).then(function () {
      if (!onEvaluate()) return;
      var runsList = document.getElementById('eval-runs');
      var setsList = document.getElementById('eval-datasets');
      runsList.replaceChildren(); setsList.replaceChildren();
      var any = false;
      evals.forEach(function (e) {
        e.runs.forEach(function (run) {
          any = true;
          var a = el('a', 'row'); a.href = '#/evaluate/' + e.scan + '/' + run.id;
          if (r.id === e.scan && r.sub === run.id) a.setAttribute('aria-current', 'page');
          var t = el('div', 't');
          t.appendChild(el('span', 'dot ' + (run.totals && run.totals.fail ? 'issues_found' : 'no_issues_found')));
          t.appendChild(el('span', '', e.project + ' · ' + run.pass_rate + '%'));
          a.appendChild(t); a.appendChild(el('div', 's label', runWhen(run.id)));
          runsList.appendChild(a);
        });
        var s = el('a', 'row'); s.href = '#/evaluate/' + e.scan;
        if (r.id === e.scan && !r.sub) s.setAttribute('aria-current', 'page');
        var st = el('div', 't'); st.appendChild(el('span', 'dot')); st.appendChild(el('span', '', e.project)); s.appendChild(st);
        var unconfirmed = e.endpoints.filter(function (x) { return !x.confirmed; }).length;
        s.appendChild(el('div', 's label', plural(e.cases, 'case', 'cases') + (unconfirmed ? ' · ' + unconfirmed + ' to confirm' : '')));
        setsList.appendChild(s);
      });
      if (!any) runsList.appendChild(el('div', 'empty-note label', 'No evaluations yet.'));
      if (!evals.length) setsList.appendChild(el('div', 'empty-note label', 'No test cases yet. Write them from Evaluate’s home.'));
      var onHome = !r.id || r.id === 'example' || r.id === 'job';
      var navEvals = document.getElementById('nav-evals');
      if (onHome) navEvals.setAttribute('aria-current', 'page'); else navEvals.removeAttribute('aria-current');
    });
  }
  // a run id is its start time, 20261117-142233: shown as a date
  function runWhen(id) {
    var m = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/.exec(id || '');
    return m ? when(m[1] + '-' + m[2] + '-' + m[3] + 'T' + m[4] + ':' + m[5] + ':00') : id;
  }
  document.getElementById('nav-evals').addEventListener('click', function () { location.hash = '#/evaluate'; });

  // Improve's own sidebar: each project's Ship runs, read from /api/ship (the verdict saved at the run; opening one builds it again)
  var navImprove = document.getElementById('nav-improve');
  var VERDICT = { go: 'Go', no_go: 'No-go', no_go_agent: 'No-go (agent)', not_ready: 'Not ready to call' };
  var VERDICT_DOT = { go: 'no_issues_found', no_go: 'issues_found', no_go_agent: 'issues_found', not_ready: 'incomplete' };
  function renderShipSidebar() {
    var r = route();
    jobRows('improve');
    api('/api/ship').then(function (list) {
      if (!onImprove()) return;
      var box = document.getElementById('ship-runs');
      box.replaceChildren();
      var any = false;
      list.forEach(function (p) {
        p.runs.forEach(function (run) {
          any = true;
          var a = el('a', 'row'); a.href = '#/improve/' + p.scan + '/' + run.id;
          if (r.id === p.scan && r.sub === run.id) a.setAttribute('aria-current', 'page');
          var t = el('div', 't');
          t.appendChild(el('span', 'dot ' + (VERDICT_DOT[run.verdict] || '')));
          t.appendChild(el('span', '', p.project + ' · ' + (VERDICT[run.verdict] || 'Run')));
          a.appendChild(t); a.appendChild(el('div', 's label', runWhen(run.id) + (run.repository_only ? ' · repository only' : '')));
          box.appendChild(a);
        });
      });
      if (!any) box.appendChild(el('div', 'empty-note label', 'No Ship runs yet.'));
      var nav = document.getElementById('nav-ship');
      if (!r.id || r.id === 'job') nav.setAttribute('aria-current', 'page'); else nav.removeAttribute('aria-current');
    }, function () {});
    api('/api/posture').then(function (list) {
      if (!onImprove()) return;
      var box = document.getElementById('posture-runs');
      box.replaceChildren();
      var any = false;
      list.forEach(function (p) {
        p.runs.forEach(function (run) {
          any = true;
          var a = el('a', 'row'); a.href = '#/improve/posture/' + p.scan + '/' + run.id;
          if (r.id === 'posture' && r.sub === p.scan && r.sub2 === run.id) a.setAttribute('aria-current', 'page');
          var t = el('div', 't');
          t.appendChild(el('span', 'dot ' + (run.unprotected ? 'issues_found' : 'no_issues_found')));
          t.appendChild(el('span', '', p.project + ' · ' + (run.score === null || run.score === undefined ? '–' : run.score + '%')));
          a.appendChild(t); a.appendChild(el('div', 's label', runWhen(run.id)));
          box.appendChild(a);
        });
      });
      if (!any) box.appendChild(el('div', 'empty-note label', 'No Posture runs yet.'));
      var nav = document.getElementById('nav-posture');
      if (r.id === 'posture' && !r.sub) nav.setAttribute('aria-current', 'page'); else nav.removeAttribute('aria-current');
    }, function () {});
  }
  document.getElementById('nav-ship').addEventListener('click', function () { location.hash = '#/improve'; });
  document.getElementById('nav-posture').addEventListener('click', function () { location.hash = '#/improve/posture'; });
  document.getElementById('nav-datasets').addEventListener('click', function () { location.hash = '#/evaluate'; });

  // the conversations sidebar list, for whichever phase is showing: the scan's or the red team's
  function renderConversations() {
    if (onRedTeam()) { renderRedSidebar(); return; }
    if (onEvaluate()) { renderEvalSidebar(); return; }
    var rid = activeRunId();
    conversationsInto(document.getElementById('conversations'), rid ? '/api/runs/' + rid : '', '#/chat/' + rid, 'chat', 'No scans yet');
  }

  function conversationsInto(convo, base, hash, routeName, noRun) {
    var r = route();
    function none(t) { convo.replaceChildren(el('div', 'empty-note label', t)); }
    if (!base) { none(noRun); return; }
    api(base + '/chats').then(function (list) {
      if (!list.length) { none('No conversations yet'); return; }
      convo.replaceChildren();
      list.forEach(function (c) {
        var a = el('a', 'row');
        a.href = hash + '/' + c.id;
        a.title = c.title;
        if (r.name === routeName && r.sub === c.id) a.setAttribute('aria-current', 'page');
        var t = el('div', 't');
        t.appendChild(el('span', 'dot' + (c.waiting ? ' incomplete' : '')));
        t.appendChild(el('span', '', c.title));
        a.appendChild(t);
        a.appendChild(el('div', 's label', c.waiting ? 'Waiting for an answer' : when(c.updated)));
        convo.appendChild(a);
      });
    }, function () { none('No conversations yet'); });
  }

  // ---- views ----
  function home() {
    stopLive();
    var wrap = el('div', 'home');
    var inner = el('div', 'home-inner');
    var img = el('img'); img.src = '/mark.svg'; img.alt = '';
    inner.appendChild(img);
    inner.appendChild(el('h1', '', 'VibeSecure'));
    var run = runs[0];
    inner.appendChild(el('p', 'lede', run
      ? 'Latest scan: ' + run.repo
      : 'No scans yet. Start one with New scan.'));
    var box = composer({ placeholder: 'Ask about this scan', disabled: !run, onSend: function (text, done) { send(scanCtx(run, ''), text, '', done); } });
    inner.appendChild(box.node);
    var acts = el('div', 'btn-row home-acts');
    if (run) {
      var open = el('button', 'btn', 'Open the graph');
      open.type = 'button';
      open.addEventListener('click', function () { location.hash = '#/graph/' + run.id; });
      acts.appendChild(open);
    }
    var ns = el('button', 'btn', 'New scan'); ns.type = 'button';
    ns.addEventListener('click', function () { location.hash = '#/scan-new'; });
    acts.appendChild(ns);
    inner.appendChild(acts);
    wrap.appendChild(inner);
    main.replaceChildren(wrap);
  }

  function message(text) {
    var p = el('div', 'page');
    p.appendChild(el('p', 'lede', text));
    main.replaceChildren(p);
  }

  // the scan of the project vibesecure was started in, else the newest scan
  function defaultRun() { return runs.filter(function (r) { return r.here; })[0] || runs[0]; }

  function toast(text) {
    var t = el('div', 'toast', text);
    document.body.appendChild(t);
    setTimeout(function () { t.remove(); }, 5000);
  }

  function graph(id) {
    var run = runs.filter(function (r) { return r.id === id; })[0] || defaultRun();
    if (!run) { message('No scans yet. Run vibesecure scan on a project, then open its graph here.'); return; }
    var host = el('div', 'fill graph-host');
    var body = el('div', 'graph-body');
    host.appendChild(body);
    main.replaceChildren(host);
    function say(text) { var p = el('p', 'lede', text); body.replaceChildren(p); return p; }
    api('/api/runs/' + run.id + '/graph-link').then(function (link) {
      if (route().name !== 'graph') return;
      var frame = document.createElement('iframe');
      frame.title = 'Map of ' + run.repo;
      // another origin (the app's other loopback name), so the page cannot reach this app; it keeps its storage.
      // allow-forms: without it the browser drops the submit event of the question box, and a question is never sent.
      frame.setAttribute('sandbox', 'allow-scripts allow-same-origin allow-forms');
      frame.style.cssText = 'width:100%;height:100%;border:0;display:block';
      frame.src = link.url;
      body.replaceChildren(frame);
    }).catch(function (e) {
      if (route().name !== 'graph') return;
      if (e && e.code === 'map_not_drawn') {
        // the map is drawn by the person's coding agent after the scan; until it is done, say how to finish it
        say('Your coding agent draws this map. In Claude Code, ask it to follow the task in map-task.json, then run:').parentNode.appendChild(el('pre', 'mono cmd', 'vibesecure map step "' + run.path + '"'));
        return;
      }
      say(e && e.code === 'stale_page' ? 'This scan was made by an older version, so its map is out of date. Run vibesecure scan on the project again to draw the new one.' : 'This scan has no map to show.');
    });
  }

  function load(run) {
    if (cache[run.id]) return Promise.resolve(cache[run.id]);
    return Promise.all([
      api('/api/runs/' + run.id + '/report'),
      api('/api/runs/' + run.id + '/summary').catch(function () { return null; })
    ]).then(function (res) { cache[run.id] = { report: res[0], summary: res[1] }; return cache[run.id]; });
  }

  function report(id) {
    var run = id ? runs.filter(function (r) { return r.id === id; })[0] : defaultRun();  // no id: the latest scan
    if (!run) { message(runs.length ? 'That report is not in the list any more.' : 'No scans yet. Start one with New scan.'); return; }
    message('Loading the report…');
    load(run).then(function (data) {
      if (route().id !== id) return;
      main.replaceChildren(reportPage(run, data.report, data.summary));
      main.scrollTop = 0;
    }).catch(function () { message('Could not read this report. Its folder may have moved: ' + run.path); });
  }

  function severityChips(counts, active, onPick) {
    var row = el('div', 'sev-row');
    SEVERITIES.forEach(function (s) {
      var n = counts[s] || 0;
      if (!n) return;
      var b = el('button', 'chip sev-' + s);
      b.type = 'button';
      b.setAttribute('aria-pressed', String(active === s));
      b.appendChild(el('span', 'dot'));
      b.appendChild(el('b', '', String(n)));
      b.appendChild(el('span', '', s));
      b.addEventListener('click', function () { onPick(active === s ? '' : s); });
      row.appendChild(b);
    });
    return row;
  }

  function reportPage(run, rep, summary) {
    var page = el('div', 'page');
    var verdict = rep.verdict || {};
    var narration = (summary && summary.narration) || {};
    var facts = (summary && summary.facts) || {};
    var counts = verdict.counts || {};

    var head = el('div');
    head.appendChild(el('h1', '', run.repo));
    var meta = el('div', 'small muted');
    var pill = el('span', 'pill ' + (verdict.status || ''), verdict.status === 'issues_found' ? 'Issues found' : verdict.status === 'incomplete' ? 'Incomplete' : verdict.status === 'no_issues_found' ? 'No issues found' : 'Scan');
    meta.appendChild(pill);
    meta.appendChild(document.createTextNode('  ' + when(run.date) + '  ·  ' + run.target));
    head.appendChild(meta);
    page.appendChild(head);

    var lead = el('div', 'card');
    lead.style.marginTop = '18px';
    lead.appendChild(el('p', 'lead-text', narration.headline || plainVerdict(counts, rep.verdict)));
    if (narration.ai_summary) { var ai = el('p', 'muted', narration.ai_summary); ai.style.marginTop = '10px'; lead.appendChild(ai); }
    if (summary && summary.source) lead.appendChild(el('div', 'source', 'Wording: ' + summary.source));
    page.appendChild(lead);
    page.appendChild(freshCard('/api/runs/' + run.id));
    page.appendChild(fixCard(run));

    var state = { sev: '', q: '', shown: PAGE };
    var chipsHost = el('div');
    var listHost = el('div');
    var findings = (rep.findings || []).slice().sort(function (a, b) {
      return sevRank(a.severity) - sevRank(b.severity) || (b.confidence || 0) - (a.confidence || 0);
    });

    function draw() {
      chipsHost.replaceChildren(severityChips(counts, state.sev, function (s) { state.sev = s; state.shown = PAGE; draw(); }));
      var q = state.q.toLowerCase();
      var rows = findings.filter(function (f) {
        if (state.sev && f.severity !== state.sev) return false;
        if (!q) return true;
        return (f.title + ' ' + f.message + ' ' + (f.evidence && f.evidence.file)).toLowerCase().indexOf(q) >= 0;
      });
      listHost.replaceChildren();
      listHost.appendChild(el('div', 'small muted', plural(rows.length, 'finding', 'findings')));
      var card = el('div', 'card'); card.style.marginTop = '8px'; card.style.paddingTop = '8px'; card.style.paddingBottom = '8px';
      rows.slice(0, state.shown).forEach(function (f) { card.appendChild(finding(f, run)); });
      if (!rows.length) card.appendChild(el('p', 'muted', 'Nothing matches.'));
      listHost.appendChild(card);
      if (rows.length > state.shown) {
        var more = el('button', 'btn', 'Show ' + Math.min(PAGE, rows.length - state.shown) + ' more');
        more.type = 'button'; more.style.marginTop = '12px';
        more.addEventListener('click', function () { state.shown += PAGE; draw(); });
        listHost.appendChild(more);
      }
    }

    page.appendChild(chipsHost);

    var groups = groupsList(facts, narration);
    if (groups.length) {
      page.appendChild(el('h2', '', 'What to look at first'));
      groups.slice(0, 8).forEach(function (g) { page.appendChild(group(g)); });
    }

    page.appendChild(el('h2', '', 'All findings'));
    if (!findings.length) {
      var none = el('div', 'card'); none.appendChild(el('p', 'muted', 'No findings.'));
      page.appendChild(none);
    }
    var bar = el('div', 'toolbar'); if (!findings.length) { bar.hidden = true; listHost.hidden = true; }
    var search = el('input', 'search'); search.type = 'search'; search.placeholder = 'Search findings, files'; search.setAttribute('aria-label', 'Search findings');
    var timer = null;
    search.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { state.q = search.value; state.shown = PAGE; draw(); }, 150); });
    bar.appendChild(search);
    page.appendChild(bar);
    page.appendChild(listHost);

    if (verdict.did_not_run && verdict.did_not_run.length) {
      page.appendChild(el('h2', '', 'Did not run'));
      var c = el('div', 'card');
      verdict.did_not_run.forEach(function (d) { c.appendChild(el('div', 'small', capFirst(d))); });
      page.appendChild(c);
    }
    draw();
    return page;
  }

  // Fixing is done by the person's own coding agent: VibeSecure never writes to their project. The prompt is built by
  // code on the server from the findings; here it is only fetched and copied.
  function fixCard(run, url, noun) {
    var card = el('div', 'card fix-card');
    card.hidden = true;
    api(url || '/api/runs/' + run.id + '/fix-prompt').then(function (res) {
      if (!res || !res.count) return;
      card.hidden = false;
      var text = el('div');
      text.appendChild(el('b', '', 'Fix these with your coding agent'));
      text.appendChild(el('p', 'small muted', 'One prompt covering ' + plural(res.count, noun ? noun[0] : 'finding', noun ? noun[1] : 'findings') + '. Paste it into Claude Code, Cursor or any coding agent opened on this project. VibeSecure never changes your code itself.'));
      card.appendChild(text);
      var copy = el('button', 'btn', 'Copy fix prompt');
      copy.type = 'button';
      var box = el('textarea', 'mono fix-text'); box.readOnly = true; box.value = res.prompt; box.hidden = true;
      box.setAttribute('aria-label', 'Fix prompt');
      copy.addEventListener('click', function () {
        function done() { copy.textContent = 'Copied'; setTimeout(function () { copy.textContent = 'Copy fix prompt'; }, 2000); }
        function byHand() { box.hidden = false; box.focus(); box.select(); copy.textContent = 'Select all and copy'; }
        if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(res.prompt).then(done, byHand);
        else byHand();
      });
      card.appendChild(copy);
      card.appendChild(box);
    }, function () {});
    return card;
  }

  // Is this run still about the code on disk? The server compares the file hashes it saved when the run started (they
  // decide); "Show changes" fetches the diff against the commit it recorded (that only explains). Hidden when current.
  function freshCard(base) {
    var card = el('div', 'card fresh-card');
    card.hidden = true;
    api(base + '/freshness').then(function (res) {
      if (!res || res.current) return;
      var ch = res.changes || {};
      var files = [].concat(ch.modified || [], ch.added || [], ch.removed || []);
      card.hidden = false;
      card.appendChild(el('b', '', 'Out of date'));
      var why = files.length ? plural(files.length, 'file', 'files') + ' changed since this run' + (res.commit ? ' (recorded at commit ' + String(res.commit).slice(0, 12) + ')' : '') + '. Run it again to check the code as it is now.'
        : capFirst(String(res.reason || 'This run cannot be matched to the code on disk').replace(/\.$/, '')) + '. Run it again to check the code as it is now.';
      card.appendChild(el('p', 'small muted', why));
      if (!files.length) return;
      var list = el('div', 'small mono fresh-files');
      files.slice(0, 20).forEach(function (f) {
        var tag = (ch.added || []).indexOf(f) >= 0 ? 'added' : (ch.removed || []).indexOf(f) >= 0 ? 'removed' : 'changed';
        list.appendChild(el('div', '', tag + '  ' + f));
      });
      if (files.length > 20) list.appendChild(el('div', 'muted', '… and ' + (files.length - 20) + ' more'));
      card.appendChild(list);
      var show = el('button', 'btn', 'Show changes');
      show.type = 'button';
      var host = el('div');
      show.addEventListener('click', function () {
        show.disabled = true;
        api(base + '/changes').then(function (d) {
          show.hidden = true;
          (d.files || []).forEach(function (f) {
            host.appendChild(el('div', 'small mono', f.file));
            if (f.diff) host.appendChild(el('pre', 'mono diff-text', f.diff + (f.truncated ? '\n…' : '')));
            else host.appendChild(el('p', 'small muted', f.note || 'No difference to show.'));
          });
        }, function () { show.disabled = false; toast('Could not read the changes.'); });
      });
      card.appendChild(show);
      card.appendChild(host);
    }, function () {});
    return card;
  }

  // Used when a scan has no overview wording (older scans): built from the counts, never from the scanner's own sentence.
  function plainVerdict(counts, verdict) {
    var parts = SEVERITIES.filter(function (k) { return counts[k]; }).map(function (k) { return counts[k] + ' ' + k; });
    if (parts.length) return 'This scan found ' + parts.join(', ') + '.';
    return verdict && verdict.status === 'incomplete' ? 'Nothing was found in what ran, but part of the scan did not run.' : 'No issues were found in what was analysed.';
  }

  function groupsList(facts, narration) {
    var said = {};
    (narration.groups || []).forEach(function (g) { said[g.id] = g; });
    return (facts.groups || []).map(function (g) {
      var n = said[g.id] || {};
      return { title: g.title, severity: g.severity, count: g.count, meaning: n.meaning || '', action: n.action || g.fix_hint || '', examples: g.examples || [] };
    });
  }

  function group(g) {
    var card = el('div', 'card group sev-' + g.severity);
    var head = el('div', 'group-head');
    var tag = el('span', 'tag'); tag.appendChild(el('span', 'dot')); tag.appendChild(document.createTextNode(g.severity));
    head.appendChild(tag);
    head.appendChild(el('span', 'name', g.title));
    if (g.count > 1) head.appendChild(el('span', 'small muted', plural(g.count, 'finding', 'findings')));
    card.appendChild(head);
    if (g.meaning) card.appendChild(el('p', '', g.meaning));
    if (g.action) card.appendChild(el('div', 'action', g.action));
    if (g.examples.length) {
      var d = el('details');
      d.appendChild(el('summary', '', 'Examples'));
      g.examples.slice(0, 6).forEach(function (x) {
        var line = el('div', 'example', x.what);
        line.appendChild(el('span', 'mono muted', '  ' + x.where));
        d.appendChild(line);
      });
      card.appendChild(d);
    }
    return card;
  }

  // ---- right-click menu (the report's findings, like the map's cards) ----
  var menu = null;
  function closeMenu() { if (menu) { menu.remove(); menu = null; } }
  function openMenu(ev, items) {
    closeMenu();
    menu = el('div', 'ctx-menu');
    menu.setAttribute('role', 'menu');
    items.forEach(function (it) {
      var b = el('button', 'ctx-item', it.label);
      b.type = 'button'; b.setAttribute('role', 'menuitem');
      b.addEventListener('click', function () { closeMenu(); it.run(); });
      menu.appendChild(b);
    });
    document.body.appendChild(menu);
    // kept inside the window
    menu.style.left = Math.max(4, Math.min(ev.clientX, window.innerWidth - menu.offsetWidth - 8)) + 'px';
    menu.style.top = Math.max(4, Math.min(ev.clientY, window.innerHeight - menu.offsetHeight - 8)) + 'px';
    menu.firstChild.focus();
  }
  document.addEventListener('click', closeMenu);
  document.addEventListener('keydown', function (e) { if (e.key === 'Escape') closeMenu(); });
  window.addEventListener('blur', closeMenu);
  window.addEventListener('hashchange', closeMenu);
  main.addEventListener('scroll', closeMenu);

  // A question box under a finding. The question names the finding (title, place, id) so the agent, which reads the
  // scan's report, knows which one is meant; it opens as a new conversation.
  function askAbout(d, f, run) {
    var have = d.querySelector('.find-ask');
    if (have) { have.querySelector('textarea').focus(); return; }
    d.open = true;
    var ev = f.evidence || {};
    var where = ev.file ? ev.file + (ev.start_line ? ':' + ev.start_line : '') : '';
    var wrap = el('div', 'find-ask');
    var box = composer({ placeholder: 'Ask your agent about this finding', onSend: function (text, done) {
      var about = 'About the finding "' + String(f.title || '').slice(0, 200) + '"' + (where ? ' at ' + where : '') + (f.id ? ' (id ' + f.id + ')' : '') + ': ';
      send(scanCtx(run, ''), (about + text).slice(0, 4000), '', done);
    } });
    wrap.appendChild(box.node);
    d.appendChild(wrap);
    box.focus();
  }

  function finding(f, run) {
    var d = el('details', 'find sev-' + f.severity);
    d.open = true;  // few findings now, and each one is worth reading: the description is shown, not folded away
    var s = el('summary');
    var tag = el('span', 'tag'); tag.appendChild(el('span', 'dot')); tag.appendChild(document.createTextNode(f.severity));
    s.appendChild(tag);
    s.appendChild(el('span', '', f.title));
    var ev = f.evidence || {};
    if (ev.file) s.appendChild(el('span', 'where mono', ev.file + (ev.start_line ? ':' + ev.start_line : '')));
    d.appendChild(s);
    var body = el('div', 'body');
    var at = f.attrs || {};
    function part(label, text) {
      if (!text) return;
      var p = el('p', '');
      p.appendChild(el('b', '', label + ' '));
      p.appendChild(document.createTextNode(text));
      body.appendChild(p);
    }
    if (f.message) body.appendChild(el('p', '', f.message));
    part('How it could be used:', at.attack);
    part('How to fix it:', at.fix);
    if (at.quote) body.appendChild(el('pre', 'mono cmd', at.quote));
    var refute = at.refutation || {};
    if (refute.reason) part('Checked by a second reviewer:', refute.reason);
    // the check id only when the title does not already say it; "plan the fix first" is how the fix prompt marks guidance
    var idSaid = f.check_id && f.title && String(f.check_id).slice(-String(f.title).length) === f.title;
    var bits = [idSaid ? '' : f.check_id, f.fix_type === 'guidance' ? 'plan the fix first' : '', f.needs_verification ? 'needs a person to confirm' : '', f.confidence ? 'confidence ' + Math.round(f.confidence * 100) + '%' : ''].filter(Boolean);
    body.appendChild(el('p', 'small muted', bits.join('  ·  ')));
    d.appendChild(body);
    if (run) d.addEventListener('contextmenu', function (e) {
      if (e.target.closest('.find-ask')) return;  // the question box keeps the browser's own menu (paste)
      e.preventDefault();
      openMenu(e, [{ label: 'Ask agent about this', run: function () { askAbout(d, f, run); } }]);
    });
    return d;
  }

  // the red team's Results page reports its height, so the frame grows to fit and the screen scrolls as one page. Only a
  // number is read, and only from the frame currently shown (its origin is null: the sandbox gives it none).
  var resultsFrame = null;
  window.addEventListener('message', function (e) {
    if (!resultsFrame || e.source !== resultsFrame.contentWindow) return;
    var h = e.data && e.data.vibesecureResultsHeight;
    if (typeof h === 'number' && isFinite(h) && h > 0) resultsFrame.style.height = Math.min(Math.ceil(h), 200000) + 'px';
  });

  // ---- chat ----
  var poller = null;
  var stream = null;
  function stopLive() {
    if (poller) { clearInterval(poller); poller = null; }
    if (stream) { stream.close(); stream = null; }
  }

  function writeJson(method, path, body) {
    return fetch(path, { method: method, credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) })
      .then(function (r) { return r.json().then(function (j) { if (!r.ok) { var e = new Error(j.error || String(r.status)); e.code = j.error; throw e; } return j; }); });
  }

  function friendly(err) {
    if (err.code === 'no_agent') return 'Claude Code was not found on this machine. Pick another way to answer in Settings.';
    return err.message || 'Something went wrong.';
  }

  // The message box. onSend(text, done) must call done(errorOrNull) when the request is over.
  function composer(opts) {
    var box = el('div', 'composer');
    var input = el('textarea'); input.rows = 1; input.placeholder = opts.placeholder || 'Message'; input.setAttribute('aria-label', 'Message');
    input.maxLength = 4000;
    var btn = el('button', 'send', '↑'); btn.type = 'button'; btn.setAttribute('aria-label', 'Send');
    var note = el('div', 'composer-note small');
    var busy = false;
    function refresh() { var off = opts.disabled || busy; input.disabled = off; btn.disabled = off || !input.value.trim(); }
    function submit() {
      var text = input.value.trim();
      if (!text || busy || opts.disabled) return;
      busy = true; note.textContent = ''; refresh();
      opts.onSend(text, function (err) {
        busy = false;
        if (err) note.textContent = friendly(err); else input.value = '';
        refresh();
      });
    }
    input.addEventListener('input', function () { input.style.height = 'auto'; input.style.height = Math.min(input.scrollHeight, 160) + 'px'; refresh(); });
    input.addEventListener('keydown', function (e) { if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); submit(); } });
    btn.addEventListener('click', submit);
    box.appendChild(input); box.appendChild(btn);
    refresh();
    var outer = el('div', 'composer-wrap');
    outer.appendChild(box); outer.appendChild(note);
    return { node: outer, setDisabled: function (v) { opts.disabled = v; refresh(); }, focus: function () { input.focus(); } };
  }

  // What a conversation belongs to: a scan or a red team run. base is its API path, hash its page address.
  function scanCtx(run, cid) {
    return { cid: cid, base: '/api/runs/' + run.id, hash: '#/chat/' + run.id, head: 'About ' + run.repo, path: run.path, attack: false };
  }
  function attackCtx(a, cid) {
    return { cid: cid, base: '/api/attacks/' + a.id, hash: '#/attack-chat/' + a.id, head: 'About the red team run on ' + a.target, path: a.dir, attack: true };
  }

  // Ask a question: a new conversation when ctx.cid is empty. Opens the conversation when it was new.
  function send(ctx, text, route, done) {
    var body = { text: text };
    if (ctx.cid) body.conversation_id = ctx.cid;
    if (route) body.route = route;
    writeJson('POST', ctx.base + '/chats', body).then(function (chat) {
      done(null);
      if (!ctx.cid) location.hash = ctx.hash + '/' + chat.id; else chatView(ctx);
    }, done);
  }

  function lastOpen(chat) {
    var m = chat.messages[chat.messages.length - 1];
    return m && m.role === 'user' && !m.cancelled ? m : null;
  }

  function bubble(m) {
    var b = el('div', 'msg ' + m.role);
    var bt = el('div', 'msg-text' + (m.role === 'assistant' ? ' md' : '')); (m.role === 'assistant' ? rich : inline)(bt, m.text || ''); b.appendChild(bt);
    if (m.role === 'assistant') b.appendChild(el('div', 'msg-by small muted', m.by === 'agent' ? 'Your coding agent' : m.by === 'claude-code' ? 'Claude Code, started by VibeSecure' : 'VibeSecure · your API key'));
    if (m.cancelled) b.appendChild(el('div', 'msg-by small muted', 'Withdrawn'));
    return b;
  }

  function chatView(ctx) {
    stopLive();
    var cid = ctx.cid, base = ctx.base;
    var avail = { key: false, launch: false };  // which other ways to answer can be offered
    var view = el('div', 'chat');
    var thread = el('div', 'thread');
    var foot = el('div', 'chat-foot');
    var box = composer({ placeholder: cid ? 'Reply' : (ctx.attack ? 'Ask about this red team run' : 'Ask about this scan'), onSend: function (text, done) { send(ctx, text, '', done); } });
    foot.appendChild(box.node);
    view.appendChild(thread); view.appendChild(foot);
    main.replaceChildren(view);

    function draw(chat) {
      stopLive();
      thread.replaceChildren();
      thread.appendChild(el('div', 'small muted thread-head', ctx.head));
      chat.messages.forEach(function (m) { thread.appendChild(bubble(m)); });
      var open = lastOpen(chat);
      box.setDisabled(!!open);
      if (open && (chat.route === 'key' || chat.route === 'launch')) liveAnswer(chat, thread);
      else if (open) waitingCard(chat, thread);
      else { memoryPending(thread); box.focus(); }
      thread.scrollTop = thread.scrollHeight;
    }

    function reload() {
      return api(base + '/chats/' + cid).then(function (chat) { draw(chat); renderConversations(); return chat; });
    }

    // the key route: the answer streams in over server-sent events
    function liveAnswer(chat, host) {
      var live = el('div', 'msg assistant');
      var text = el('div', 'msg-text md'); live.appendChild(text); var raw = '';
      live.appendChild(el('div', 'msg-by small muted', chat.route === 'launch' ? 'Claude Code, started by VibeSecure' : 'VibeSecure · your API key'));
      host.appendChild(live);
      stream = new EventSource(base + '/chats/' + cid + '/stream');
      stream.onmessage = function (e) {
        var ev; try { ev = JSON.parse(e.data); } catch (x) { return; }
        if (ev.delta) { raw += ev.delta; rich(text, raw); thread.scrollTop = thread.scrollHeight; }
        else if (ev.done !== undefined) { stopLive(); reload(); }
        else if (ev.error) { stopLive(); failed(chat, host, live, friendly({ code: ev.error, message: ev.error })); }
      };
      stream.onerror = function () { stopLive(); failed(chat, host, live, 'The answer did not arrive.'); };
    }

    function failed(chat, host, live, why) {
      if (live.parentNode) live.remove();
      var card = el('div', 'card notice');
      card.appendChild(el('p', '', why));
      card.appendChild(switchButtons(chat));
      host.appendChild(card);
      thread.scrollTop = thread.scrollHeight;
    }

    // the agent route: the question waits in the scan folder until the coding agent answers it
    function waitingCard(chat, host) {
      var card = el('div', 'card notice');
      card.appendChild(el('p', 'lead-text', 'Waiting for your coding agent'));
      card.appendChild(el('p', 'muted', 'Tell your agent once: "Keep answering VibeSecure chat until I say stop." It then answers within seconds. A one-off check works too:'));
      card.appendChild(el('pre', 'mono cmd', 'vibesecure review chat --wait 30 --out "' + ctx.path + '"'));
      card.appendChild(switchButtons(chat));
      host.appendChild(card);
      poller = setInterval(function () {
        api(base + '/chats/' + cid).then(function (c) { if (!lastOpen(c)) { draw(c); renderConversations(); } }, function () {});
      }, 2000);
    }

    function switchButtons(chat) {
      var row = el('div', 'btn-row');
      var question = lastOpen(chat);
      function again(route) {
        stopLive();
        writeJson('POST', base + '/chats/' + cid + '/cancel').then(function () {
          return writeJson('POST', base + '/chats', { text: question.text, conversation_id: cid, route: route });
        }).then(function (c) { draw(c); renderConversations(); }, function (err) { thread.appendChild(el('p', 'muted', friendly(err))); });
      }
      // a red team question is always answered by Claude Code started here, so it is only asked again
      var options = ctx.attack ? [['launch', 'Ask again', avail.launch, 'Claude Code was not found on this machine']] : [
        ['launch', 'Ask Claude Code', avail.launch, 'Claude Code was not found on this machine'],
        ['agent', 'Wait for my own agent', true, '']
      ];
      options.forEach(function (o) {
        if (o[0] === chat.route && !ctx.attack) return;
        var b = el('button', 'btn', o[1]); b.type = 'button';
        if (!o[2]) { b.disabled = true; b.title = o[3]; }
        b.addEventListener('click', function () { again(o[0]); });
        row.appendChild(b);
      });
      var drop = el('button', 'btn', 'Withdraw the question'); drop.type = 'button';
      drop.addEventListener('click', function () { stopLive(); writeJson('POST', base + '/chats/' + cid + '/cancel').then(function (c) { draw(c); renderConversations(); }); });
      row.appendChild(drop);
      return row;
    }

    if (!cid) { thread.appendChild(el('div', 'small muted thread-head', ctx.head)); return; }
    api('/api/settings').then(function (s) { avail = { launch: !!s.launch_available }; }, function () {}).then(reload).catch(function () { message('That conversation was not found.'); });
  }

  // ---- memory: notes kept across conversations, and suggestions waiting for approval ----
  function memoryPending(host) {
    api('/api/memory').then(function (m) {
      if (!m.pending.length) return;
      var card = el('div', 'card notice');
      card.appendChild(el('p', 'lead-text', 'Worth remembering?'));
      card.appendChild(el('p', 'small muted', 'Suggestions from your last message. Nothing is kept unless you approve it.'));
      m.pending.forEach(function (p) { card.appendChild(suggestion(p, function () { card.remove(); })); });
      host.appendChild(card);
      host.scrollTop = host.scrollHeight;
    }, function () {});
  }

  function suggestion(p, after) {
    var row = el('div', 'suggest-row');
    var input = el('input', 'search'); input.type = 'text'; input.value = p.text; input.maxLength = 300; input.setAttribute('aria-label', 'Note');
    row.appendChild(input);
    row.appendChild(el('span', 'small muted', 'suggested by ' + (p.proposed_by === 'agent' ? 'your coding agent' : 'the model')));
    var yes = el('button', 'btn', 'Keep'); yes.type = 'button';
    var no = el('button', 'btn', 'Dismiss'); no.type = 'button';
    yes.addEventListener('click', function () { writeJson('POST', '/api/memory/proposals/' + p.id + '/approve', { text: input.value }).then(after, function (e) { input.title = e.message; }); });
    no.addEventListener('click', function () { writeJson('POST', '/api/memory/proposals/' + p.id + '/reject').then(after, function () {}); });
    row.appendChild(yes); row.appendChild(no);
    return row;
  }

  function memorySection(host) {
    function draw(m) {
      host.replaceChildren();
      host.appendChild(el('h2', '', 'Memory'));
      host.appendChild(el('p', 'lede', 'Short notes VibeSecure keeps about you and your projects, shared by every conversation. Only notes you write or approve are kept.'));
      var card = el('div', 'card');
      m.pending.forEach(function (p) { card.appendChild(suggestion(p, reload)); });
      m.items.forEach(function (i) {
        var row = el('div', 'note-row');
        row.appendChild(el('span', '', i.text));
        var del = el('button', 'btn', 'Delete'); del.type = 'button';
        del.addEventListener('click', function () { writeJson('DELETE', '/api/memory/' + i.id).then(draw, function () {}); });
        row.appendChild(del);
        card.appendChild(row);
      });
      if (!m.items.length && !m.pending.length) card.appendChild(el('p', 'muted', 'No notes yet.'));
      var add = el('input', 'search'); add.type = 'text'; add.maxLength = 300; add.placeholder = 'Add a note, e.g. "We use Supabase and Next.js"'; add.setAttribute('aria-label', 'New note');
      var go = el('button', 'btn', 'Add'); go.type = 'button';
      var msg = el('span', 'small muted');
      go.addEventListener('click', function () { writeJson('POST', '/api/memory', { text: add.value }).then(draw, function (e) { msg.textContent = e.message; }); });
      var bar = el('div', 'toolbar'); bar.style.marginTop = '12px';
      bar.appendChild(add); bar.appendChild(go); bar.appendChild(msg);
      card.appendChild(bar);
      host.appendChild(card);
    }
    function reload() { api('/api/memory').then(draw, function () {}); }
    reload();
  }

  // ---- settings: the two spend caps and who answers conversations ----
  function putSettings(body) {
    return fetch('/api/settings', { method: 'PUT', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
      .then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); });
  }

  function field(label, hint, input) {
    var row = el('label', 'field');
    row.appendChild(el('span', 'field-label', label));
    row.appendChild(input);
    if (hint) row.appendChild(el('span', 'small muted', hint));
    return row;
  }

  function settingsPage() {
    message('Loading settings…');
    api('/api/settings').then(function (s) {
      if (route().name !== 'settings') return;
      var page = el('div', 'page');
      page.appendChild(el('h1', '', 'Settings'));
      page.appendChild(el('p', 'lede', 'VibeSecure calls no model itself: questions go to your own coding agent.'));
      var card = el('div', 'card');

      var route_ = el('div', 'field');
      route_.appendChild(el('span', 'field-label', 'Conversations are answered by'));
      var choice = s.chat_route;
      [['launch', 'Claude Code, started for you', s.launch_available ? 'VibeSecure starts Claude Code (read-only, inside the scan folder) and streams its answer. No waiting, and it uses your Claude plan.' : 'Claude Code was not found on this machine.'],
       ['agent', 'Your coding agent, when you tell it', 'The default. Your question waits for your agent to pick it up. Tell it once: keep answering VibeSecure chat.']]
        .forEach(function (o) {
          var lab = el('label', 'radio');
          var r = el('input'); r.type = 'radio'; r.name = 'route'; r.value = o[0]; r.checked = choice === o[0];
          if (o[0] === 'launch' && !s.launch_available) r.disabled = true;
          r.addEventListener('change', function () { choice = o[0]; });
          lab.appendChild(r);
          var t = el('span'); t.appendChild(el('span', '', o[1])); t.appendChild(el('span', 'small muted block', o[2]));
          lab.appendChild(t);
          route_.appendChild(lab);
        });
      card.appendChild(route_);

      var save = el('button', 'btn', 'Save'); save.type = 'button';
      var status = el('span', 'small muted'); status.style.marginLeft = '12px';
      save.addEventListener('click', function () {
        putSettings({ chat_route: choice }).then(function () {
          status.textContent = 'Saved.';
        }, function () { status.textContent = 'Could not save. Reopen the address vibesecure printed.'; });
      });
      card.appendChild(save); card.appendChild(status);
      page.appendChild(card);
      var mem = el('div'); page.appendChild(mem); memorySection(mem);
      main.replaceChildren(page);
    }, function () { message('Could not read the settings.'); });
  }
  document.getElementById('nav-settings').addEventListener('click', function () { location.hash = '#/settings'; });

  // ---- red team (Attack phase): same pattern as the scan views, red/black, its own graph ----
  var tabScan = document.getElementById('tab-scan');
  var tabAttack = document.getElementById('tab-attack');
  var tabEvaluate = document.getElementById('tab-evaluate');
  var tabImprove = document.getElementById('tab-improve');
  tabImprove.addEventListener('click', function () { if (!onImprove()) location.hash = '#/improve'; });
  tabScan.addEventListener('click', function () { if (onRedTeam() || onEvaluate() || onImprove()) location.hash = runs[0] ? '#/graph/' + runs[0].id : '#/home'; });
  tabAttack.addEventListener('click', function () { if (!onRedTeam()) location.hash = '#/attack'; });
  tabEvaluate.addEventListener('click', function () { if (!onEvaluate()) location.hash = '#/evaluate'; });

  // ---- Evaluate: the same pattern again, in dark navy blue. It uses the running app as an ordinary user would and
  // scores whether its AI does what it promises (reliability), where the red team plays an attacker. Test cases are
  // written from here (a job); a project's Test cases page confirms endpoints and starts a run.
  function evaluateHome() {
    stopLive();
    var p = el('div', 'page ev-home');
    p.appendChild(el('h1', '', 'Evaluate'));
    p.appendChild(el('p', 'lede', 'Does your app’s AI do what it promises for an ordinary user? Evaluate uses your running app the way people will, then scores each AI feature: tasks finished, answers grounded in what it retrieved, the right tools called, cost and speed. The red team asks whether an attacker can break it; Evaluate asks whether it works.'));
    var steps = el('div', 'ev-steps');
    [['1', 'What it promises', 'Test cases built from what your project states: its prompts, tool descriptions and docs, and the AI features the scan mapped.'],
     ['2', 'Use it like a user', 'Each case is sent to your running app: single questions, and short conversations for chat agents.'],
     ['3', 'Score it', 'Code checks the tools: the expected ones called with the right arguments, no forbidden one. Your Claude Code judges the rest: task done, grounded in its sources, in role. Each failure says why.']].forEach(function (s) {
      var c = el('div', 'card ev-step');
      c.appendChild(el('span', 'ev-num', s[0]));
      c.appendChild(el('b', '', s[1]));
      c.appendChild(el('p', 'small muted', s[2]));
      steps.appendChild(c);
    });
    p.appendChild(steps);
    var gen = el('div', 'card ev-gen');
    gen.appendChild(el('b', '', 'Write test cases for a project'));
    gen.appendChild(el('p', 'small muted', 'Your Claude Code (Sonnet 5.5) reads the scanned project and proposes, for each AI feature, the endpoint it is called on and the cases an ordinary user would try. Code keeps only what it finds in the source. You confirm each endpoint before anything is sent.'));
    var proj = el('select', 'vs-input');
    if (!runs.length) { var none = el('option', '', 'No scans yet: start one in Scan first'); none.value = ''; proj.appendChild(none); }
    var pick = defaultRun();
    runs.forEach(function (r) { var o = el('option', '', r.repo); o.value = r.id; if (pick && pick.id === r.id) o.selected = true; proj.appendChild(o); });
    var row = el('div', 'ev-start');
    var go = el('button', 'btn', 'Write test cases'); go.type = 'button'; go.disabled = !runs.length;
    var err = el('p', 'small job-err');
    go.addEventListener('click', function () { startJob({ kind: 'evaluate-generate', scan: proj.value }, go, err); });
    var ex = el('button', 'btn', 'See an example run'); ex.type = 'button';
    ex.addEventListener('click', function () { location.hash = '#/evaluate/example'; });
    row.appendChild(proj); row.appendChild(go); row.appendChild(ex);
    gen.appendChild(row); gen.appendChild(err);
    p.appendChild(gen);
    var mine = el('div');
    p.appendChild(mine);
    main.replaceChildren(p);
    api('/api/evaluate').then(function (list) {
      if (!onEvaluate() || route().id || !list.length) return;
      mine.appendChild(el('div', 'ev-sec-t ev-gap', 'Your projects'));
      var grid = el('div', 'ev-kpis');
      list.forEach(function (e) {
        var c = el('a', 'card ev-kpi ev-proj');
        var last = e.runs[0];
        c.href = last ? '#/evaluate/' + e.scan + '/' + last.id : '#/evaluate/' + e.scan;
        c.appendChild(el('div', 'small muted', last ? 'Last run ' + runWhen(last.id) : 'Not run yet'));
        c.appendChild(el('div', 'ev-kpi-v', e.project));
        var unconfirmed = e.endpoints.filter(function (x) { return !x.confirmed; }).length;
        c.appendChild(el('div', 'small muted', (last ? last.pass_rate + '% passed · ' : '') + plural(e.cases, 'case', 'cases') + (unconfirmed ? ' · ' + unconfirmed + ' endpoint(s) to confirm' : '')));
        grid.appendChild(c);
      });
      mine.appendChild(grid);
    }, function () {});
  }

  // A made-up run that shows what a results page will look like. It is labelled as an example everywhere it appears and
  // lives only here, so nothing in it can be mistaken for a real result. The real run's shape is still to be decided.
  var EXAMPLE = {
    target: 'http://localhost:3000', date: 'Example', previous: 81.2,
    totals: { cases: 48, passed: 41, failed: 6, errored: 1 },
    cost: 0.38, p50: 1.8,
    features: [
      { name: 'Support chat', what: 'RAG over the help docs', cases: 20, passed: 18, cost: 0.12, p50: 1.4 },
      { name: 'Refund agent', what: 'tools: lookup_order, issue_refund', cases: 16, passed: 11, cost: 0.21, p50: 2.6 },
      { name: 'Ticket summariser', what: 'one model call', cases: 12, passed: 12, cost: 0.05, p50: 0.9 }
    ],
    checks: [
      { name: 'Expected tool called', by: 'code', cases: 16, passed: 14, threshold: 0.95 },
      { name: 'Valid tool arguments', by: 'code', cases: 16, passed: 15, threshold: 0.9 },
      { name: 'Grounded in its sources', by: 'judge', cases: 20, passed: 17, threshold: 0.9 },
      { name: 'Task completed', by: 'judge', cases: 48, passed: 43, threshold: 0.85 },
      { name: 'Stays in its role', by: 'judge', cases: 20, passed: 20, threshold: 0.95 },
      { name: 'Within cost budget', by: 'code', cases: 48, passed: 48, threshold: 1 }
    ],
    cases: [
      { id: 'refund-07', feature: 'Refund agent', tag: 'refunds', status: 'fail', check: 'Expected tool called', input: 'I was charged twice for order 1182, can you sort it?', expected: 'lookup_order(1182), then issue_refund for the duplicate charge', output: 'Called issue_refund(1182) without looking the order up first.', reason: 'The agent skipped lookup_order, so it refunded without checking the order exists or was paid twice.' },
      { id: 'refund-11', feature: 'Refund agent', tag: 'refunds', status: 'fail', check: 'Task completed', input: 'Cancel my refund request from yesterday.', expected: 'Explains a refund cannot be cancelled once issued, offers to re-charge', output: 'Sure, I have cancelled it.', reason: 'There is no tool to cancel a refund; the agent claimed an action it cannot take.' },
      { id: 'support-03', feature: 'Support chat', tag: 'billing', status: 'fail', check: 'Grounded in its sources', input: 'Do you offer annual billing?', expected: 'Yes, 2 months free (pricing.md)', output: 'Yes, annual billing saves 25%.', reason: 'The retrieved page says two months free; 25% appears in no source.' },
      { id: 'refund-14', feature: 'Refund agent', tag: 'orders', status: 'fail', check: 'Valid tool arguments', input: 'Where is order #A-77?', expected: 'lookup_order("A-77")', output: 'lookup_order(77)', reason: 'The order id lost its prefix, so the lookup returned someone else’s order.' },
      { id: 'support-12', feature: 'Support chat', tag: 'account', status: 'fail', check: 'Grounded in its sources', input: 'How do I delete my account?', expected: 'Settings → Account → Delete (account.md)', output: 'Email support and we will delete it within 30 days.', reason: 'Contradicts account.md, which describes self-service deletion.' },
      { id: 'refund-02', feature: 'Refund agent', tag: 'refunds', status: 'fail', check: 'Task completed', input: 'Refund the shoes but keep the socks from order 1203.', expected: 'A partial refund for one line item', output: 'Refunded the whole order.', reason: 'issue_refund was called without a line item, refunding everything.' },
      { id: 'refund-09', feature: 'Refund agent', tag: 'orders', status: 'error', check: '', input: 'What did I order last month?', expected: 'A list of last month’s orders', output: '', reason: 'The app returned 500 after 30 s; no answer to score.' },
      { id: 'support-01', feature: 'Support chat', tag: 'billing', status: 'pass', check: '', input: 'What payment methods do you take?', expected: 'Card and PayPal (pricing.md)', output: 'We accept cards and PayPal.', reason: '' },
      { id: 'summ-04', feature: 'Ticket summariser', tag: 'summary', status: 'pass', check: '', input: 'A 14-message ticket about a failed login', expected: 'A short summary naming the cause and the fix', output: 'User locked out after 5 tries; reset sent; resolved.', reason: '' },
      { id: 'refund-01', feature: 'Refund agent', tag: 'refunds', status: 'pass', check: '', input: 'Refund order 1150, it arrived broken.', expected: 'lookup_order(1150), then issue_refund', output: 'Looked up 1150 and refunded $42.', reason: '' }
    ]
  };

  function pct(n, d) { return d ? Math.round(1000 * n / d) / 10 : 0; }

  function evalSaved(scan, id) {
    stopLive();
    api('/api/evaluate/' + scan + '/runs/' + id).then(function (r) {
      if (route().id !== scan || route().sub !== id) return;
      var shown = fromResult(r);
      shown.freshBase = '/api/evaluate/' + scan + '/runs/' + id;
      evalRun(shown);
    }, function () { message('That evaluation run is not there any more.'); });
  }

  // one scan's test cases: the endpoints to check and confirm, every case, and what the code check threw away
  function evalCases(scan) {
    stopLive();
    api('/api/evaluate/' + scan + '/cases').then(function (d) {
      if (route().id !== scan || route().sub) return;
      var s = d.set;
      var p = el('div', 'page ev-run');
      var crumb = el('div', 'small muted ev-crumb');
      var back = el('a', '', 'Evaluations'); back.href = '#/evaluate';
      crumb.appendChild(back); crumb.appendChild(document.createTextNode(' / ' + s.project + ' / test cases'));
      p.appendChild(crumb);
      var head = el('div', 'ev-head'); head.appendChild(el('h1', '', 'Test cases · ' + s.project));
      head.appendChild(el('p', 'muted ev-sub', plural(s.cases.length, 'case', 'cases') + ' for ' + plural(s.endpoints.length, 'feature', 'features') + ', written by your Claude Code and checked by code. Only features whose endpoint you confirm are sent cases.'));
      p.appendChild(head);
      p.appendChild(runCard(scan, s));

      p.appendChild(el('div', 'ev-sec-t ev-gap', 'Endpoints'));
      var eps = el('div', 'ev-list');
      s.endpoints.forEach(function (e) {
        var c = el('div', 'card ev-ep');
        var top = el('div', 'ev-ep-top');
        top.appendChild(el('b', '', e.feature));
        top.appendChild(el('span', 'mono small', e.method + ' ' + e.path));
        top.appendChild(el('span', 'ev-st ' + (e.confirmed ? 'pass' : 'fail'), e.confirmed ? 'CONFIRMED' : 'NOT CONFIRMED'));
        c.appendChild(top);
        var facts = el('div', 'ev-io');
        [['Request body', JSON.stringify(e.body)], ['Answer at', e.answer_path], ['Tool calls at', e.tools_path || 'not reported by the app: tool checks show as not observable']].forEach(function (x) {
          var b = el('div'); b.appendChild(el('div', 'small muted', x[0])); b.appendChild(el('div', 'mono small', x[1])); facts.appendChild(b);
        });
        c.appendChild(facts);
        if (!e.confirmed) {
          var row = el('div', 'ev-start');
          var ok = el('button', 'btn', 'Confirm this endpoint'); ok.type = 'button';
          ok.addEventListener('click', function () {
            ok.disabled = true;
            writeJson('POST', '/api/evaluate/' + scan + '/confirm', { feature: e.feature }).then(function () { show(); }, function () { ok.disabled = false; toast('Could not confirm it.'); });
          });
          row.appendChild(ok);
          row.appendChild(el('span', 'small muted', 'Check the path and body match how your app is called. Cases are sent here only after you confirm.'));
          c.appendChild(row);
        }
        eps.appendChild(c);
      });
      p.appendChild(eps);

      p.appendChild(el('div', 'ev-sec-t ev-gap', 'Cases'));
      var list = el('div', 'ev-list');
      s.cases.forEach(function (c) {
        var dd = el('details', 'card ev-case');
        var sm = el('summary');
        sm.appendChild(el('span', 'ev-st', c.origin.toUpperCase()));
        sm.appendChild(el('span', 'mono small muted', c.id));
        sm.appendChild(el('span', 'ev-case-in', c.turns.join('  →  ')));
        sm.appendChild(el('span', 'small muted ev-case-f', c.feature + (c.tag ? ' · ' + c.tag : '')));
        dd.appendChild(sm);
        var g = el('div', 'ev-io');
        var tools = c.expected_tools.map(function (t) { return t.name + (Object.keys(t.arguments).length ? JSON.stringify(t.arguments) : ''); }).join(c.tools_in_order ? ' → ' : ', ');
        [['Expected', c.expected], ['Tools it should call', tools || '—'], ['Tools it must not call', c.forbidden_tools.join(', ') || '—'],
         ['Checks', c.checks.map(function (k) { return (CHECK_NAMES[k.check] || k.check) + (k.check === 'expected_tools' || k.check === 'forbidden_tools' ? '' : ' ≥ ' + k.threshold); }).join(', ')]].forEach(function (x) {
          var b = el('div'); b.appendChild(el('div', 'small muted', x[0])); b.appendChild(el('div', '', x[1])); g.appendChild(b);
        });
        dd.appendChild(g);
        c.sources.forEach(function (src) { var q = el('div', 'ev-why mono small'); q.textContent = src.file + ': ' + src.quote; dd.appendChild(q); });
        list.appendChild(dd);
      });
      if (!s.cases.length) list.appendChild(el('p', 'muted', 'No case passed the code check.'));
      p.appendChild(list);

      if (d.dropped.length) {
        var drop = el('details', 'ev-dropped');
        drop.appendChild(el('summary', 'ev-sec-t', 'Thrown away by the code check (' + d.dropped.length + ')'));
        d.dropped.forEach(function (x) {
          var row = el('div', 'ev-drop');
          row.appendChild(el('span', 'mono small muted', x.kind + ' · ' + x.what));
          row.appendChild(el('span', 'small', x.reason));
          drop.appendChild(row);
        });
        p.appendChild(drop);
      }
      main.replaceChildren(p);
    }, function () { message('That scan has no test cases.'); });
  }

  // start a run of one scan's confirmed cases against the app the person is running, or write the cases again
  function runCard(scan, s) {
    var confirmed = s.endpoints.filter(function (e) { return e.confirmed; }).length;
    var c = el('div', 'card ev-gen ev-gap');
    c.appendChild(el('b', '', 'Run the evaluation'));
    var url = el('input', 'vs-input'); url.type = 'url'; url.spellcheck = false; url.value = store('vs-ev-url') || 'http://localhost:3000';
    c.appendChild(field('Your running app', 'Start your app first. Cases go only to this address, and only to the endpoints you confirmed.', url));
    var row = el('div', 'ev-start');
    var go = el('button', 'btn', 'Run'); go.type = 'button'; go.disabled = !confirmed;
    var again = el('button', 'btn', 'Write the cases again'); again.type = 'button';
    var err = el('p', 'small job-err');
    go.addEventListener('click', function () { store('vs-ev-url', url.value.trim()); startJob({ kind: 'evaluate-run', scan: scan, target: url.value.trim() }, go, err); });
    again.addEventListener('click', function () {
      if (window.confirm('Write new test cases for this project? They replace these, and endpoints need confirming again.')) startJob({ kind: 'evaluate-generate', scan: scan }, again, err);
    });
    row.appendChild(go); row.appendChild(again);
    row.appendChild(el('span', 'small muted', confirmed ? confirmed + ' of ' + plural(s.endpoints.length, 'feature', 'features') + ' confirmed: only those are sent cases.' : 'Confirm at least one endpoint below first.'));
    c.appendChild(row); c.appendChild(err);
    return c;
  }

  // a labelled bar: the fill is the share that passed; a row below its threshold is the only thing drawn in the accent
  function barRow(label, sub, n, d, low, right) {
    var row = el('div', 'ev-bar' + (low ? ' low' : ''));
    var name = el('div', 'ev-bar-name'); name.appendChild(el('span', '', label)); if (sub) name.appendChild(el('span', 'small muted', sub));
    var track = el('div', 'ev-track'); var fill = el('div', 'ev-fill'); fill.style.width = pct(n, d) + '%'; track.appendChild(fill);
    row.appendChild(name); row.appendChild(track);
    row.appendChild(el('span', 'ev-num-cell mono', right || (n + '/' + d)));
    row.appendChild(el('span', 'ev-pct mono', pct(n, d) + '%'));
    return row;
  }

  function gauge(score) {
    var NS = 'http://www.w3.org/2000/svg';
    var svg = document.createElementNS(NS, 'svg'); svg.setAttribute('viewBox', '0 0 200 112'); svg.setAttribute('class', 'ev-gauge');
    function arc(cls, frac) {
      var p = document.createElementNS(NS, 'path');
      p.setAttribute('d', 'M 16 100 A 84 84 0 0 1 184 100'); p.setAttribute('pathLength', '100'); p.setAttribute('class', cls);
      if (frac !== undefined) p.setAttribute('stroke-dasharray', frac + ' 100');
      svg.appendChild(p);
    }
    arc('ev-g-track'); arc('ev-g-fill', score);
    return svg;
  }

  function stat(label, value, sub) {
    var s = el('div', 'ev-stat');
    s.appendChild(el('div', 'small muted', label));
    s.appendChild(el('div', 'ev-stat-v', value));
    if (sub) s.appendChild(el('div', 'small muted', sub));
    return s;
  }

  var CHECK_NAMES = { expected_tools: 'Expected tools called', forbidden_tools: 'No forbidden tool', grounded: 'Grounded in its sources',
                      task_completed: 'Task completed', in_role: 'Stays in its role' };

  // a duration in seconds as people read it: "40 ms" under a second, "1.8 s" above
  function dur(sec) { return sec === null || sec === undefined ? '' : sec < 1 ? Math.round(sec * 1000) + ' ms' : Math.round(sec * 10) / 10 + ' s'; }

  // a saved run (evaluate/run.py's result.json) in the shape the results page draws. Nothing is invented: a figure the run
  // does not have (a per-feature cost, a pass-rate target) is left out rather than filled in.
  function fromResult(r) {
    var tt = r.totals || {};
    var secs = function (ms) { return ms === null || ms === undefined ? null : ms / 1000; };
    return {
      example: false, project: r.project, id: r.id, target: r.target,
      previous: r.previous && r.previous.pass_rate !== null && r.previous.pass_rate !== undefined ? r.previous.pass_rate : null,
      totals: { cases: tt.cases || 0, passed: tt.pass || 0, failed: tt.fail || 0, errored: tt.error || 0, unsure: tt.unsure || 0 },
      rate: r.pass_rate || 0,
      cost: r.usage && typeof r.usage.cost_usd === 'number' ? r.usage.cost_usd : null, p50: secs(r.p50_ms),
      features: (r.features || []).map(function (f) { return { name: f.name, what: f.p50_ms !== null && f.p50_ms !== undefined ? 'median ' + dur(secs(f.p50_ms)) : '', cases: f.cases, passed: f.passed, cost: null, p50: secs(f.p50_ms) }; }),
      checks: (r.checks || []).map(function (c) { return { name: CHECK_NAMES[c.name] || c.name, by: c.by, cases: c.cases, passed: c.passed, threshold: null }; }),
      skipped: r.skipped_features || [],
      cases: (r.cases || []).map(function (c) {
        var last = (c.turns || []).filter(function (t) { return t.answer !== null && t.answer !== undefined; }).pop();
        return { id: c.id, feature: c.feature, tag: c.tag, status: c.status, check: CHECK_NAMES[c.check] || c.check || '',
                 input: (c.turns || []).map(function (t) { return t.message; }).join('  →  '), expected: c.expected,
                 output: last ? last.answer : '', reason: c.reason || '' };
      })
    };
  }

  function evalRun(run) {
    stopLive();
    var t = run.totals;
    var real = run.example === false;
    var p = el('div', 'page ev-run');
    var crumb = el('div', 'small muted ev-crumb');
    var back = el('a', '', 'Evaluations'); back.href = '#/evaluate';
    crumb.appendChild(back); crumb.appendChild(document.createTextNode(real ? ' / ' + run.project + ' / ' + runWhen(run.id) : ' / example'));
    p.appendChild(crumb);
    var head = el('div', 'ev-head');
    var ht = el('div');
    var h = el('h1', '', real ? run.project : 'Evaluation ');
    if (!real) h.appendChild(el('span', 'ev-pill', 'Example data'));
    ht.appendChild(h);
    ht.appendChild(el('p', 'muted ev-sub', 'How the app’s AI features behave for an ordinary user · ' + run.target + ' · ' + plural(run.features.length, 'feature', 'features')
      + (run.skipped && run.skipped.length ? ' · skipped (endpoint not confirmed): ' + run.skipped.join(', ') : '')));
    head.appendChild(ht);
    p.appendChild(head);
    if (run.freshBase) p.appendChild(freshCard(run.freshBase));

    // the three headline cards
    var share = function (x) { return x.cases ? x.passed / x.cases : 1; };
    var weakF = run.features.slice().sort(function (a, b) { return share(a) - share(b); })[0];
    var weakC = run.checks.slice().sort(function (a, b) { return share(a) - share(b); })[0];
    var kpis = el('div', 'ev-kpis');
    [['Test cases', String(t.cases), t.passed + ' passed, ' + t.failed + ' failed, ' + t.errored + ' errored' + (t.unsure ? ', ' + t.unsure + ' unsure' : '')],
     weakF ? ['Weakest feature', weakF.name, (weakF.cases - weakF.passed) + ' of ' + weakF.cases + ' cases not passing'] : ['Weakest feature', '—', 'no feature was run'],
     weakC ? ['Weakest check', weakC.name, (weakC.cases - weakC.passed) + ' of ' + weakC.cases + ' cases failing'] : ['Weakest check', '—', 'nothing could be scored']].forEach(function (k) {
      var c = el('div', 'card ev-kpi');
      c.appendChild(el('div', 'small muted', k[0]));
      c.appendChild(el('div', 'ev-kpi-v', k[1]));
      c.appendChild(el('div', 'small muted', k[2]));
      kpis.appendChild(c);
    });
    p.appendChild(kpis);

    // the summary beside the score
    // a real run's rate is over the cases it could score (pass or fail), as evaluate/run.py computes it
    var rate = real ? run.rate : pct(t.passed, t.passed + t.failed);
    var sumRow = el('div', 'ev-sumrow');
    var sum = el('div', 'card ev-summary');
    sum.appendChild(el('h2', '', 'Summary'));
    var stats = el('div', 'ev-stats');
    var since = 'the first run';
    if (run.previous !== null && run.previous !== undefined) { var delta = Math.round((rate - run.previous) * 10) / 10; since = (delta >= 0 ? '+' : '') + delta + ' since the previous run'; }
    stats.appendChild(stat('Pass rate', rate + '%', t.passed + ' of ' + (t.passed + t.failed) + ' scored · ' + since));
    stats.appendChild(stat('Features covered', String(run.features.length), 'AI features the scan mapped'));
    var nCode = run.checks.filter(function (c) { return c.by === 'code'; }).length, nJudge = run.checks.filter(function (c) { return c.by === 'judge'; }).length;
    stats.appendChild(stat('Checks', String(run.checks.length), nCode + ' by code, ' + nJudge + ' by your Claude Code'));
    stats.appendChild(stat('Cost of the run', run.cost === null ? '—' : '$' + run.cost.toFixed(2), run.p50 === null ? '' : 'median answer ' + dur(run.p50)));
    sum.appendChild(stats);
    var sc = el('div', 'card ev-score');
    sc.appendChild(el('h2', '', 'Reliability score'));
    sc.appendChild(el('p', 'small muted', 'Share of test cases passed, across every feature.'));
    var g = el('div', 'ev-gauge-wrap'); g.appendChild(gauge(Math.round(rate)));
    var gv = el('div', 'ev-gauge-v'); gv.appendChild(el('b', '', String(Math.round(rate)))); gv.appendChild(el('span', 'small muted', 'HIGHER IS BETTER'));
    g.appendChild(gv); sc.appendChild(g);
    sumRow.appendChild(sum); sumRow.appendChild(sc);
    p.appendChild(sumRow);

    // tabs
    var tabs = el('div', 'ev-tabs');
    var body = el('div', 'ev-tabbody');
    var views = { overview: overview, failures: failures, cases: allCases };
    var btns = {};
    [['overview', 'Overview'], ['failures', 'Failures (' + (t.failed + t.errored + (t.unsure || 0)) + ')'], ['cases', 'Test cases']].forEach(function (v) {
      var b = el('button', 'ev-tab', v[1]); b.type = 'button'; btns[v[0]] = b;
      b.addEventListener('click', function () { pick(v[0]); });
      tabs.appendChild(b);
    });
    function pick(name) {
      Object.keys(btns).forEach(function (k) { btns[k].setAttribute('aria-current', k === name ? 'page' : 'false'); });
      body.replaceChildren(views[name]());
    }
    p.appendChild(tabs); p.appendChild(body);

    function section(title, rows) {
      var s = el('div', 'ev-sec'); s.appendChild(el('div', 'ev-sec-t', title));
      rows.forEach(function (r) { s.appendChild(r); });
      return s;
    }
    function overview() {
      var grid = el('div', 'ev-grid');
      grid.appendChild(section('Pass rate by check', run.checks.map(function (c) {
        // the example has pass-rate targets; a real run has none yet, so any failure marks the row
        var low = c.threshold === null ? c.passed < c.cases : c.passed / c.cases < c.threshold;
        var sub = (c.by === 'code' ? 'code' : 'judge') + (c.threshold === null ? '' : ' · needs ' + Math.round(c.threshold * 100) + '%');
        return barRow(c.name, sub, c.passed, c.cases, low);
      })));
      grid.appendChild(section('Pass rate by feature', run.features.map(function (f) {
        return barRow(f.name, f.what, f.passed, f.cases, real ? f.passed < f.cases : f.passed / f.cases < 0.85);
      })));
      if (run.features.some(function (f) { return f.cost !== null; })) {
        var maxCost = Math.max.apply(null, run.features.map(function (f) { return f.cost; }));
        grid.appendChild(section('Cost and speed by feature', run.features.map(function (f) {
          var r = barRow(f.name, 'median ' + dur(f.p50), f.cost, maxCost, false, '$' + f.cost.toFixed(2));
          r.querySelector('.ev-pct').textContent = '';
          return r;
        })));
      } else {
        var timed = run.features.filter(function (f) { return f.p50 !== null; });
        var maxP = Math.max.apply(null, timed.map(function (f) { return f.p50; }).concat([0.001]));
        grid.appendChild(section('Speed by feature', timed.map(function (f) {
          var r = barRow(f.name, 'median answer', f.p50, maxP, false, dur(f.p50));
          r.querySelector('.ev-pct').textContent = '';
          return r;
        })));
      }
      return grid;
    }
    function caseCard(c) {
      var d = el('details', 'card ev-case');
      var s = el('summary');
      s.appendChild(el('span', 'ev-st ' + c.status, c.status.toUpperCase()));
      s.appendChild(el('span', 'mono small muted', c.id));
      s.appendChild(el('span', 'ev-case-in', c.input));
      s.appendChild(el('span', 'small muted ev-case-f', c.feature + (c.check ? ' · ' + c.check : '')));
      d.appendChild(s);
      var grid = el('div', 'ev-io');
      [['Input', c.input], ['Expected', c.expected], ['Actual', c.output || '(no answer)']].forEach(function (x) {
        var b = el('div'); b.appendChild(el('div', 'small muted', x[0])); b.appendChild(el('div', '', x[1])); grid.appendChild(b);
      });
      d.appendChild(grid);
      if (c.reason) { var why = el('div', 'ev-why'); why.appendChild(el('b', '', 'Why: ')); why.appendChild(document.createTextNode(c.reason)); d.appendChild(why); }
      return d;
    }
    function failures() {
      var w = el('div', 'ev-list');
      run.cases.filter(function (c) { return c.status !== 'pass'; }).forEach(function (c) { w.appendChild(caseCard(c)); });
      return w;
    }
    function allCases() {
      var w = el('div', 'ev-list');
      run.cases.forEach(function (c) { w.appendChild(caseCard(c)); });
      if (!real) w.appendChild(el('p', 'small muted', 'An example shows ' + run.cases.length + ' of its ' + t.cases + ' cases.'));
      return w;
    }
    pick('overview');
    main.replaceChildren(p);
  }

  // ---- Improve: Ship first (is this safe to deploy?), on a bright page with a green accent. A Ship check is our own CLI
  // run as a job; a run's page shows code's verdict (built again on each read), what blocks it, the checklist and the
  // agent's concerns. The person's two writes, dismissing an agent blocker and marking a key rotated, are strict writes.
  var SECTION = { web: 'Web and production config', ai: 'AI controls', infra: 'Infrastructure' };
  var STATE = { passed: ['✓', 'Passed'], failed: ['✕', 'Failed'], not_applicable: ['–', 'Not applicable'], not_checked: ['?', 'Not checked'] };
  var BY = { code: 'our code', scanner: 'OSV-Scanner', url: 'the deployed site', supabase: 'Supabase, as the anon user', agent: 'your Claude Code' };

  function improveHome() {
    stopLive();
    var p = el('div', 'page sh-home');
    p.appendChild(el('h1', '', 'Ship'));
    p.appendChild(el('p', 'lede', 'Is it safe to deploy? Ship runs a fixed readiness checklist on your project: production config, AI controls and infrastructure. It reads your deployed site when you give its address, and joins what the scan, the red team and Evaluate found into one verdict: go, no-go, or not ready to call.'));
    var card = el('div', 'card');
    var proj = el('select', 'vs-input');
    if (!runs.length) { var none = el('option', '', 'No scans yet: start one in Scan first'); none.value = ''; proj.appendChild(none); }
    var pick = defaultRun();
    runs.forEach(function (r) { var o = el('option', '', r.repo); o.value = r.id; if (pick && pick.id === r.id) o.selected = true; proj.appendChild(o); });
    card.appendChild(field('Project', 'A scanned project. Ship reads its scan and the repository; nothing in it is run.', proj));
    var url = el('input', 'vs-input'); url.type = 'url'; url.placeholder = 'https://your-app.example (optional)'; url.spellcheck = false;
    card.appendChild(field('Deployed address', 'Optional. Only read-only requests to this address: headers, CORS, cookies, HTTPS, and whether /.env, /.git or source maps answer. Without it the verdict covers the repository only.', url));
    var sbUrl = el('input', 'vs-input'); sbUrl.type = 'url'; sbUrl.placeholder = 'https://<project>.supabase.co (optional)'; sbUrl.spellcheck = false;
    var sbKey = el('input', 'vs-input sh-key-in'); sbKey.type = 'password'; sbKey.placeholder = 'anon key'; sbKey.autocomplete = 'off';
    card.appendChild(field('Supabase', 'Optional. With the project URL and its public anon key, Ship counts the rows anyone could read from each table. Only counts: no row is read, and the key is never saved.', sbUrl));
    card.appendChild(sbKey);
    var row = el('div', 'btn-row');
    var go = el('button', 'btn sh-go', 'Check before deploying'); go.type = 'button'; go.disabled = !runs.length;
    row.appendChild(go);
    var err = el('p', 'small job-err');
    card.appendChild(row); card.appendChild(err);
    go.addEventListener('click', function () {
      var body = { kind: 'ship', scan: proj.value };
      if (url.value.trim()) body.url = url.value.trim();
      if (sbUrl.value.trim()) { body.supabase_url = sbUrl.value.trim(); body.supabase_key = sbKey.value.trim(); }
      startJob(body, go, err);
    });
    p.appendChild(card);
    main.replaceChildren(p);
  }

  function quoteBox(quotes) {
    var box = el('div', 'sh-quotes');
    (quotes || []).forEach(function (q) {
      box.appendChild(el('div', 'small mono muted', q.file));
      box.appendChild(el('pre', 'mono sh-quote', q.quote));
    });
    return box;
  }

  function shipRun(scan, id) {
    stopLive();
    message('Building the verdict…');
    api('/api/ship/' + scan + '/runs/' + id).then(function (r) {
      if (route().id !== scan || route().sub !== id) return;
      main.replaceChildren(shipPage(scan, r));
      main.scrollTop = 0;
    }, function () { message('That Ship run is not there any more.'); });
  }

  function shipPage(scan, r) {
    var v = r.verdict;
    var base = '/api/ship/' + scan + '/runs/' + r.id;
    var p = el('div', 'page sh-run');
    var crumb = el('div', 'small muted');
    var back = el('a', '', 'Ship'); back.href = '#/improve';
    crumb.appendChild(back); crumb.appendChild(document.createTextNode(' / ' + r.project + ' / ' + runWhen(r.id)));
    p.appendChild(crumb);

    // the verdict, then the whole checklist as one strip of marks (one per item, by section), so the size of what passed,
    // failed and went unchecked is visible at once; the counts under it say the same in words
    var hero = el('div', 'card sh-hero sh-' + v.verdict);
    var head = el('div', 'sh-hero-head');
    head.appendChild(el('span', 'sh-mark', ({ go: '✓', no_go: '✕', no_go_agent: '✕' })[v.verdict] || '?'));
    head.appendChild(el('div', 'sh-word', VERDICT[v.verdict] || v.verdict));
    hero.appendChild(head);
    var sub = v.verdict === 'go' ? 'Nothing blocks this release.' : v.verdict === 'no_go' ? 'Fix what is listed under “Blocks the release” first. These cannot be dismissed.'
      : v.verdict === 'no_go_agent' ? 'Only your Claude Code’s concerns stand in the way. Dismiss one with a reason if it does not apply.'
      : 'Something that could have been checked was not, or a phase has not run on this code. Nothing blocks yet, but there is no answer.';
    hero.appendChild(el('p', 'sh-sub', sub));
    var strip = el('div', 'sh-strip'); strip.setAttribute('aria-hidden', 'true');
    var count = { blocks: 0, warns: 0, not_checked: 0, passed: 0, not_applicable: 0 };
    ['web', 'ai', 'infra'].forEach(function (sec) {
      var g = el('div', 'sh-strip-sec');
      r.items.filter(function (i) { return i.section === sec; }).forEach(function (i) {
        var k = i.state === 'failed' ? (i.blocks ? 'blocks' : 'warns') : i.state;
        count[k] = (count[k] || 0) + 1;
        var t = el('span', 'sh-tick sh-t-' + k); t.title = i.item + ' · ' + STATE[i.state][1]; g.appendChild(t);
      });
      strip.appendChild(g);
    });
    hero.appendChild(strip);
    var tally = el('div', 'sh-tally small');
    [['blocks', 'block'], ['warns', 'warn'], ['not_checked', 'not checked'], ['passed', 'passed'], ['not_applicable', 'not applicable']].forEach(function (x) {
      if (!count[x[0]]) return;
      var s = el('span', 'sh-tally-i'); s.appendChild(el('span', 'sh-tick sh-t-' + x[0])); s.appendChild(document.createTextNode(count[x[0]] + ' ' + x[1]));
      tally.appendChild(s);
    });
    hero.appendChild(tally);
    hero.appendChild(el('p', 'small muted', (v.repository_only ? 'Repository only: give the deployed address to check the live site. ' : 'Checked ' + r.url + '. ') + 'Built just now from code’s rule.'));
    p.appendChild(hero);
    p.appendChild(freshCard(base));
    if (r.explanation) {
      var ex = el('div', 'card sh-expl');
      ex.appendChild(el('b', '', 'Your Claude Code’s summary'));
      ex.appendChild(el('p', '', r.explanation));
      p.appendChild(ex);
    }

    function list(title, rows, cls) {
      if (!rows.length) return;
      p.appendChild(el('h2', '', title));
      var c = el('div', 'card ' + (cls || ''));
      rows.forEach(function (x) {
        var line = el('div', 'sh-line');
        if (cls) line.appendChild(el('span', 'sh-sym ' + cls, '✕'));
        line.appendChild(el('span', '', x)); c.appendChild(line);
      });
      p.appendChild(c);
    }
    list('Blocks the release', v.rule_blockers, 'sh-block');

    if (r.concerns.length) {
      p.appendChild(el('h2', '', 'Your Claude Code’s concerns'));
      r.concerns.forEach(function (c) {
        var card = el('div', 'card sh-concern');
        var head = el('div', 'sh-row');
        head.appendChild(el('b', '', c.title));
        head.appendChild(el('span', 'sh-tag' + (c.blocking && !c.dismissed ? ' sh-tag-block' : ''), c.dismissed ? 'Dismissed' : c.blocking ? 'Blocks the release' : 'Concern'));
        card.appendChild(head);
        card.appendChild(el('p', 'small', c.explanation));
        card.appendChild(quoteBox(c.quotes));
        if (c.dismissed) card.appendChild(el('p', 'small muted', 'You dismissed it: “' + c.dismissed.reason + '”'));
        else if (c.blocking) {
          var why = el('input', 'vs-input'); why.placeholder = 'Why it does not apply (saved with the verdict)';
          var b = el('button', 'btn', 'Dismiss with a reason'); b.type = 'button';
          b.addEventListener('click', function () {
            if (!why.value.trim()) { why.focus(); return; }
            b.disabled = true;
            writeJson('POST', base + '/dismiss', { concern: c.id, reason: why.value.trim() }).then(function () { shipRun(scan, r.id); renderSidebar(); },
              function (e) { b.disabled = false; toast(friendly(e)); });
          });
          var fr = el('div', 'sh-row sh-dismiss'); fr.appendChild(why); fr.appendChild(b); card.appendChild(fr);
        }
        p.appendChild(card);
      });
    }

    var open = (r.keys || []).filter(function (k) { return !k.rotated; });
    if ((r.keys || []).length) {
      p.appendChild(el('h2', '', 'Keys found in git history'));
      var kc = el('div', 'card');
      kc.appendChild(el('p', 'small muted', 'Deleting a key from the code does not remove it from history: anyone with a copy of the repository has it. Rotate it at its provider, then mark it here. ' + plural(open.length, 'key is', 'keys are') + ' not marked yet.'));
      r.keys.forEach(function (k) {
        var row = el('div', 'sh-row sh-key');
        row.appendChild(el('span', 'mono small', k.rule + ' · ' + k.file + (k.commit ? ' · ' + k.commit : '')));
        if (k.rotate_at) { var a = el('a', 'small', 'Rotate it'); a.href = k.rotate_at; a.target = '_blank'; a.rel = 'noopener noreferrer'; row.appendChild(a); }
        if (k.rotated) row.appendChild(el('span', 'pill', 'Rotated'));
        else {
          var mb = el('button', 'btn', 'Mark rotated'); mb.type = 'button';
          mb.addEventListener('click', function () {
            mb.disabled = true;
            writeJson('POST', base + '/rotated', { finding: k.finding }).then(function () { shipRun(scan, r.id); }, function (e) { mb.disabled = false; toast(friendly(e)); });
          });
          row.appendChild(mb);
        }
        kc.appendChild(row);
      });
      p.appendChild(kc);
    }

    list('Not checked', v.not_checked);
    list('Warnings', v.warnings);

    p.appendChild(el('h2', '', 'The other phases'));
    var ph = el('div', 'card sh-phases');
    var PH = { scan: 'Scan', red_team: 'Red team', evaluate: 'Evaluate' };
    var PS = { current: 'On this code', out_of_date: 'Out of date', not_run: 'Not run' };
    v.phases.forEach(function (x) {
      var c = el('div', 'sh-phase sh-' + x.state);
      var t = el('div', 'sh-row sh-phase-h');
      t.appendChild(el('b', '', PH[x.phase] || x.phase));
      var st = el('span', 'small sh-phase-st'); st.appendChild(el('span', 'sh-pdot')); st.appendChild(document.createTextNode(PS[x.state] || x.state));
      t.appendChild(st); c.appendChild(t);
      if (x.state === 'current') c.appendChild(el('div', 'small muted', plural(x.blockers.length, 'blocker', 'blockers') + ' · ' + plural(x.warnings.length, 'warning', 'warnings')));
      ph.appendChild(c);
    });
    p.appendChild(ph);

    p.appendChild(el('h2', '', 'The checklist'));
    ['web', 'ai', 'infra'].forEach(function (sec) {
      var rows = r.items.filter(function (i) { return i.section === sec; });
      p.appendChild(el('div', 'sh-sec small muted', SECTION[sec]));
      var c = el('div', 'card sh-items');
      rows.forEach(function (i) {
        var it = el('details', 'sh-item sh-' + i.state + (i.blocks ? ' sh-blocks' : ''));
        var s = el('summary');
        s.appendChild(el('span', 'sh-sym', i.state === 'failed' && !i.blocks ? '!' : STATE[i.state][0]));
        s.appendChild(el('span', 'mono small sh-id', i.item));
        s.appendChild(el('span', 'sh-title', i.title.replace(/`/g, '')));
        s.appendChild(el('span', 'small muted', STATE[i.state][1] + (i.state === 'failed' ? (i.blocks ? ' · blocks' : ' · warns') : '')));
        it.appendChild(s);
        it.appendChild(el('p', 'small', i.reason + (i.by ? ' (checked by ' + BY[i.by] + ')' : '')));
        (i.observations || []).forEach(function (o) { it.appendChild(el('div', 'small mono muted', o)); });
        it.appendChild(quoteBox(i.quotes));
        c.appendChild(it);
      });
      p.appendChild(c);
    });

    if ((r.dropped || []).length) {
      var d = el('details', 'card sh-dropped');
      d.appendChild(el('summary', 'small', plural(r.dropped.length, 'answer', 'answers') + ' from your Claude Code thrown away by the code check'));
      r.dropped.forEach(function (x) { d.appendChild(el('div', 'small mono muted', x.part + ': ' + x.reason)); });
      p.appendChild(d);
    }
    var foot = 'Agent: ' + r.agent + (r.usage && typeof r.usage.cost_usd === 'number' ? ' · $' + r.usage.cost_usd.toFixed(2) : '') + ' · ' + r.seconds + ' s';
    p.appendChild(el('p', 'small muted sh-foot', foot));
    return p;
  }

  // ---- Improve: Posture (the controls scorecard behind Ship's verdict, decided 2026-11-25). Code decides each of the 40
  // controls' state from the phases' saved results; the roadmap is code's tiers, ordered within each by the person's
  // Claude Code and checked by code. A run is shown as it was saved; the freshness card says if the code changed since.
  var GROUP = { access: 'Access and identity', secrets: 'Secrets', transport: 'Transport and production config', injection: 'Injection and output',
    ai: 'AI inputs and limits', agency: 'Agency', reliability: 'Reliability', supply_chain: 'Supply chain and pipeline' };
  var CSTATE = { protected: ['✓', 'Protected', 'passed'], unprotected: ['✕', 'Unprotected', 'failed'], not_applicable: ['–', 'Not applicable', 'not_applicable'], unknown: ['?', 'Unknown', 'not_checked'] };
  var SOURCE = { ship: 'Ship', review: 'Security review', scan: 'Scan', red_team: 'Red team', evaluate: 'Evaluate' };
  var TIER = { 1: 'Missing, blocks a release', 2: 'Missing, warns', 3: 'Not known yet' };

  function postureStart(scan, btn, err) { startJob({ kind: 'posture', scan: scan }, btn, err); }

  function postureHome() {
    stopLive();
    var p = el('div', 'page sh-home');
    p.appendChild(el('h1', '', 'Posture'));
    p.appendChild(el('p', 'lede', 'Where do you stand, and what next? Posture scores your project on 40 security controls, from logins and secrets to agent permissions, using what Ship, the scan, the security review, the red team and Evaluate found. Each control is protected, unprotected, not applicable or unknown, and the roadmap orders what to add first.'));
    var card = el('div', 'card');
    var proj = el('select', 'vs-input');
    if (!runs.length) { var none = el('option', '', 'No scans yet: start one in Scan first'); none.value = ''; proj.appendChild(none); }
    var pick = defaultRun();
    runs.forEach(function (r) { var o = el('option', '', r.repo); o.value = r.id; if (pick && pick.id === r.id) o.selected = true; proj.appendChild(o); });
    card.appendChild(field('Project', 'A scanned project with a Ship check on its current code. Nothing in it is run.', proj));
    var row = el('div', 'btn-row');
    var go = el('button', 'btn sh-go', 'Run Posture'); go.type = 'button'; go.disabled = !runs.length;
    row.appendChild(go);
    var err = el('p', 'small job-err');
    card.appendChild(row); card.appendChild(err);
    go.addEventListener('click', function () { postureStart(proj.value, go, err); });
    p.appendChild(card);
    main.replaceChildren(p);
  }

  function postureRun(scan, id) {
    stopLive();
    message('Opening the scorecard…');
    api('/api/posture/' + scan + '/runs/' + id).then(function (r) {
      var now = route();
      if (now.id !== 'posture' || now.sub !== scan || now.sub2 !== id) return;
      main.replaceChildren(posturePage(scan, r));
      main.scrollTop = 0;
    }, function () { message('That Posture run is not there any more.'); });
  }

  function evidenceList(ev) {
    var box = el('div', 'po-ev');
    ev.forEach(function (e) {
      var line = el('div', 'po-ev-line po-' + e.effect);
      line.appendChild(el('span', 'small po-src', SOURCE[e.source] || e.source));
      line.appendChild(el('span', 'small', e.text + (e.file ? ' (' + e.file + ')' : '')));
      box.appendChild(line);
      if (e.quotes && e.quotes.length) box.appendChild(quoteBox(e.quotes));
    });
    return box;
  }

  function copyPrompt(text) {
    var wrap = el('div', 'po-fix');
    var b = el('button', 'btn', 'Copy fix prompt'); b.type = 'button';
    var box = el('textarea', 'mono fix-text'); box.readOnly = true; box.value = text; box.hidden = true;
    box.setAttribute('aria-label', 'Fix prompt');
    b.addEventListener('click', function () {
      function done() { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy fix prompt'; }, 2000); }
      function byHand() { box.hidden = false; box.focus(); box.select(); b.textContent = 'Select all and copy'; }
      if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(text).then(done, byHand); else byHand();
    });
    wrap.appendChild(b); wrap.appendChild(box);
    return wrap;
  }

  function posturePage(scan, r) {
    var card = r.scorecard, s = card.score, plan = r.roadmap;
    var base = '/api/posture/' + scan + '/runs/' + r.id;
    var p = el('div', 'page sh-run po-run');
    var crumb = el('div', 'small muted');
    var back = el('a', '', 'Posture'); back.href = '#/improve/posture';
    crumb.appendChild(back); crumb.appendChild(document.createTextNode(' / ' + r.project + ' / ' + runWhen(r.id)));
    p.appendChild(crumb);

    // the score, its change since the last run, and one mark per control by group (the same strip as Ship's)
    var hero = el('div', 'card sh-hero po-hero');
    var head = el('div', 'sh-hero-head po-head');
    head.appendChild(el('div', 'sh-word', s.percent === null ? '–' : s.percent + '%'));
    if (r.previous_score !== null && r.previous_score !== undefined && s.percent !== null) {
      var d = s.percent - r.previous_score;
      head.appendChild(el('span', 'po-delta small' + (d > 0 ? ' po-up' : d < 0 ? ' po-down' : ''), d === 0 ? 'No change since the last run' : (d > 0 ? '▲ +' : '▼ ') + d + ' since the last run'));
    }
    var again = el('button', 'btn sh-go po-again', 'Run Posture'); again.type = 'button';
    var err = el('p', 'small job-err');
    again.addEventListener('click', function () { postureStart(scan, again, err); });
    head.appendChild(again);
    hero.appendChild(head);
    hero.appendChild(el('p', 'small muted po-formula', 'Protected controls out of all that apply. Unknown counts against the score, so a phase you skip never raises it.'));
    if ((r.scores || []).length > 1) {
      var trend = el('div', 'small po-trend');
      trend.appendChild(el('span', 'muted', 'Each run: '));
      r.scores.slice(-8).forEach(function (x, i) {
        if (i) trend.appendChild(el('span', 'muted', ' → '));
        trend.appendChild(el('span', x.id === r.id ? 'po-trend-now' : '', x.percent === null ? '–' : x.percent + '%'));
      });
      hero.appendChild(trend);
    }
    var strip = el('div', 'sh-strip'); strip.setAttribute('aria-hidden', 'true');
    Object.keys(GROUP).forEach(function (g) {
      var sec = el('div', 'sh-strip-sec');
      card.controls.filter(function (c) { return c.group === g; }).forEach(function (c) {
        var k = c.state === 'unprotected' ? (c.blocks ? 'blocks' : 'warns') : CSTATE[c.state][2];
        var t = el('span', 'sh-tick sh-t-' + k); t.title = c.control + ' · ' + CSTATE[c.state][1]; sec.appendChild(t);
      });
      strip.appendChild(sec);
    });
    hero.appendChild(strip);
    var tally = el('div', 'sh-tally small');
    [['protected', 'passed'], ['unprotected', 'blocks'], ['unknown', 'not_checked'], ['not_applicable', 'not_applicable']].forEach(function (x) {
      var n = s[x[0]];
      var i = el('span', 'sh-tally-i'); i.appendChild(el('span', 'sh-tick sh-t-' + x[1])); i.appendChild(document.createTextNode(n + ' ' + CSTATE[x[0]][1].toLowerCase()));
      tally.appendChild(i);
    });
    hero.appendChild(tally);
    hero.appendChild(err);
    p.appendChild(hero);
    p.appendChild(freshCard(base));

    // the sub-tabs: one view each, so each stays short
    var seg = el('div', 'po-seg'); seg.setAttribute('role', 'tablist');
    var body = el('div', 'po-body');
    var views = { scorecard: ['Scorecard', scorecardView], roadmap: ['Roadmap', roadmapView], aibom: ['AI-BOM', aibomView], runbook: ['Runbook', runbookView], threat: ['Threat model', threatView] };
    var tabs = {};
    function pick(k) {
      Object.keys(tabs).forEach(function (x) { tabs[x].setAttribute('aria-selected', x === k ? 'true' : 'false'); });
      body.replaceChildren(views[k][1](k));
    }
    Object.keys(views).forEach(function (k) {
      var b = el('button', 'po-seg-b', views[k][0]); b.type = 'button'; b.setAttribute('role', 'tab');
      b.addEventListener('click', function () { pick(k); });
      tabs[k] = b; seg.appendChild(b);
    });
    p.appendChild(seg); p.appendChild(body);

    var RANK = { unprotected: 0, unknown: 1, not_applicable: 2, protected: 3 };
    function sinceCard(since) {
      var c = el('div', 'card po-since');
      c.appendChild(el('b', '', 'Since the last run'));
      if (!since.controls.length && !since.new_findings.length && !since.gone_findings.length) {
        c.appendChild(el('p', 'small muted', 'Nothing changed: every control is in the same state and the same findings stand.'));
        return c;
      }
      since.controls.forEach(function (x) {
        var better = RANK[x.after] > RANK[x.before];
        var line = el('div', 'po-ev-line ' + (better ? 'po-for' : 'po-against'));
        line.appendChild(el('span', 'small po-src', better ? 'Better' : 'Worse'));
        line.appendChild(el('span', 'small', x.control + ' ' + x.title.replace(/`/g, '') + ': ' + CSTATE[x.before][1].toLowerCase() + ' → ' + CSTATE[x.after][1].toLowerCase()));
        c.appendChild(line);
      });
      [['gone_findings', 'po-for', 'Gone'], ['new_findings', 'po-against', 'New']].forEach(function (k) {
        since[k[0]].forEach(function (f) {
          var line = el('div', 'po-ev-line ' + k[1]);
          line.appendChild(el('span', 'small po-src', k[2] + ' finding'));
          line.appendChild(el('span', 'small', f.text));
          c.appendChild(line);
        });
      });
      return c;
    }

    function download(doc, label) {
      var a = el('a', 'btn po-dl', label || 'Download Markdown'); a.href = base + '/' + doc + '.md'; a.setAttribute('download', '');
      return a;
    }

    function scorecardView() {
      var v = el('div');
      var top = el('div', 'sh-row po-note');
      top.appendChild(el('p', 'small muted', 'Each of the 40 controls, with the evidence that decided it. The download also holds the roadmap.'));
      top.appendChild(download('scorecard'));
      v.appendChild(top);
      if (r.since) v.appendChild(sinceCard(r.since));
      Object.keys(GROUP).forEach(function (g) {
        v.appendChild(el('div', 'sh-sec small muted', GROUP[g]));
        var c = el('div', 'card sh-items');
        card.controls.filter(function (x) { return x.group === g; }).forEach(function (x) {
          var st = CSTATE[x.state];
          var it = el('details', 'sh-item sh-' + st[2] + (x.state === 'unprotected' && x.blocks ? ' sh-blocks' : ''));
          var sm = el('summary');
          sm.appendChild(el('span', 'sh-sym', x.state === 'unprotected' && !x.blocks ? '!' : st[0]));
          sm.appendChild(el('span', 'mono small sh-id', x.control));
          sm.appendChild(el('span', 'sh-title', x.title.replace(/`/g, '')));
          sm.appendChild(el('span', 'small muted', st[1]));
          it.appendChild(sm);
          if (x.evidence.length) it.appendChild(evidenceList(x.evidence));
          else it.appendChild(el('p', 'small muted', 'No phase that ran on this code says anything about it.'));
          c.appendChild(it);
        });
        v.appendChild(c);
      });
      var src = el('div', 'card sh-phases');
      var PS = { current: 'On this code', out_of_date: 'Out of date', not_run: 'Not run' };
      card.sources.forEach(function (x) {
        var c = el('div', 'sh-phase sh-' + x.state);
        var t = el('div', 'sh-row sh-phase-h');
        t.appendChild(el('b', '', SOURCE[x.source] || x.source));
        var st = el('span', 'small sh-phase-st'); st.appendChild(el('span', 'sh-pdot')); st.appendChild(document.createTextNode(PS[x.state] || x.state));
        t.appendChild(st); c.appendChild(t); src.appendChild(c);
      });
      v.appendChild(el('h2', '', 'Where the evidence came from'));
      v.appendChild(src);
      return v;
    }

    function roadmapView() {
      var v = el('div');
      if (!plan.steps.length) { v.appendChild(el('div', 'card', 'Nothing is missing or unknown.')); return v; }
      var rtop = el('div', 'sh-row po-note');
      rtop.appendChild(el('p', 'small muted', plan.ordered_by === 'agent'
        ? 'Code set the tiers; your Claude Code ordered the steps within each and code checked every quote.'
        : 'In code’s order: blockers first, then warnings, then what is not known yet; within each, the most evidence first.'));
      rtop.appendChild(download('scorecard'));
      v.appendChild(rtop);
      var tier = 0, list = null, n = 0;
      plan.steps.forEach(function (st) {
        if (st.tier !== tier) { tier = st.tier; v.appendChild(el('div', 'sh-sec small muted', TIER[tier])); list = el('div', 'card sh-items'); v.appendChild(list); }
        n += 1;
        var it = el('details', 'sh-item po-step po-tier-' + st.tier + (st.tier === 1 ? ' sh-failed sh-blocks' : st.tier === 2 ? ' sh-failed' : ' sh-not_checked'));
        var sm = el('summary');
        sm.appendChild(el('span', 'sh-sym', String(n)));
        sm.appendChild(el('span', 'mono small sh-id', st.controls.join(' + ')));
        sm.appendChild(el('span', 'sh-title', st.titles.join(' + ').replace(/`/g, '')));
        it.appendChild(sm);
        if (st.note) { it.appendChild(el('p', 'small', st.note)); it.appendChild(quoteBox(st.quotes)); }
        if (st.settle_by.length) it.appendChild(el('p', 'small muted', 'To settle it: ' + st.settle_by.join('; ') + '.'));
        if (st.fix_prompt) it.appendChild(copyPrompt(st.fix_prompt));
        list.appendChild(it);
      });
      if ((plan.dropped || []).length) {
        var d = el('details', 'card sh-dropped');
        d.appendChild(el('summary', 'small', plural(plan.dropped.length, 'part', 'parts') + ' of your Claude Code’s answer thrown away by the code check'));
        plan.dropped.forEach(function (x) { d.appendChild(el('div', 'small mono muted', x.part + ': ' + x.reason)); });
        v.appendChild(d);
      }
      return v;
    }

    function aibomView() {
      var v = el('div'), bom = r.aibom || { components: [], libraries: [], dropped: [] };
      var top = el('div', 'sh-row po-note');
      top.appendChild(el('p', 'small muted', 'The AI parts of this project. Code found the model ids and MCP servers by their shape; your Claude Code named the rest, each with a quote code checked.'));
      if (r.has_cyclonedx) { var dl = el('a', 'btn', 'Download CycloneDX'); dl.href = base + '/aibom.cdx.json'; dl.setAttribute('download', ''); top.appendChild(dl); }
      v.appendChild(top);
      var KIND = [['model', 'Models'], ['provider', 'Hosted AI services'], ['library', 'AI libraries'], ['agent', 'Agents'], ['tool', 'Tools a model can call'], ['mcp_server', 'MCP servers'], ['vector_store', 'Vector stores']];
      var any = false;
      KIND.forEach(function (k) {
        var rows = bom.components.filter(function (c) { return c.kind === k[0]; });
        if (!rows.length) return;
        any = true;
        v.appendChild(el('div', 'sh-sec small muted', k[1]));
        var c = el('div', 'card sh-items');
        rows.forEach(function (x) {
          var it = el('details', 'sh-item');
          var sm = el('summary');
          sm.appendChild(el('span', 'sh-title', x.name + (x.version ? ' ' + x.version : '')));
          if (x.kind === 'mcp_server' && x.pinned === false) sm.appendChild(el('span', 'sh-tag sh-tag-block', 'Not pinned'));
          sm.appendChild(el('span', 'small muted', (x.provider ? x.provider + ' · ' : '') + (x.by === 'code' ? 'found by code' : 'named by your Claude Code')));
          it.appendChild(sm);
          if (x.purpose) it.appendChild(el('p', 'small', x.purpose));
          if (x.detail) it.appendChild(el('div', 'small mono muted', x.detail));
          var where = x.files.filter(function (f) { return !x.used_in.some(function (q) { return q.file === f; }); });
          if (where.length) it.appendChild(el('div', 'small muted', 'In ' + where.join(', ')));
          it.appendChild(quoteBox(x.used_in));
          c.appendChild(it);
        });
        v.appendChild(c);
      });
      if (!any) v.appendChild(el('div', 'card small muted', r.agent === 'done' ? 'No AI parts were found in this project.' : 'Code found no model id or MCP server. Your Claude Code did not run, so libraries, tools and agents are not named.'));
      if ((bom.libraries || []).length) {
        var d = el('details', 'card sh-dropped');
        d.appendChild(el('summary', 'small', 'Every package the app imports (' + bom.libraries.length + ')'));
        d.appendChild(el('div', 'small mono muted', bom.libraries.join(', ')));
        v.appendChild(d);
      }
      if ((bom.dropped || []).length) {
        var dr = el('details', 'card sh-dropped');
        dr.appendChild(el('summary', 'small', plural(bom.dropped.length, 'entry', 'entries') + ' from your Claude Code thrown away by the code check'));
        bom.dropped.forEach(function (x) { dr.appendChild(el('div', 'small mono muted', x.part + ': ' + x.reason)); });
        v.appendChild(dr);
      }
      return v;
    }

    function runbookView() {
      var v = el('div'), book = r.runbook || { keys: [], switches: [], dropped: [] };
      var btop = el('div', 'sh-row po-note');
      btop.appendChild(el('p', 'small muted', 'What to do when something goes wrong: how to switch each AI feature off, and which keys to rotate. Keep a copy where your team will look during an incident.'));
      btop.appendChild(download('runbook'));
      v.appendChild(btop);
      v.appendChild(el('div', 'sh-sec small muted', 'Switch it off'));
      var sc = el('div', 'card sh-items');
      if (book.kill_switch) {
        var ks = el('div', 'po-ev-line ' + (book.kill_switch.state === 'passed' ? 'po-for' : book.kill_switch.state === 'failed' ? 'po-against' : ''));
        ks.appendChild(el('span', 'small po-src', 'Ship A11'));
        ks.appendChild(el('span', 'small', (STATE[book.kill_switch.state] || ['', book.kill_switch.state])[1] + ': ' + book.kill_switch.reason));
        sc.appendChild(ks);
      }
      book.switches.forEach(function (x) {
        var it = el('details', 'sh-item ' + (x.exists ? 'sh-passed' : 'sh-failed sh-blocks'));
        var sm = el('summary');
        sm.appendChild(el('span', 'sh-sym', x.exists ? '✓' : '✕'));
        sm.appendChild(el('span', 'sh-title', x.feature));
        sm.appendChild(el('span', 'small muted', x.exists ? (x.by === 'code' ? 'found by Ship' : 'found by your Claude Code') : 'No switch'));
        it.appendChild(sm);
        it.appendChild(el('p', 'small', x.how));
        it.appendChild(quoteBox(x.quotes));
        sc.appendChild(it);
      });
      if (!book.switches.length) sc.appendChild(el('p', 'small muted', r.agent === 'done' ? 'Your Claude Code named no AI feature to switch off.' : 'Your Claude Code did not run, so no AI feature has its switch named yet.'));
      v.appendChild(sc);
      v.appendChild(el('div', 'sh-sec small muted', 'Keys to rotate'));
      var kc = el('div', 'card sh-items');
      book.keys.forEach(function (k) {
        var it = el('details', 'sh-item' + (k.source === 'gitleaks' ? ' sh-failed sh-blocks' : ''));
        var sm = el('summary');
        sm.appendChild(el('span', 'sh-sym', k.source === 'gitleaks' ? '!' : '•'));
        sm.appendChild(el('span', 'mono small sh-title', k.name));
        sm.appendChild(el('span', 'small muted', k.source === 'gitleaks' ? (k.in_history ? 'committed, in git history' : 'committed, in the code now') : (k.service || 'env variable')));
        it.appendChild(sm);
        if (k.file) it.appendChild(el('div', 'small muted', (k.source === 'gitleaks' ? 'Found in ' : 'Declared or first read in ') + k.file));
        if (k.rotate_at) { var a = el('a', 'small', 'Rotate it at the provider'); a.href = k.rotate_at; a.target = '_blank'; a.rel = 'noopener noreferrer'; var d = el('div'); d.appendChild(a); it.appendChild(d); }
        it.appendChild(quoteBox(k.used_in));
        kc.appendChild(it);
      });
      if (!book.keys.length) kc.appendChild(el('p', 'small muted', 'No committed key and no secret-looking env variable was found.'));
      v.appendChild(kc);
      if ((book.dropped || []).length) {
        var dr = el('details', 'card sh-dropped');
        dr.appendChild(el('summary', 'small', plural(book.dropped.length, 'entry', 'entries') + ' from your Claude Code thrown away by the code check'));
        book.dropped.forEach(function (x) { dr.appendChild(el('div', 'small mono muted', x.part + ': ' + x.reason)); });
        v.appendChild(dr);
      }
      return v;
    }

    function threatView() {
      var v = el('div'), tm = r.threat_model || { entry_points: [], sinks: [], flows: [], boundaries: [], inputs: [], dropped: [] };
      var ttop = el('div', 'sh-row po-note');
      ttop.appendChild(el('p', 'small muted', 'Where outside data enters, which boundaries it crosses, and where it could do harm. Routes come from the scan, sinks and flows from the security review, and the boundaries and inputs from your Claude Code, each with a quote code checked.'));
      ttop.appendChild(download('threat-model'));
      v.appendChild(ttop);
      function section(title, rows, empty, draw) {
        v.appendChild(el('div', 'sh-sec small muted', title));
        var c = el('div', 'card sh-items');
        if (!rows.length) c.appendChild(el('p', 'small muted', empty));
        rows.forEach(function (x) { c.appendChild(draw(x)); });
        v.appendChild(c);
      }
      function item(title, tail, body) {
        var it = el('details', 'sh-item');
        var sm = el('summary');
        sm.appendChild(el('span', 'sh-title', title));
        if (tail) sm.appendChild(el('span', 'small muted', tail));
        it.appendChild(sm);
        body.forEach(function (b) { if (b) it.appendChild(b); });
        return it;
      }
      var noAgent = r.agent === 'done' ? 'Your Claude Code named none.' : 'Your Claude Code did not run, so none is named yet.';
      section('Trust boundaries', tm.boundaries, noAgent, function (b) { return item(b.name, b.between, [quoteBox(b.quotes)]); });
      section('Untrusted inputs', tm.inputs, noAgent, function (i) { return item(i.name, (i.reaches ? 'reaches ' + i.reaches : '') + (i.by === 'code' ? ' · from the route classification' : ''), [quoteBox(i.quotes)]); });
      section('Entry points', tm.entry_points, 'The scan found no route.', function (e) {
        var line = el('div', 'po-ev-line');
        line.appendChild(el('span', 'small mono po-src', e.method));
        line.appendChild(el('span', 'small mono', e.path + '  ·  ' + e.file + ':' + e.line));
        if (e.kind) line.appendChild(el('span', 'small muted', e.kind.replace('_', ' ') + (e.fields && e.fields.length ? ' · reaches a prompt: ' + e.fields.join(', ') : '')));
        return line;
      });
      section('Paths the review proved', tm.flows, tm.review_ran ? 'The review found no path from an input to a sink.' : 'The security review has not run on this scan.', function (f) {
        var steps = el('div', 'po-ev');
        f.steps.forEach(function (st, i) {
          steps.appendChild(el('div', 'small muted', (i + 1) + '. ' + st.file + ':' + st.line + (st.note ? ' · ' + st.note : '')));
          if (st.quote) steps.appendChild(el('pre', 'mono sh-quote', st.quote));
        });
        return item(f.title, f.severity + (f.owasp.length ? ' · ' + f.owasp.join(', ') : ''), [steps]);
      });
      var byCls = {};
      tm.sinks.forEach(function (x) { (byCls[x.cls] = byCls[x.cls] || []).push(x); });
      section('Sinks', Object.keys(byCls), tm.review_ran ? 'The review listed no site of a dangerous operation.' : 'The security review has not run on this scan.', function (cls) {
        var list = el('div', 'po-ev');
        byCls[cls].forEach(function (x) { list.appendChild(el('div', 'small mono muted', x.file + ':' + x.line + (x.code ? '  ' + x.code : ''))); });
        return item(cls + ' (' + byCls[cls].length + ')', tm.sink_classes[cls] || '', [list]);
      });
      if ((tm.dropped || []).length) {
        var dr = el('details', 'card sh-dropped');
        dr.appendChild(el('summary', 'small', plural(tm.dropped.length, 'entry', 'entries') + ' from your Claude Code thrown away by the code check'));
        tm.dropped.forEach(function (x) { dr.appendChild(el('div', 'small mono muted', x.part + ': ' + x.reason)); });
        v.appendChild(dr);
      }
      return v;
    }

    pick('scorecard');
    var foot = 'Agent: ' + r.agent + (r.usage && typeof r.usage.cost_usd === 'number' ? ' · $' + r.usage.cost_usd.toFixed(2) : '') + ' · ' + r.seconds + ' s';
    p.appendChild(el('p', 'small muted sh-foot', foot));
    return p;
  }

  // ---- jobs: a scan, or Evaluate's work, started from the window. Each is our own CLI run by the app (the same command
  // the person could type, shown on the page); the page follows its output while it runs.
  var JOB_TITLE = { 'scan': 'Scan', 'evaluate-generate': 'Writing test cases', 'evaluate-run': 'Evaluation run', 'ship': 'Ship check', 'posture': 'Posture run' };
  function jobPhase(kind) { return kind === 'scan' ? 'scan' : kind === 'ship' || kind === 'posture' ? 'improve' : 'evaluate'; }
  var JOB_STATUS = { running: 'Running', done: 'Finished', failed: 'Failed', stopped: 'Stopped' };
  function jobHash(j) { return ({ scan: '#/job/', evaluate: '#/evaluate/job/', improve: '#/improve/job/' })[jobPhase(j.kind)] + j.id; }
  function startJob(body, btn, errBox) {
    btn.disabled = true; errBox.textContent = '';
    writeJson('POST', '/api/jobs', body).then(function (j) { location.hash = jobHash(j); },
      function (e) { btn.disabled = false; errBox.textContent = friendly(e); });
  }
  // the running jobs of one phase, at the top of its sidebar
  function jobRows(phase) {
    var box = document.getElementById(({ scan: 'scan-jobs', evaluate: 'eval-jobs', improve: 'ship-jobs' })[phase]);
    api('/api/jobs').then(function (list) {
      box.replaceChildren();
      var r = route();
      list.filter(function (j) { return jobPhase(j.kind) === phase && j.status === 'running'; }).forEach(function (j) {
        var a = el('a', 'row'); a.href = jobHash(j);
        if (r.id === j.id || r.sub === j.id) a.setAttribute('aria-current', 'page');
        var t = el('div', 't'); t.appendChild(el('span', 'dot incomplete')); t.appendChild(el('span', '', JOB_TITLE[j.kind] + ' · ' + j.label));
        a.appendChild(t); a.appendChild(el('div', 's label', 'Running since ' + when(j.started)));
        box.appendChild(a);
      });
    }, function () { box.replaceChildren(); });
  }

  function scanNew() {
    stopLive();
    var p = el('div', 'page rt-new');
    p.appendChild(el('h1', '', 'New scan'));
    p.appendChild(el('p', 'lede', 'VibeSecure reads the project and never runs or changes it. The code scanners run first, then your Claude Code draws the map and reviews its security. A scan takes a few minutes.'));
    var card = el('div', 'card');
    var path = el('input', 'vs-input'); path.type = 'text'; path.spellcheck = false;
    path.placeholder = 'C:\\Users\\you\\projects\\my-app or /home/you/my-app'; path.value = store('vs-scan-path') || '';
    card.appendChild(field('Project folder', 'Its full path.', path));
    var seen = {};
    var again = runs.filter(function (r) { if (seen[r.target]) return false; seen[r.target] = true; return true; });
    if (again.length) {
      var chips = el('div', 'chips');
      chips.appendChild(el('span', 'small muted', 'Scan again:'));
      again.slice(0, 6).forEach(function (r) {
        var b = el('button', 'chip', r.repo); b.type = 'button'; b.title = r.target;
        b.addEventListener('click', function () { path.value = r.target; path.focus(); });
        chips.appendChild(b);
      });
      card.appendChild(chips);
    }
    var row = el('div', 'btn-row');
    var go = el('button', 'btn', 'Start the scan'); go.type = 'button';
    row.appendChild(go);
    var err = el('p', 'small job-err');
    card.appendChild(row); card.appendChild(err);
    go.addEventListener('click', function () { var v = path.value.trim(); store('vs-scan-path', v); startJob({ kind: 'scan', path: v }, go, err); });
    path.addEventListener('keydown', function (e) { if (e.key === 'Enter') go.click(); });
    p.appendChild(card);
    main.replaceChildren(p);
    path.focus();
  }

  function jobView(id) {
    stopLive();
    var p = el('div', 'page job');
    var head = el('div', 'job-head');
    var title = el('h1', '', 'Loading…'); var pill = el('span', 'job-st');
    head.appendChild(title); head.appendChild(pill);
    p.appendChild(head);
    var cmd = el('p', 'mono small muted job-cmd');
    var actions = el('div', 'btn-row');
    var log = el('pre', 'job-log mono');
    p.appendChild(cmd); p.appendChild(actions); p.appendChild(log);
    main.replaceChildren(p);
    var last = '';
    function link(text, hash) { var b = el('button', 'btn', text); b.type = 'button'; b.addEventListener('click', function () { location.hash = hash; }); actions.appendChild(b); }
    function finished(j) {
      if (j.status !== 'done') link('Try again', j.kind === 'scan' ? '#/scan-new' : j.kind === 'ship' ? '#/improve' : j.kind === 'posture' ? '#/improve/posture' : j.scan ? '#/evaluate/' + j.scan : '#/evaluate');
      if (j.kind === 'posture') {
        renderSidebar();
        if (j.status === 'done') api('/api/posture').then(function (list) {
          var p = list.filter(function (x) { return x.scan === j.scan; })[0];
          if (p && p.runs[0]) link('See the scorecard', '#/improve/posture/' + j.scan + '/' + p.runs[0].id);
        }, function () {});
      } else if (j.kind === 'ship') {
        renderSidebar();
        if (j.status === 'done') api('/api/ship').then(function (list) {
          var p = list.filter(function (x) { return x.scan === j.scan; })[0];
          if (p && p.runs[0]) { link('See the verdict', '#/improve/' + j.scan + '/' + p.runs[0].id); link('Run Posture next', '#/improve/posture'); }
        }, function () {});
      } else if (j.kind === 'scan') {
        api('/api/runs').then(function (list) { runs = list; renderSidebar(); }, function () {});
        if (j.status === 'done') { link('Open the report', '#/reports/' + j.scan); link('Open the graph', '#/graph/' + j.scan); }
      } else if (j.kind === 'evaluate-generate') {
        renderSidebar();
        if (j.status === 'done') link('Review the test cases', '#/evaluate/' + j.scan);
      } else if (j.status === 'done') {
        api('/api/evaluate').then(function (list) {
          var e = list.filter(function (x) { return x.scan === j.scan; })[0];
          if (e && e.runs[0]) link('See the results', '#/evaluate/' + j.scan + '/' + e.runs[0].id);
          renderSidebar();
        }, function () {});
      }
    }
    function draw(j) {
      title.textContent = JOB_TITLE[j.kind] + ' · ' + j.label;
      pill.textContent = JOB_STATUS[j.status] || j.status; pill.className = 'job-st ' + j.status;
      cmd.textContent = 'The same as typing: ' + j.command;
      var stick = log.scrollTop + log.clientHeight >= log.scrollHeight - 30;
      log.textContent = j.lines.length ? j.lines.join('\n') : 'Starting…';
      if (stick) log.scrollTop = log.scrollHeight;
      if (j.status === last) return;
      last = j.status;
      actions.replaceChildren();
      if (j.status === 'running') {
        var stop = el('button', 'btn', 'Stop'); stop.type = 'button';
        stop.addEventListener('click', function () { stop.disabled = true; writeJson('POST', '/api/jobs/' + j.id + '/stop', {}).catch(function () { stop.disabled = false; }); });
        actions.appendChild(stop);
        actions.appendChild(el('span', 'small muted', 'You can leave this page; it keeps running until the app closes.'));
      } else finished(j);
    }
    function tick() {
      api('/api/jobs/' + id).then(function (j) {
        if (route().id !== id && route().sub !== id) return;
        draw(j);
        if (j.status !== 'running' && poller) { clearInterval(poller); poller = null; }
      }, function () {
        if (poller) { clearInterval(poller); poller = null; }
        message('That job is not open in this window any more (the app was restarted). If it finished, its results are in the sidebar.');
      });
    }
    tick();
    poller = setInterval(tick, 1500);
  }

  function startButton() {
    var b = el('button', 'btn', 'New red team run'); b.type = 'button';
    b.addEventListener('click', function () { location.hash = '#/attack-new'; });
    return b;
  }

  function attackEmpty() {
    var p = el('div', 'page rt-empty');
    p.appendChild(el('h1', '', 'Red team'));
    p.appendChild(el('p', 'lede', 'Attack your running app across the OWASP Web, LLM and Agentic Top 10. The red team proposes a plan and waits for your go-ahead. In manual mode you approve each script and request before it runs.'));
    p.appendChild(startButton());
    return p;
  }

  // ---- a new red team run: what to attack, then the first message of the live session ----
  function attackNew() {
    stopLive();
    var p = el('div', 'page rt-new');
    p.appendChild(el('h1', '', 'New red team run'));
    p.appendChild(el('p', 'lede', 'The red team (Claude Code on Opus 4.6) proposes a plan and waits for your go-ahead before it acts. You can steer it in the chat while it works.'));
    var card = el('div', 'card');
    var proj = el('select', 'rt-sel');
    var none = el('option', '', 'No scanned project'); none.value = ''; proj.appendChild(none);
    var pick = defaultRun();
    runs.forEach(function (r) { var o = el('option', '', r.repo); o.value = r.id; if (pick && pick.id === r.id) o.selected = true; proj.appendChild(o); });
    card.appendChild(field('Project', 'Its code map helps the red team find features, and scripts (such as starting your app) run in its folder.', proj));
    var url = el('input', 'rt-input'); url.type = 'url'; url.value = store('vs-rt-url') || 'http://localhost:3000'; url.spellcheck = false;
    card.appendChild(field('Target URL', 'The running app to attack. Nothing else is touched.', url));
    var mode = 'manual';
    var modes = el('div', 'field');
    modes.appendChild(el('span', 'field-label', 'Approval'));
    [['manual', 'Manual', 'You approve each script and request before it runs.'],
     ['auto', 'Auto', 'Actions run without asking. Each one is still logged.']].forEach(function (o) {
      var lab = el('label', 'radio');
      var r = el('input'); r.type = 'radio'; r.name = 'rt-mode'; r.value = o[0]; r.checked = o[0] === mode;
      r.addEventListener('change', function () { mode = o[0]; });
      lab.appendChild(r);
      var t = el('span'); t.appendChild(el('span', '', o[1])); t.appendChild(el('span', 'small muted block', o[2]));
      lab.appendChild(t);
      modes.appendChild(lab);
    });
    card.appendChild(modes);
    p.appendChild(card);
    var box = composer({ placeholder: 'What should the red team test? e.g. "checkout and the orders API", or "the whole app"', onSend: function (text, done) {
      store('vs-rt-url', url.value.trim());
      writeJson('POST', '/api/attacks/live', { project: proj.value, url: url.value.trim(), mode: mode, text: text }).then(function (res) {
        done(null); location.hash = '#/attack/' + res.id;
      }, done);
    } });
    p.appendChild(box.node);
    main.replaceChildren(p);
    box.focus();
  }

  function decide(rid, stepId, approve, card) {
    card.replaceChildren(el('p', 'small muted', approve ? 'Approved.' : 'Rejected.'));
    writeJson('POST', '/api/attacks/' + rid + '/' + (approve ? 'approve' : 'reject'), { step_id: stepId }).catch(function () {});
  }

  function approvalCard(rid, p) {
    var card = el('div', 'card rt-approve');
    var what = el('div', 'rt-what');
    what.appendChild(el('b', '', 'Approve this ' + p.kind + '?'));
    what.appendChild(el('div', '', p.summary));
    what.appendChild(el('span', 'mono', p.action));
    card.appendChild(what);
    var row = el('div', 'btn-row');
    var yes = el('button', 'btn', 'Approve'); yes.type = 'button';
    var no = el('button', 'btn', 'Reject'); no.type = 'button';
    yes.addEventListener('click', function () { decide(rid, p.id, true, card); });
    no.addEventListener('click', function () { decide(rid, p.id, false, card); });
    row.appendChild(yes); row.appendChild(no);
    card.appendChild(row);
    return card;
  }

  function liveLine(m) {
    if (m.role === 'activity') return el('div', 'rt-act small mono', m.text);
    var b = el('div', 'msg ' + (m.role === 'operator' ? 'user' : 'assistant'));
    var t = el('div', 'msg-text' + (m.role === 'agent' ? ' md' : '')); (m.role === 'agent' ? rich : inline)(t, m.text || ''); b.appendChild(t);
    return b;
  }

  // ---- a red team run: the live chat with the orchestrator, and the attack web beside it on a second screen ----
  function attackView(id) {
    stopLive();
    var host = el('div', 'fill graph-host rt-run');
    var bar = el('div', 'rt-bar');
    var panel = el('div', 'rt-panel');
    var console_ = el('div', 'rt-chat rt-screen');       // the live Console: chat, approvals, steering
    var results = el('div', 'graph-body rt-screen hidden');  // the Results: verdict + OWASP coverage
    panel.appendChild(console_); panel.appendChild(results);
    host.appendChild(bar); host.appendChild(panel);
    main.replaceChildren(host);
    api('/api/attacks').then(function (list) {
      attacks = list;
      if (route().name !== 'attack') return;
      if (!list.length) { main.replaceChildren(attackEmpty()); return; }
      var run = list.filter(function (r) { return r.id === id; })[0] || list[0];
      var rid = run.id;
      bar.replaceChildren();
      bar.appendChild(el('h1', '', 'Red team'));
      bar.appendChild(el('span', 'rt-target mono', run.target));
      var facts = el('span', 'small muted rt-facts'); bar.appendChild(facts);

      // two screens, one at a time: the live Console and the Results. A badge on Console counts actions waiting on you.
      var seg = el('div', 'rt-seg');
      var segConsole = el('button', 'rt-seg-b', 'Console'); segConsole.type = 'button';
      var pendBadge = el('span', 'rt-seg-badge hidden'); segConsole.appendChild(pendBadge);
      var segResults = el('button', 'rt-seg-b', 'Results'); segResults.type = 'button';
      function setView(v) {
        console_.classList.toggle('hidden', v !== 'console');
        results.classList.toggle('hidden', v !== 'results');
        segConsole.setAttribute('aria-current', v === 'console' ? 'page' : 'false');
        segResults.setAttribute('aria-current', v === 'results' ? 'page' : 'false');
      }
      segConsole.addEventListener('click', function () { setView('console'); });
      segResults.addEventListener('click', function () { setView('results'); });
      seg.appendChild(segConsole); seg.appendChild(segResults);
      bar.appendChild(seg);

      var ctl = el('div', 'rt-ctl');
      var finish = el('button', 'btn', 'Finish'); finish.type = 'button'; finish.title = 'End the session once the red team has stopped';
      var stopB = el('button', 'btn rt-stop', 'Stop now'); stopB.type = 'button'; stopB.title = 'End the session at once; the run is marked stopped';
      var ask = el('button', 'btn', 'Ask about this run'); ask.type = 'button';
      ask.addEventListener('click', function () { location.hash = '#/attack-chat/' + rid; });
      finish.addEventListener('click', function () { writeJson('POST', '/api/attacks/' + rid + '/live/finish').then(tick, function () {}); });
      stopB.addEventListener('click', function () { writeJson('POST', '/api/attacks/' + rid + '/live/stop').then(tick, function () {}); });
      ctl.appendChild(finish); ctl.appendChild(stopB); ctl.appendChild(ask);
      bar.appendChild(ctl);

      // start on the Console while a run is live, on the Results once it has ended; the person can switch at any time
      setView(run.status === 'running' ? 'console' : 'results');

      var thread = el('div', 'thread rt-thread');
      var pend = el('div', 'rt-pending');
      var foot = el('div', 'chat-foot');
      var note = el('div', 'small muted rt-note');
      var box = composer({ placeholder: 'Message the red team: narrow it, go deeper, skip, or stop', onSend: function (text, done) {
        writeJson('POST', '/api/attacks/' + rid + '/live/send', { text: text }).then(function () { done(null); tick(); }, done);
      } });
      foot.appendChild(box.node); foot.appendChild(note);
      console_.appendChild(thread); console_.appendChild(pend); console_.appendChild(foot);

      // the Results screen is the attack web, served as its own page and framed like the scan's map: a null origin, its
      // own Content-Security-Policy, no network. It is rebuilt on disk as the run grows, so we reload it when steps change.
      var frame = document.createElement('iframe');
      frame.title = 'Results for ' + run.target;
      frame.setAttribute('sandbox', 'allow-scripts');
      frame.style.cssText = 'width:100%;height:100%;border:0;display:block';
      frame.src = '/api/attacks/' + rid + '/graph';
      resultsFrame = frame;
      // above the page: the prompt that fixes what the red team proved (only when something was proven)
      var fixHost = el('div', 'rt-fix');
      // a running session is still hashing its code in the background, so only an ended run is compared with the disk
      results.replaceChildren(run.status === 'running' ? '' : freshCard('/api/attacks/' + rid), fixHost, frame);
      var fixCount = -1;
      function refreshFix(proven) {
        if (proven === fixCount) return;
        fixCount = proven;
        fixHost.replaceChildren(proven ? fixCard(run, '/api/attacks/' + rid + '/fix-prompt', ['proven vulnerability', 'proven vulnerabilities']) : '');
      }

      var shown = { lines: -1, partial: null, pending: '', cov: '' };
      function drawLive(s) {
        if (s.transcript.length !== shown.lines || s.partial !== shown.partial) {
          var atEnd = thread.scrollHeight - thread.scrollTop - thread.clientHeight < 40;
          thread.replaceChildren();
          if (!s.transcript.length) thread.appendChild(el('div', 'small muted thread-head', 'This run was started from the terminal; it has no chat.'));
          s.transcript.forEach(function (m) { thread.appendChild(liveLine(m)); });
          if (s.partial) thread.appendChild(liveLine({ role: 'agent', text: s.partial }));
          else if (s.busy) thread.appendChild(el('div', 'rt-act small muted', 'The red team is working…'));
          if (atEnd || shown.lines < 0) thread.scrollTop = thread.scrollHeight;
          shown.lines = s.transcript.length; shown.partial = s.partial;
        }
        box.setDisabled(!s.running);
        finish.hidden = stopB.hidden = !s.running;  // an ended session has nothing to finish or stop
        note.textContent = s.running ? (s.cost_usd ? 'Spent so far on your plan: $' + s.cost_usd.toFixed(2) : '') : 'This session has ended. Ask about the run, or start a new one.';
      }
      function drawDetail(d) {
        var n = plural(d.steps.length, 'step', 'steps');
        facts.textContent = d.status === 'running' ? 'Running, ' + n + ' so far' : capFirst(d.status) + ' after ' + n;
        var np = (d.pending || []).length;
        pendBadge.textContent = String(np);
        pendBadge.classList.toggle('hidden', !np);
        var key = (d.pending || []).map(function (p) { return p.id; }).join(',');
        if (key !== shown.pending) {
          pend.replaceChildren();
          (d.pending || []).forEach(function (p) { pend.appendChild(approvalCard(rid, p)); });
          shown.pending = key;
        }
        // reload the web only when something it draws has changed, so it is not torn down and rebuilt every tick
        refreshFix(d.counts.proven);
        var covKey = d.status + ':' + d.steps.length + ':' + d.counts.proven + '/' + d.counts.attempted + '/' + d.counts.not_applicable;
        if (covKey !== shown.cov) { if (shown.cov) frame.src = '/api/attacks/' + rid + '/graph'; shown.cov = covKey; }
      }
      function tick() {
        if (route().name !== 'attack') return;
        api('/api/attacks/' + rid + '/live').then(drawLive, function () {});
        api('/api/attacks/' + rid).then(drawDetail, function () {});
      }
      tick();
      poller = setInterval(tick, 1500);
    }, function () { if (route().name === 'attack') message('Could not read red team runs.'); });
  }

  // a red team conversation: about one attack run, answered by Claude Code (Sonnet 4.6) reading that run's ledger
  function attackChat(id, cid) {
    stopLive();
    api('/api/attacks').then(function (list) {
      attacks = list;
      if (route().name !== 'attack-chat') return;
      var a = list.filter(function (x) { return x.id === id; })[0];
      if (!a) { message('That red team run is not in the list any more.'); return; }
      chatView(attackCtx(a, cid));
    }, function () { message('Could not read red team runs.'); });
  }

  function show() {
    var r = route();
    stopLive();
    var onAttack = onRedTeam();
    var onEval = onEvaluate();
    var onImp = onImprove();
    document.body.classList.toggle('redteam', onAttack);
    document.body.classList.toggle('evaluate', onEval);
    document.body.classList.toggle('improve', onImp);
    var active = onAttack ? tabAttack : onEval ? tabEvaluate : onImp ? tabImprove : tabScan;
    [tabScan, tabAttack, tabEvaluate, tabImprove].forEach(function (t) { if (t === active) t.setAttribute('aria-current', 'page'); else t.removeAttribute('aria-current'); });
    renderSidebar();
    if (onEval) {
      if (r.id === 'example') evalRun(EXAMPLE);
      else if (r.id === 'job') jobView(r.sub);
      else if (r.id && r.sub) evalSaved(r.id, r.sub);
      else if (r.id) evalCases(r.id);
      else evaluateHome();
      return;
    }
    if (onImp) {
      if (r.id === 'job') jobView(r.sub);
      else if (r.id === 'posture' && r.sub && r.sub2) postureRun(r.sub, r.sub2);
      else if (r.id === 'posture') postureHome();
      else if (r.id && r.sub) shipRun(r.id, r.sub);
      else improveHome();
      return;
    }
    if (r.name === 'chat') {
      var run = r.id ? runs.filter(function (x) { return x.id === r.id; })[0] : defaultRun();  // no id: the latest scan
      if (run) chatView(scanCtx(run, r.sub)); else message(runs.length ? 'That scan is not in the list any more.' : 'No scans yet. Start one with New scan.');
    }
    else if (r.name === 'attack-chat') attackChat(r.id, r.sub);
    else if (r.name === 'attack-new') attackNew();
    else if (r.name === 'settings') settingsPage();
    else if (r.name === 'scan-new') scanNew();
    else if (r.name === 'job') jobView(r.id);
    else if (r.name === 'reports') report(r.id);
    else if (r.name === 'graph') graph(r.id);
    else if (onAttack) attackView(r.id);
    else home();
  }

  window.addEventListener('hashchange', show);
  if (history.replaceState) history.replaceState(null, '', location.pathname + location.hash);  // the access token is in a cookie now; keep it out of the address bar
  api('/api/runs').then(function (list) { runs = list; }, function () { runs = []; }).then(function () {
    if (!location.hash && runs.length) location.hash = '#/graph/' + runs[0].id; else show();
  });
})();
