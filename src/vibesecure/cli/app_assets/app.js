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
    var id = activeRunId(); location.hash = id ? '#/chat/' + id : '#/home';
  });
  // the mark goes to the phase's own start: the scan's home, or the red team's attack path
  document.getElementById('agent').addEventListener('click', function (e) { if (onRedTeam()) { e.preventDefault(); location.hash = '#/attack'; } });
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
    return { name: parts[0] || 'home', id: parts[1] || '', sub: parts[2] || '' };
  }
  function currentRun() { var r = route(); return r.id; }
  function onRedTeam() { var n = route().name; return n === 'attack' || n === 'attack-chat' || n === 'attack-new'; }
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
        row.title = a.target + ' — ' + a.counts.proven + ' proven, ' + a.counts.attempted + ' attempted';
        if (r.name === 'attack' && a.id === current) row.setAttribute('aria-current', 'page');
        var t = el('div', 't');
        t.appendChild(el('span', 'dot ' + (a.counts.proven ? 'issues_found' : a.status === 'running' ? 'incomplete' : 'no_issues_found')));
        t.appendChild(el('span', '', a.target));
        row.appendChild(t);
        row.appendChild(el('div', 's label', a.mode + ' · ' + when(a.date)));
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
    navScan.classList.toggle('hidden', red);
    navRed.classList.toggle('hidden', !red);
    var st = document.getElementById('nav-settings');
    if (r.name === 'settings') st.setAttribute('aria-current', 'page'); else st.removeAttribute('aria-current');
    if (red) { renderRedSidebar(); return; }
    renderConversations();

    reportsList.replaceChildren();
    if (!runs.length) reportsList.appendChild(el('div', 'empty-note label', 'No scans yet. Run vibesecure scan.'));
    runs.forEach(function (run) {
      var a = el('a', 'row');
      a.href = '#/reports/' + run.id;
      a.title = run.repo + ' — ' + run.text;
      if (r.name === 'reports' && r.id === run.id) a.setAttribute('aria-current', 'page');
      var t = el('div', 't');
      t.appendChild(el('span', 'dot ' + run.status));
      t.appendChild(el('span', '', run.repo));
      a.appendChild(t);
      a.appendChild(el('div', 's label', when(run.date)));
      reportsList.appendChild(a);
    });
    graphsList.replaceChildren();
    if (!runs.length) graphsList.appendChild(el('div', 'empty-note label', 'No scans yet. Run vibesecure scan.'));
    runs.forEach(function (run) {
      var a = el('a', 'row');
      a.href = '#/graph/' + run.id;
      a.title = run.repo + ' — ' + run.text;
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

  // the conversations sidebar list, for whichever phase is showing: the scan's or the red team's
  function renderConversations() {
    if (onRedTeam()) { renderRedSidebar(); return; }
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
      ? 'Ask about your latest scan: ' + run.repo + '.'
      : 'No scans yet. Run vibesecure scan on a project and it will show up here.'));
    var box = composer({ placeholder: 'Ask about this scan', disabled: !run, onSend: function (text, done) { send(scanCtx(run, ''), text, '', done); } });
    inner.appendChild(box.node);
    if (run) {
      var open = el('button', 'btn', 'Open the graph');
      open.type = 'button'; open.style.marginTop = '18px';
      open.addEventListener('click', function () { location.hash = '#/graph/' + run.id; });
      inner.appendChild(open);
    }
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
    var run = runs.filter(function (r) { return r.id === id; })[0];
    if (!run) { message(runs.length ? 'That report is not in the list any more.' : 'No scans yet.'); return; }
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
    var bar = el('div', 'toolbar');
    var search = el('input', 'search'); search.type = 'search'; search.placeholder = 'Search findings, files'; search.setAttribute('aria-label', 'Search findings');
    var timer = null;
    search.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { state.q = search.value; state.shown = PAGE; draw(); }, 150); });
    bar.appendChild(search);
    page.appendChild(bar);
    page.appendChild(listHost);

    if (verdict.did_not_run && verdict.did_not_run.length) {
      page.appendChild(el('h2', '', 'Did not run'));
      var c = el('div', 'card');
      verdict.did_not_run.forEach(function (d) { c.appendChild(el('div', 'small', d)); });
      page.appendChild(c);
    }
    draw();
    return page;
  }

  // Fixing is done by the person's own coding agent: VibeSecure never writes to their project. The prompt is built by
  // code on the server from the findings; here it is only fetched and copied.
  function fixCard(run) {
    var card = el('div', 'card fix-card');
    card.hidden = true;
    api('/api/runs/' + run.id + '/fix-prompt').then(function (res) {
      if (!res || !res.count) return;
      card.hidden = false;
      var text = el('div');
      text.appendChild(el('b', '', 'Fix these with your coding agent'));
      text.appendChild(el('p', 'small muted', 'One prompt covering ' + plural(res.count, 'finding', 'findings') + '. Paste it into Claude Code, Cursor or any coding agent opened on this project. VibeSecure never changes your code itself.'));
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
    var bits = [f.check_id, f.fix_type ? 'fix: ' + f.fix_type : '', f.needs_verification ? 'needs a person to confirm' : '', f.confidence ? 'confidence ' + Math.round(f.confidence * 100) + '%' : ''].filter(Boolean);
    body.appendChild(el('p', 'small muted', bits.join('  ·  ')));
    d.appendChild(body);
    if (run) d.addEventListener('contextmenu', function (e) {
      if (e.target.closest('.find-ask')) return;  // the question box keeps the browser's own menu (paste)
      e.preventDefault();
      openMenu(e, [{ label: 'Ask agent about this', run: function () { askAbout(d, f, run); } }]);
    });
    return d;
  }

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
    var bt = el('div', 'msg-text'); inline(bt, m.text || ''); b.appendChild(bt);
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
      var text = el('div', 'msg-text'); live.appendChild(text); var raw = '';
      live.appendChild(el('div', 'msg-by small muted', chat.route === 'launch' ? 'Claude Code, started by VibeSecure' : 'VibeSecure · your API key'));
      host.appendChild(live);
      stream = new EventSource(base + '/chats/' + cid + '/stream');
      stream.onmessage = function (e) {
        var ev; try { ev = JSON.parse(e.data); } catch (x) { return; }
        if (ev.delta) { raw += ev.delta; inline(text, raw); thread.scrollTop = thread.scrollHeight; }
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
  tabScan.addEventListener('click', function () { if (onRedTeam()) location.hash = runs[0] ? '#/graph/' + runs[0].id : '#/home'; });
  tabAttack.addEventListener('click', function () { if (!onRedTeam()) location.hash = '#/attack'; });

  function startButton() {
    var b = el('button', 'btn', 'New red team run'); b.type = 'button';
    b.addEventListener('click', function () { location.hash = '#/attack-new'; });
    return b;
  }

  function attackEmpty() {
    var p = el('div', 'page rt-empty');
    p.appendChild(el('h1', '', 'Red team'));
    p.appendChild(el('p', 'lede', 'Attack your running app across the OWASP Web, LLM and Agentic Top 10: one feature, several features together, or the whole app. You tell the red team what to test in a chat; it proposes a plan, waits for your go-ahead, and in manual mode you approve each script and request before it runs.'));
    p.appendChild(startButton());
    return p;
  }

  // ---- a new red team run: what to attack, then the first message of the live session ----
  function attackNew() {
    stopLive();
    var p = el('div', 'page rt-new');
    p.appendChild(el('h1', '', 'New red team run'));
    p.appendChild(el('p', 'lede', 'Say what to test: one feature, several features together, or the whole app. The red team (Claude Code on Opus 4.6) proposes a plan first and waits for you before it acts. You can steer it in the chat while it works.'));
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
    [['manual', 'Manual', 'You approve each script and request before it runs. The default.'],
     ['auto', 'Auto', 'Actions run without asking; every one is still logged on the attack path.']].forEach(function (o) {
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
    var t = el('div', 'msg-text'); inline(t, m.text || ''); b.appendChild(t);
    if (m.role === 'agent') b.appendChild(el('div', 'msg-by small muted', 'Red team · Claude Code (Opus 4.6)'));
    return b;
  }

  // ---- the result of a run: a verdict, then OWASP coverage grouped by outcome, each category opening to its steps ----
  // Grouped by what happened, not drawn as a chain: the steps are independent probes, so a graph of them invents a path
  // that isn't there. Reads only the run detail the app already has on disk, so a finished run shows without re-running.
  var COV_GROUPS = [
    ['proven', 'Vulnerabilities proven', 'bad'],
    ['attempted', 'Probed · app withstood', 'ok'],
    ['not_applicable', 'Not applicable', 'mut'],
    ['not_attempted', 'Not attempted', 'idle'],
  ];
  var STEP_OUTCOME = {
    succeeded: ['Proven', 'bad'], failed: ['Withstood', 'ok'],
    blocked: ['Blocked', 'mut'], error: ['Could not run', 'warn'], pending: ['Pending', 'mut'],
  };

  function stepRow(st) {
    var row = el('div', 'rt-step');
    var o = STEP_OUTCOME[st.outcome] || ['', 'mut'];
    if (o[0]) row.appendChild(el('span', 'rt-badge ' + o[1], o[0]));
    var bodyEl = el('div', 'rt-step-body');
    bodyEl.appendChild(el('div', 'rt-step-sum', st.summary));
    if (st.detail) bodyEl.appendChild(el('div', 'rt-step-detail small muted', st.detail));
    row.appendChild(bodyEl);
    return row;
  }

  function catRow(cat, steps) {
    if (!steps.length) {
      var flat = el('div', 'rt-cat rt-cat-flat');
      flat.appendChild(el('span', 'rt-chip mono', cat.id));
      flat.appendChild(el('span', 'rt-cat-name', cat.name));
      return flat;
    }
    var d = el('details', 'rt-cat');
    var sum = el('summary', 'rt-cat-sum');
    sum.appendChild(el('span', 'rt-chip mono', cat.id));
    sum.appendChild(el('span', 'rt-cat-name', cat.name));
    sum.appendChild(el('span', 'rt-cat-count small muted', plural(steps.length, 'step', 'steps')));
    d.appendChild(sum);
    steps.forEach(function (st) { d.appendChild(stepRow(st)); });
    return d;
  }

  function coverageView(d) {
    var wrap = el('div', 'rt-cov');
    var c = d.counts;
    var total = c.proven + c.attempted + c.not_applicable + c.not_attempted;
    var probed = c.proven + c.attempted;
    var running = d.status === 'running';

    var hero = el('div', 'rt-verdict ' + (c.proven ? 'bad' : (probed ? 'ok' : 'idle')));
    hero.appendChild(el('div', 'rt-verdict-head', c.proven
      ? plural(c.proven, 'vulnerability proven', 'vulnerabilities proven')
      : (running ? 'Nothing proven yet' : 'Nothing proven')));
    var sub = probed
      ? probed + ' of ' + total + ' OWASP areas probed' + (c.proven ? '' : ' — all withstood')
      : (running ? 'Probing not started yet' : 'No areas probed');
    hero.appendChild(el('div', 'rt-verdict-sub small muted', sub));
    var where = d.scope === 'repo' ? 'the whole app' : (d.focus || d.scope);
    hero.appendChild(el('div', 'rt-verdict-where small muted', where + ' · ' + d.mode + ' mode · ' + d.status));
    wrap.appendChild(hero);

    var byCat = {};
    (d.steps || []).forEach(function (s) {
      (s.owasp || []).forEach(function (o) { (byCat[o] = byCat[o] || []).push(s); });
    });
    var byStatus = { proven: [], attempted: [], not_applicable: [], not_attempted: [] };
    (d.coverage || []).forEach(function (cat) { if (byStatus[cat.status]) byStatus[cat.status].push(cat); });

    COV_GROUPS.forEach(function (g) {
      var rows = byStatus[g[0]];
      if (!rows.length) return;
      var sect = el('details', 'rt-group');
      sect.open = g[0] === 'proven' || g[0] === 'attempted';  // the quiet groups start collapsed
      var head = el('summary', 'rt-group-head');
      head.appendChild(el('span', 'rt-dot ' + g[2]));
      head.appendChild(el('span', 'rt-group-label', g[1]));
      head.appendChild(el('span', 'rt-group-count small muted', String(rows.length)));
      sect.appendChild(head);
      rows.forEach(function (cat) { sect.appendChild(catRow(cat, byCat[cat.id] || [])); });
      wrap.appendChild(sect);
    });
    return wrap;
  }

  // ---- a red team run: the live chat with the orchestrator beside the coverage result ----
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
        finish.disabled = stopB.disabled = !s.running;
        note.textContent = s.running ? (s.cost_usd ? 'Spent so far on your plan: $' + s.cost_usd.toFixed(2) : '') : 'This session has ended. Ask about the run, or start a new one.';
      }
      function drawDetail(d) {
        facts.textContent = plural(d.steps.length, 'step', 'steps') + ' · ' + d.mode + ' mode · ' + d.status;
        var np = (d.pending || []).length;
        pendBadge.textContent = String(np);
        pendBadge.classList.toggle('hidden', !np);
        var key = (d.pending || []).map(function (p) { return p.id; }).join(',');
        if (key !== shown.pending) {
          pend.replaceChildren();
          (d.pending || []).forEach(function (p) { pend.appendChild(approvalCard(rid, p)); });
          shown.pending = key;
        }
        // rebuild the coverage only when something it shows has changed, so open categories stay open between ticks
        var covKey = d.status + ':' + d.steps.length + ':' + d.counts.proven + '/' + d.counts.attempted + '/' + d.counts.not_applicable;
        if (covKey !== shown.cov) { results.replaceChildren(coverageView(d)); shown.cov = covKey; }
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
    document.body.classList.toggle('redteam', onAttack);
    if (onAttack) { tabAttack.setAttribute('aria-current', 'page'); tabScan.removeAttribute('aria-current'); }
    else { tabScan.setAttribute('aria-current', 'page'); tabAttack.removeAttribute('aria-current'); }
    renderSidebar();
    if (r.name === 'chat') {
      var run = runs.filter(function (x) { return x.id === r.id; })[0];
      if (run) chatView(scanCtx(run, r.sub)); else message('That scan is not in the list any more.');
    }
    else if (r.name === 'attack-chat') attackChat(r.id, r.sub);
    else if (r.name === 'attack-new') attackNew();
    else if (r.name === 'settings') settingsPage();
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
