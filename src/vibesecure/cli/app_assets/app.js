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
  function api(path) {
    return fetch(path, { credentials: 'same-origin' }).then(function (r) {
      if (!r.ok) throw new Error(String(r.status));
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
  document.getElementById('new-chat').addEventListener('click', function () { location.hash = '#/home'; });
  document.getElementById('nav-graph').addEventListener('click', function () {
    var id = currentRun() || (runs[0] && runs[0].id);
    location.hash = id ? '#/graph/' + id : '#/graph';
  });

  function route() {
    var parts = location.hash.replace(/^#\/?/, '').split('/');
    return { name: parts[0] || 'home', id: parts[1] || '' };
  }
  function currentRun() { var r = route(); return r.id; }

  function renderSidebar() {
    var r = route();
    var convo = document.getElementById('conversations');
    convo.replaceChildren();
    convo.appendChild(el('div', 'empty-note label', 'No conversations yet'));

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
    var g = document.getElementById('nav-graph');
    if (r.name === 'graph') g.setAttribute('aria-current', 'page'); else g.removeAttribute('aria-current');
    var st = document.getElementById('nav-settings');
    if (r.name === 'settings') st.setAttribute('aria-current', 'page'); else st.removeAttribute('aria-current');
  }

  // ---- views ----
  function home() {
    var wrap = el('div', 'home');
    var inner = el('div', 'home-inner');
    var img = el('img'); img.src = '/mark.svg'; img.alt = '';
    inner.appendChild(img);
    inner.appendChild(el('h1', '', 'VibeSecure'));
    inner.appendChild(el('p', 'lede', runs.length
      ? 'Your latest scan: ' + runs[0].repo + '. Open it from Reports, or look at its graph.'
      : 'No scans yet. Run vibesecure scan on a project and it will show up here.'));
    var box = el('div', 'composer');
    var input = el('input'); input.disabled = true; input.placeholder = 'Ask about a scan (chat arrives in the next update)';
    input.setAttribute('aria-label', 'Message');
    box.appendChild(input);
    inner.appendChild(box);
    if (runs.length) {
      var open = el('button', 'btn', 'Open the latest report');
      open.type = 'button'; open.style.marginTop = '18px';
      open.addEventListener('click', function () { location.hash = '#/reports/' + runs[0].id; });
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

  function graph(id) {
    var run = runs.filter(function (r) { return r.id === id; })[0] || runs[0];
    if (!run) { message('No scans yet. Run vibesecure scan on a project, then open its graph here.'); return; }
    var frame = el('iframe', 'graph-frame');
    frame.title = 'Graph of ' + run.repo;
    frame.setAttribute('sandbox', 'allow-scripts');
    frame.src = '/api/runs/' + run.id + '/graph';
    var box = el('div', 'fill');
    box.appendChild(frame);
    main.replaceChildren(box);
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
      rows.slice(0, state.shown).forEach(function (f) { card.appendChild(finding(f)); });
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

  function finding(f) {
    var d = el('details', 'find sev-' + f.severity);
    var s = el('summary');
    var tag = el('span', 'tag'); tag.appendChild(el('span', 'dot')); tag.appendChild(document.createTextNode(f.severity));
    s.appendChild(tag);
    s.appendChild(el('span', '', f.title));
    var ev = f.evidence || {};
    if (ev.file) s.appendChild(el('span', 'where mono', ev.file + (ev.start_line ? ':' + ev.start_line : '')));
    d.appendChild(s);
    var body = el('div', 'body');
    if (f.message) body.appendChild(el('p', '', f.message));
    var bits = [f.check_id, f.fix_type ? 'fix: ' + f.fix_type : '', f.needs_verification ? 'needs a person to confirm' : '', f.confidence ? 'confidence ' + Math.round(f.confidence * 100) + '%' : ''].filter(Boolean);
    body.appendChild(el('p', 'small muted', bits.join('  ·  ')));
    d.appendChild(body);
    return d;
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
      page.appendChild(el('p', 'lede', 'Caps are in US dollars and apply to model calls only. Nothing passes a cap; when one is reached, the rest is skipped and reported.'));
      var card = el('div', 'card');

      var scan = el('input', 'search'); scan.type = 'number'; scan.min = '0'; scan.max = String(s.max_cap_usd); scan.step = '0.25'; scan.value = String(s.scan_cap_usd);
      card.appendChild(field('Scan cap', 'For one scan. Default 2.00, at most ' + s.max_cap_usd.toFixed(2) + '. Also set per scan with --max-cost.', scan));
      var chat = el('input', 'search'); chat.type = 'number'; chat.min = '0'; chat.max = String(s.max_cap_usd); chat.step = '0.25'; chat.value = String(s.chat_cap_usd);
      card.appendChild(field('Chat cap', 'For conversations answered with your API key, counted from when the app was opened. Your coding agent route costs nothing here.', chat));

      var route_ = el('div', 'field');
      route_.appendChild(el('span', 'field-label', 'Conversations are answered by'));
      var choice = s.chat_route;
      [['agent', 'Your coding agent', 'The default. Your question waits for your agent to pick it up.'],
       ['key', 'Your API key (OpenRouter)', s.key_available ? 'Streams the answer and spends from the chat cap.' : 'No OPENROUTER_API_KEY is set where vibesecure runs, so this is unavailable.']]
        .forEach(function (o) {
          var lab = el('label', 'radio');
          var r = el('input'); r.type = 'radio'; r.name = 'route'; r.value = o[0]; r.checked = choice === o[0];
          if (o[0] === 'key' && !s.key_available) r.disabled = true;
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
        putSettings({ scan_cap_usd: Number(scan.value), chat_cap_usd: Number(chat.value), chat_route: choice }).then(function (n) {
          scan.value = String(n.scan_cap_usd); chat.value = String(n.chat_cap_usd);
          status.textContent = 'Saved.';
        }, function () { status.textContent = 'Could not save. Reopen the address vibesecure printed.'; });
      });
      card.appendChild(save); card.appendChild(status);
      page.appendChild(card);
      main.replaceChildren(page);
    }, function () { message('Could not read the settings.'); });
  }
  document.getElementById('nav-settings').addEventListener('click', function () { location.hash = '#/settings'; });

  function show() {
    var r = route();
    renderSidebar();
    if (r.name === 'settings') settingsPage();
    else if (r.name === 'reports') report(r.id);
    else if (r.name === 'graph') graph(r.id);
    else home();
  }

  window.addEventListener('hashchange', show);
  if (history.replaceState) history.replaceState(null, '', location.pathname + location.hash);  // the access token is in a cookie now; keep it out of the address bar
  api('/api/runs').then(function (list) { runs = list; }, function () { runs = []; }).then(function () {
    if (!location.hash && runs.length) location.hash = '#/reports/' + runs[0].id; else show();
  });
})();
