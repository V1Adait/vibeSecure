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
  document.getElementById('new-chat').addEventListener('click', function () { var id = activeRunId(); location.hash = id ? '#/chat/' + id : '#/home'; });
  document.getElementById('nav-graph').addEventListener('click', function () {
    var id = currentRun() || (defaultRun() && defaultRun().id);
    location.hash = id ? '#/graph/' + id : '#/graph';
  });

  function route() {
    var parts = location.hash.replace(/^#\/?/, '').split('/');
    return { name: parts[0] || 'home', id: parts[1] || '', sub: parts[2] || '' };
  }
  function currentRun() { var r = route(); return r.id; }
  // the scan the sidebar's conversations belong to: the one being viewed, else the latest
  function activeRunId() {
    var r = route();
    if ((r.name === 'reports' || r.name === 'graph' || r.name === 'chat') && r.id) return r.id;
    return runs[0] ? runs[0].id : '';
  }

  function renderSidebar() {
    var r = route();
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
    var g = document.getElementById('nav-graph');
    if (r.name === 'graph') g.setAttribute('aria-current', 'page'); else g.removeAttribute('aria-current');
    var st = document.getElementById('nav-settings');
    if (r.name === 'settings') st.setAttribute('aria-current', 'page'); else st.removeAttribute('aria-current');
  }

  function renderConversations() {
    var convo = document.getElementById('conversations');
    var rid = activeRunId();
    var r = route();
    function none(t) { convo.replaceChildren(el('div', 'empty-note label', t)); }
    if (!rid) { none('No scans yet'); return; }
    api('/api/runs/' + rid + '/chats').then(function (list) {
      if (!list.length) { none('No conversations yet'); return; }
      convo.replaceChildren();
      list.forEach(function (c) {
        var a = el('a', 'row');
        a.href = '#/chat/' + rid + '/' + c.id;
        a.title = c.title;
        if (r.name === 'chat' && r.sub === c.id) a.setAttribute('aria-current', 'page');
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
    var box = composer({ placeholder: 'Ask about this scan', disabled: !run, onSend: function (text, done) { send(run.id, '', text, '', done); } });
    inner.appendChild(box.node);
    if (run) {
      var open = el('button', 'btn', 'Open the latest report');
      open.type = 'button'; open.style.marginTop = '18px';
      open.addEventListener('click', function () { location.hash = '#/reports/' + run.id; });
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
  var drawn = null;

  function toast(text) {
    var t = el('div', 'toast', text);
    document.body.appendChild(t);
    setTimeout(function () { t.remove(); }, 5000);
  }

  function graph(id) {
    var run = runs.filter(function (r) { return r.id === id; })[0] || defaultRun();
    if (!run) { message('No scans yet. Run vibesecure scan on a project, then open its graph here.'); return; }
    var host = el('div', 'fill');
    host.appendChild(el('p', 'lede gloading', 'Drawing the map of ' + run.repo + '…'));
    main.replaceChildren(host);
    api('/api/runs/' + run.id + '/map').then(function (data) {
      if (route().name !== 'graph') return null;
      return window.VSGraph.mount(host, data, {
        runs: runs, runId: run.id,
        fetchNode: function (id) { return api('/api/runs/' + run.id + '/node?id=' + encodeURIComponent(id)); },
        onPick: function (rid) { location.hash = '#/graph/' + rid; },
        onAsk: function (text) { send(run.id, '', text, '', function (err) { if (err) toast(friendly(err)); }); }
      }).then(function (g) { drawn = g; });
    }).catch(function () { if (route().name === 'graph') message('This scan has no graph to draw.'); });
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
    if (err.code === 'no_key') return 'No API key was found. Set OPENROUTER_API_KEY where vibesecure runs, or pick your coding agent in Settings.';
    if (err.code === 'no_agent') return 'Claude Code was not found on this machine. Pick another way to answer in Settings.';
    if (err.code === 'cap') return 'The chat cap has been reached. Raise it in Settings.';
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

  // Ask a question: a new conversation when cid is empty. Opens the conversation when it was new.
  function send(rid, cid, text, route, done) {
    var body = { text: text };
    if (cid) body.conversation_id = cid;
    if (route) body.route = route;
    writeJson('POST', '/api/runs/' + rid + '/chats', body).then(function (chat) {
      done(null);
      if (!cid) location.hash = '#/chat/' + rid + '/' + chat.id; else chatView(rid, chat.id);
    }, done);
  }

  function lastOpen(chat) {
    var m = chat.messages[chat.messages.length - 1];
    return m && m.role === 'user' && !m.cancelled ? m : null;
  }

  function bubble(m) {
    var b = el('div', 'msg ' + m.role);
    b.appendChild(el('div', 'msg-text', m.text));
    if (m.role === 'assistant') b.appendChild(el('div', 'msg-by small muted', m.by === 'agent' ? 'Your coding agent' : m.by === 'claude-code' ? 'Claude Code, started by VibeSecure' : 'VibeSecure · your API key'));
    if (m.cancelled) b.appendChild(el('div', 'msg-by small muted', 'Withdrawn'));
    return b;
  }

  function chatView(rid, cid) {
    stopLive();
    var run = runs.filter(function (r) { return r.id === rid; })[0];
    if (!run) { message('That scan is not in the list any more.'); return; }
    var avail = { key: false, launch: false };  // which other ways to answer can be offered
    var view = el('div', 'chat');
    var thread = el('div', 'thread');
    var foot = el('div', 'chat-foot');
    var box = composer({ placeholder: 'Reply', onSend: function (text, done) { send(rid, cid, text, '', done); } });
    foot.appendChild(box.node);
    view.appendChild(thread); view.appendChild(foot);
    main.replaceChildren(view);

    function draw(chat) {
      stopLive();
      thread.replaceChildren();
      thread.appendChild(el('div', 'small muted thread-head', 'About ' + run.repo));
      chat.messages.forEach(function (m) { thread.appendChild(bubble(m)); });
      var open = lastOpen(chat);
      box.setDisabled(!!open);
      if (open && (chat.route === 'key' || chat.route === 'launch')) liveAnswer(chat, thread);
      else if (open) waitingCard(chat, thread);
      else { memoryPending(thread); box.focus(); }
      thread.scrollTop = thread.scrollHeight;
    }

    function reload() {
      return api('/api/runs/' + rid + '/chats/' + cid).then(function (chat) { draw(chat); renderConversations(); return chat; });
    }

    // the key route: the answer streams in over server-sent events
    function liveAnswer(chat, host) {
      var live = el('div', 'msg assistant');
      var text = el('div', 'msg-text'); live.appendChild(text);
      live.appendChild(el('div', 'msg-by small muted', chat.route === 'launch' ? 'Claude Code, started by VibeSecure' : 'VibeSecure · your API key'));
      host.appendChild(live);
      stream = new EventSource('/api/runs/' + rid + '/chats/' + cid + '/stream');
      stream.onmessage = function (e) {
        var ev; try { ev = JSON.parse(e.data); } catch (x) { return; }
        if (ev.delta) { text.textContent += ev.delta; thread.scrollTop = thread.scrollHeight; }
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
      card.appendChild(el('pre', 'mono cmd', 'vibesecure review chat --wait 30 --out "' + run.path + '"'));
      card.appendChild(switchButtons(chat));
      host.appendChild(card);
      poller = setInterval(function () {
        api('/api/runs/' + rid + '/chats/' + cid).then(function (c) { if (!lastOpen(c)) { draw(c); renderConversations(); } }, function () {});
      }, 2000);
    }

    function switchButtons(chat) {
      var row = el('div', 'btn-row');
      var question = lastOpen(chat);
      function again(route) {
        stopLive();
        writeJson('POST', '/api/runs/' + rid + '/chats/' + cid + '/cancel').then(function () {
          return writeJson('POST', '/api/runs/' + rid + '/chats', { text: question.text, conversation_id: cid, route: route });
        }).then(function (c) { draw(c); renderConversations(); }, function (err) { thread.appendChild(el('p', 'muted', friendly(err))); });
      }
      var options = [
        ['launch', 'Ask Claude Code', avail.launch, 'Claude Code was not found on this machine'],
        ['agent', 'Wait for my own agent', true, ''],
        ['key', 'Use my API key', avail.key, 'No OPENROUTER_API_KEY is set where vibesecure runs']
      ];
      options.forEach(function (o) {
        if (o[0] === chat.route) return;
        var b = el('button', 'btn', o[1]); b.type = 'button';
        if (!o[2]) { b.disabled = true; b.title = o[3]; }
        b.addEventListener('click', function () { again(o[0]); });
        row.appendChild(b);
      });
      var drop = el('button', 'btn', 'Withdraw the question'); drop.type = 'button';
      drop.addEventListener('click', function () { stopLive(); writeJson('POST', '/api/runs/' + rid + '/chats/' + cid + '/cancel').then(function (c) { draw(c); renderConversations(); }); });
      row.appendChild(drop);
      return row;
    }

    if (!cid) { thread.appendChild(el('div', 'small muted thread-head', 'About ' + run.repo)); return; }
    api('/api/settings').then(function (s) { avail = { key: !!s.key_available, launch: !!s.launch_available }; }, function () {}).then(reload).catch(function () { message('That conversation was not found.'); });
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
      page.appendChild(el('p', 'lede', 'Caps are in US dollars and apply to model calls only. Nothing passes a cap; when one is reached, the rest is skipped and reported.'));
      var card = el('div', 'card');

      var scan = el('input', 'search'); scan.type = 'number'; scan.min = '0'; scan.max = String(s.max_cap_usd); scan.step = '0.25'; scan.value = String(s.scan_cap_usd);
      card.appendChild(field('Scan cap', 'For one scan. Default 2.00, at most ' + s.max_cap_usd.toFixed(2) + '. Also set per scan with --max-cost.', scan));
      var chat = el('input', 'search'); chat.type = 'number'; chat.min = '0'; chat.max = String(s.max_cap_usd); chat.step = '0.25'; chat.value = String(s.chat_cap_usd);
      card.appendChild(field('Chat cap', 'For conversations answered with your API key, counted from when the app was opened. Your coding agent route costs nothing here.', chat));

      var route_ = el('div', 'field');
      route_.appendChild(el('span', 'field-label', 'Conversations are answered by'));
      var choice = s.chat_route;
      [['launch', 'Claude Code, started for you', s.launch_available ? 'VibeSecure starts Claude Code (read-only, inside the scan folder) and streams its answer. No waiting, and it uses your Claude plan.' : 'Claude Code was not found on this machine.'],
       ['agent', 'Your coding agent, when you tell it', 'The default. Your question waits for your agent to pick it up. Tell it once: keep answering VibeSecure chat.'],
       ['key', 'Your API key (OpenRouter)', s.key_available ? 'Streams the answer and spends from the chat cap.' : 'No OPENROUTER_API_KEY is set where vibesecure runs. Start it with: uv run --env-file .env vibesecure app']]
        .forEach(function (o) {
          var lab = el('label', 'radio');
          var r = el('input'); r.type = 'radio'; r.name = 'route'; r.value = o[0]; r.checked = choice === o[0];
          if ((o[0] === 'key' && !s.key_available) || (o[0] === 'launch' && !s.launch_available)) r.disabled = true;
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
      var mem = el('div'); page.appendChild(mem); memorySection(mem);
      main.replaceChildren(page);
    }, function () { message('Could not read the settings.'); });
  }
  document.getElementById('nav-settings').addEventListener('click', function () { location.hash = '#/settings'; });

  function show() {
    var r = route();
    stopLive();
    if (drawn) { drawn.destroy(); drawn = null; }
    renderSidebar();
    if (r.name === 'chat') chatView(r.id, r.sub);
    else if (r.name === 'settings') settingsPage();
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
