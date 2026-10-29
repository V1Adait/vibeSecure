/* The overview tab: what the AI can do, and what to fix first, in plain words.
 * Everything comes from the embedded summary (report/summary.py). The facts were gathered by code from
 * the scan; the wording was written by a model and checked against the facts, or is fixed wording.
 * The repository is untrusted: every string is put on the page with textContent, never as HTML. */
(function () {
  'use strict';
  var S = JSON.parse(document.getElementById('summary').textContent);
  var root = document.getElementById('overview');
  var mapView = document.getElementById('mapview');
  var tabOverview = document.getElementById('tab-overview');
  var tabMap = document.getElementById('tab-map');
  var mapStarted = false;

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = text;
    return e;
  }
  function pill(sev) { return el('span', 'pill sev-' + sev, sev); }
  function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }

  function showMap(on) {
    root.hidden = on;
    mapView.hidden = !on;
    tabOverview.setAttribute('aria-pressed', String(!on));
    tabMap.setAttribute('aria-pressed', String(on));
    if (on && !mapStarted && window.vibeMap) { mapStarted = true; window.vibeMap(); }
  }
  tabOverview.addEventListener('click', function () { showMap(false); });
  tabMap.addEventListener('click', function () { showMap(true); });

  var F = S.facts, N = S.narration;
  var page = el('div', 'page');
  page.appendChild(el('h1', null, N.headline));
  var counts = el('div', 'counts');
  Object.keys(F.counts).forEach(function (k) { var p = pill(k); p.textContent = F.counts[k] + ' ' + k; counts.appendChild(p); });
  page.appendChild(counts);
  page.appendChild(el('p', 'source', S.source === 'fixed wording'
    ? 'The wording on this page is fixed text built from the scan (no model was used). Add a model key for an explanation written for your project.'
    : 'The wording on this page was written for this project by a model and checked against the scan (' + S.source + ').'));

  // ---- how the AI is built
  var TRUST = { attacker: 'outside users', external: 'outside content (web pages, files, other services)', unknown: 'values passed in from other code' };
  page.appendChild(el('h2', null, 'How your AI is built'));
  page.appendChild(el('p', null, N.ai_summary));
  var writtenC = {};
  (N.components || []).forEach(function (c) { writtenC[c.id] = c; });
  function row(card, label, value) {
    var r = el('div', 'tool');
    r.appendChild(el('span', 'muted', label));
    r.appendChild(el('span', null, value));
    card.appendChild(r);
  }
  (F.components || []).forEach(function (c) {
    var card = el('div', 'card');
    var h = el('h3');
    h.appendChild(el('span', null, c.id));
    h.appendChild(el('span', 'muted', plural(c.model_calls, 'model call', 'model calls') + ' in ' + plural(c.files, 'file', 'files')));
    card.appendChild(h);
    var w = writtenC[c.id];
    if (w) card.appendChild(el('p', null, w.what_it_does));
    var libs = Object.keys(c.libraries);
    row(card, 'Calls', libs.length ? libs.join(', ') : 'a model library');
    row(card, 'Takes in', c.takes_in.length ? c.takes_in.map(function (t) { return TRUST[t] || t; }).join('; ') : 'only text written in the project');
    var out = Object.keys(c.passes_output_to);
    row(card, 'Passes answers to', out.length ? out.map(function (k) { return k + ' (' + c.passes_output_to[k] + ')'; }).join(', ') : 'nothing the scan could follow');
    row(card, 'Tools it can use', c.tools.length ? c.tools.map(function (t) { return t.name + (t.asks_for_approval ? ' (asks first)' : ''); }).join(', ') : 'none');
    row(card, 'Memory', c.memory.length ? c.memory.join(', ') : 'none');
    if (c.agents.length) row(card, 'Agents', c.agents.join(', '));
    if (c.loops_without_a_limit) row(card, 'Limits', plural(c.loops_without_a_limit, 'loop', 'loops') + ' with no limit on steps');
    if (c.prompt_examples.length) {
      var d = el('details');
      d.appendChild(el('summary', null, 'Show the prompts it is given (' + plural(c.prompts, 'prompt', 'prompts') + ')'));
      var ul = el('ul');
      c.prompt_examples.forEach(function (x) {
        var li = el('li');
        li.appendChild(el('code', null, x.where));
        li.appendChild(document.createTextNode('  ' + x.text));
        ul.appendChild(li);
      });
      d.appendChild(ul);
      card.appendChild(d);
    }
    page.appendChild(card);
  });
  if (F.shared_helpers && F.shared_helpers.calls) {
    page.appendChild(el('p', 'muted', 'For ' + plural(F.shared_helpers.calls, 'model call', 'model calls') + ' the scan could not tell which prompt each one gets, because the prompt comes through a function that many places call (for example ' +
      F.shared_helpers.examples.join(', ') + '). Their prompts are not listed above.'));
  }
  page.appendChild(el('h2', null, 'Tools the AI can call'));
  if (F.tools.length) {
    var tcard = el('div', 'card');
    F.tools.forEach(function (t) {
      var trow = el('div', 'tool');
      var left = el('div');
      left.appendChild(el('strong', null, t.name));
      left.appendChild(el('div', 'muted', t.can ? 'Can ' + t.can : 'Nothing risky found'));
      trow.appendChild(left);
      trow.appendChild(el('span', t.asks_for_approval ? 'badge-ok' : 'muted', t.asks_for_approval ? 'asks a person first' : 'runs on its own'));
      tcard.appendChild(trow);
    });
    if (F.tool_count > F.tools.length) tcard.appendChild(el('p', 'muted', '… and ' + (F.tool_count - F.tools.length) + ' more'));
    page.appendChild(tcard);
  } else {
    page.appendChild(el('p', null, 'No tools are defined in the project\'s code. A model here can only answer; what it can do depends on what the code does with its answers.'));
  }
  var runtimes = (F.ai && F.ai.agent_libraries) || [];
  if (runtimes.length) {
    page.appendChild(el('h2', null, 'Agents with their own tools'));
    page.appendChild(el('p', null, 'The project starts agents through these libraries. Their tools (files, shell, web) come from the library, not from the project\'s code, so they are not listed above. What they can do depends on the settings the project passes, which the scan cannot always read.'));
    var rcard = el('div', 'card');
    runtimes.forEach(function (r) {
      var rrow = el('div', 'tool');
      var left = el('div');
      left.appendChild(el('strong', null, r.name));
      left.appendChild(el('div', 'muted', r.what));
      left.appendChild(el('div', r.limits_seen && r.limits_seen.length ? 'badge-ok' : 'badge-bad',
        r.limits_seen && r.limits_seen.length ? 'Limits written at the call: ' + r.limits_seen.join(', ') : 'No tool, sandbox or permission limit written at the call'));
      rrow.appendChild(left);
      rcard.appendChild(rrow);
    });
    page.appendChild(rcard);
  }
  if (F.actions.length) {
    page.appendChild(el('h2', null, 'What the code does on its own'));
    var acts = el('div', 'card');
    F.actions.forEach(function (a) {
      var row = el('div', 'tool');
      row.appendChild(el('span', null, 'It can ' + a.what));
      row.appendChild(el('span', 'muted', plural(a.count, 'place', 'places') + ' (e.g. ' + a.examples[0] + ')'));
      acts.appendChild(row);
    });
    page.appendChild(acts);
  }

  // ---- what to fix first
  page.appendChild(el('h2', null, 'What to look at first'));
  if (!F.groups.length) page.appendChild(el('p', null, 'The scan found nothing to report.'));
  var written = {};
  N.groups.forEach(function (g) { written[g.id] = g; });
  var OPEN = 8;
  var rest = el('div');
  rest.hidden = true;
  F.groups.forEach(function (g, i) {
    var w = written[g.id] || { meaning: g.title, action: g.fix_hint };
    var card = el('div', 'card');
    var h = el('h3');
    h.appendChild(pill(g.severity));
    h.appendChild(el('span', null, g.title));
    h.appendChild(el('span', 'muted', plural(g.count, 'place', 'places') + (g.files > 1 ? ' in ' + g.files + ' files' : '')));
    card.appendChild(h);
    var mix = Object.keys(g.by_severity || {});
    if (mix.length > 1) card.appendChild(el('p', 'muted', mix.map(function (k) { return g.by_severity[k] + ' ' + k; }).join(', ')));
    card.appendChild(el('p', null, w.meaning));
    if (w.action) { card.appendChild(el('div', 'label', 'What to do')); card.appendChild(el('p', null, w.action)); }
    if (g.examples.length) {
      var d = el('details');
      d.appendChild(el('summary', null, 'Show where'));
      var ul = el('ul');
      g.examples.forEach(function (x) {
        var li = el('li');
        li.appendChild(el('code', null, x.where));
        li.appendChild(document.createTextNode('  ' + x.what));
        ul.appendChild(li);
      });
      if (g.count > g.examples.length) ul.appendChild(el('li', 'muted', '… and ' + (g.count - g.examples.length) + ' more'));
      d.appendChild(ul);
      card.appendChild(d);
    }
    (i < OPEN ? page : rest).appendChild(card);
  });
  page.appendChild(rest);
  if (F.groups.length > OPEN) {
    var more = el('button', 'btn', 'Show the other ' + (F.groups.length - OPEN) + ' kinds of finding');
    more.type = 'button';
    more.addEventListener('click', function () { rest.hidden = false; more.hidden = true; });
    page.appendChild(more);
  }

  var tech = el('button', 'btn', 'Open the technical map');
  tech.type = 'button';
  tech.addEventListener('click', function () { showMap(true); });
  page.appendChild(el('h2', null, 'For the curious'));
  page.appendChild(el('p', 'muted', 'The technical map draws every part of the project the scan found and how they connect. It is meant for people who want to trace a problem; you do not need it to act on the list above.'));
  page.appendChild(tech);
  root.appendChild(page);
})();
