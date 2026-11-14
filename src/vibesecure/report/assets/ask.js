// vibeSecure's own (not part of floorplan): one bar for finding and asking, and a section for the answer.
//
// Floorplan's page has a search button at the top and a separate ask bar at the bottom. Here both live in one glass capsule
// at the top with a Search | Ask switch, so the page never shows two bars. "Ask about this" on a card switches it to Ask.
// The answer opens as its own section on the left (where Health used to be a toolbar button, there is now an Answer button
// that brings the last answer back). Floorplan's own code still sends the question and draws the answer; this only moves
// its pieces. Asking works when the page is opened by `vibesecure app`, which answers with the person's own coding agent.
(() => {
  const SC = window.Floorplan;
  const $ = (s) => document.querySelector(s);
  const hc = $('.hc'), search = $('#search-btn'), form = $('#ask-form'), input = $('#ask-input'), sheet = $('#ask-sheet');
  if (!SC || !hc || !search || !form || !input || !sheet) return;
  const served = !!window.FLOORPLAN_SERVER;

  const style = document.createElement('style');
  style.textContent = `
#vs-bar { position: relative; display: flex; align-items: center; gap: 4px; height: 44px; padding: 0 4px; border-radius: 999px; width: min(520px, max(calc(36vw - 48px), 300px)); transition: width .4s var(--ease); }
#vs-bar.ask { width: min(680px, max(calc(52vw - 48px), 380px)); }
#vs-bar .engine.ok { display: none; }  /* who answers is in the field's tooltip; the label only shows when asking is not possible */
#vs-mode { display: inline-flex; flex: none; gap: 2px; padding: 3px; border-radius: 999px; background: rgba(var(--ink), .06); }
#vs-mode button { border: 0; background: none; color: var(--text-3); font: inherit; font-size: 13px; font-weight: 600; height: 30px; padding: 0 12px; border-radius: 999px; cursor: pointer; display: inline-flex; align-items: center; gap: 6px; transition: background .2s var(--ease), color .2s var(--ease); }
#vs-mode button svg { width: 15px; height: 15px; }
#vs-mode button:hover { color: var(--text); }
#vs-mode button[aria-pressed="true"] { background: var(--surface); color: var(--accent); box-shadow: 0 1px 3px rgba(0, 0, 0, .14); }
#vs-mode button:focus-visible { outline: 2px solid var(--accent); outline-offset: 1px; }
#vs-bar #search-btn { flex: 1; min-width: 0; width: auto; height: 38px; background: none; box-shadow: none; backdrop-filter: none; -webkit-backdrop-filter: none; padding: 0 8px 0 10px; }
#vs-bar #search-btn::after { display: none; }
#vs-bar #search-btn { overflow: hidden; }  /* the label shortens with an ellipsis; nothing reaches past the capsule's edge */
#vs-bar #search-btn .st { flex: 0 1 auto; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
#vs-bar #search-btn svg, #vs-bar #search-btn .kbd { flex: none; }
#vs-bar #ask-form { flex: 1; min-width: 0; flex-wrap: nowrap; gap: 6px; padding: 0; background: none; box-shadow: none; backdrop-filter: none; -webkit-backdrop-filter: none; border-radius: 0; }
#vs-bar #ask-form::after { display: none; }
#vs-bar #ask-form:focus-within { box-shadow: none; }
#vs-bar #ask-input { height: 38px; min-width: 60px; font-size: 14.5px; }
#vs-bar .chip { height: 28px; flex: none; max-width: 160px; }
#vs-bar .engine { font-size: 11.5px; padding: 3px 9px; }
#vs-bar #ask-send { width: 36px; height: 36px; background: var(--accent); color: #ffffff; }
#vs-bar #ask-send:disabled { background: rgba(var(--ink), .1); color: var(--text-4); }
#vs-bar #ask-send.stop { background: rgba(var(--ink), .14); color: var(--text); }
#vs-bar:not(.ask) #ask-form, #vs-bar.ask #search-btn { display: none; }
#ask-sheet { position: fixed; z-index: 9; left: 16px; top: 72px; width: min(400px, calc(100% - 32px)); max-height: calc(100% - 96px); border-radius: 28px;
  background: var(--glass-thick); backdrop-filter: blur(40px) saturate(1.8); -webkit-backdrop-filter: blur(40px) saturate(1.8); }
#ask-sheet .sb { font-size: 14px; line-height: 1.55; }
#ask-sheet .vs-note { color: var(--text-2); }
body.vs-answer-open #context, body.vs-answer-open #intro { visibility: hidden; }
#vs-answers[aria-pressed="true"] { color: var(--accent); }
@media (max-width: 999px), (max-width: 1279px) and (pointer: coarse) { #vs-bar .engine { display: none; } #vs-bar, #vs-bar.ask { width: 100%; } }
@media (max-width: 999px), (pointer: coarse) {
  /* every control is at least 44 px to touch */
  #vs-bar { height: 52px; }
  #vs-mode button, #vs-bar #search-btn, #vs-bar #ask-input { height: 44px; }
  #vs-bar #ask-send { width: 44px; height: 44px; }
}
@media (max-width: 700px) {
  .hc { flex: 0 0 auto; }  /* floorplan keeps this slot one button wide; the capsule holds the switch too */
  #vs-bar { width: auto; }
  #vs-bar #search-btn { flex: none; width: 44px; padding: 0; }
  #vs-bar.ask { position: fixed; left: 8px; right: 8px; top: 10px; width: auto; z-index: 11; }
  header:has(#vs-bar.ask) .hl, header:has(#vs-bar.ask) .hr { visibility: hidden; }  /* the field takes the whole top while asking, as on iOS */
  #vs-mode button span { display: none; }
  #vs-mode button { padding: 0 10px; }
  #ask-sheet { left: 8px; right: 8px; top: auto; bottom: 8px; width: auto; max-height: 62vh; }
}
@media (prefers-reduced-transparency: reduce) { #ask-sheet { background: var(--surface); backdrop-filter: none; -webkit-backdrop-filter: none; } }
`;
  document.head.appendChild(style);

  // the capsule: [Search | Ask] then either floorplan's search button or its ask form
  const bar = document.createElement('div');
  bar.id = 'vs-bar';
  bar.className = 'glass';
  bar.setAttribute('role', 'search');
  bar.innerHTML = `<span id="vs-mode" role="group" aria-label="Search or ask">
    <button type="button" data-m="search" title="Find a file, route or module" aria-pressed="true">${SC.iconI('search')}<span>Search</span></button>
    <button type="button" data-m="ask" title="Ask your coding agent about this code" aria-pressed="false">${SC.iconI('spark')}<span>Ask</span></button></span>`;
  hc.appendChild(bar);
  bar.appendChild(search);
  const label = search.querySelector('.st');
  if (label) label.textContent = 'Files, routes, modules';  // the switch beside it already says Search
  bar.appendChild(form);
  document.body.appendChild(sheet);  // out of floorplan's bottom bar, so it can stand as its own section

  let mode = 'search';
  function setMode(m, focus) {
    mode = m;
    bar.classList.toggle('ask', m === 'ask');
    bar.querySelectorAll('#vs-mode button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.m === m)));
    if (focus && m === 'ask' && !input.disabled) focusInput();
    else if (focus && m === 'search') search.focus();
  }
  bar.querySelectorAll('#vs-mode button').forEach((b) => b.onclick = () => setMode(b.dataset.m, true));

  // floorplan focuses the input when a card is pinned to a question ("Ask about this"): that also switches the bar to Ask
  const focusInput = input.focus.bind(input);
  input.focus = (...a) => { if (mode !== 'ask') setMode('ask'); focusInput(...a); };
  input.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && !input.value && !document.querySelector('#ask-chips .chip')) { ev.stopPropagation(); setMode('search', true); }
  });

  // where Health was: a toolbar button that brings the last answer back, or starts a question when there is none yet
  const answers = SC.addHeaderButton({ id: 'vs-answers', label: 'Answer', icon: 'spark', title: 'The answer to your last question',
    onClick: () => { if (sheet.innerHTML.trim()) sheet.hidden = !sheet.hidden; else setMode('ask', true); } });
  answers.setAttribute('aria-pressed', 'false');
  const sync = () => {
    const open = !sheet.hidden;
    document.body.classList.toggle('vs-answer-open', open);
    answers.setAttribute('aria-pressed', String(open));
  };
  new MutationObserver(sync).observe(sheet, { attributes: true, attributeFilter: ['hidden'] });
  sync();

  const S = window.FLOORPLAN_SERVER;
  if (S && S.cli) input.title = `Answered by Claude Code (${S.model}) on this computer. It reads this map and the code, and changes nothing.`;
  if (!served) {
    // opened as a file: nothing on this machine can answer, so say where asking works instead of floorplan's own advice
    input.placeholder = 'Open this map with vibesecure app to ask';
    const tag = $('#ask-engine');
    if (tag) tag.hidden = true;
  }
})();
