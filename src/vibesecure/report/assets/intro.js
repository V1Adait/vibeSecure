// vibeSecure's own "How to read this map" card (not part of floorplan): two sentences, closed with the x.
// It replaces floorplan's "Start here" tour: no steps, no button in the toolbar. Once closed it stays closed for this project.
(() => {
  const SC = window.Floorplan;
  if (!SC) return;
  const G = SC.graph, { h } = SC;
  const SEEN = 'intro-seen:' + (G.project?.name || G.meta?.rootName || 'map');

  const style = document.createElement('style');
  style.textContent = `
#intro { position: fixed; left: 16px; bottom: 76px; width: min(300px, calc(100vw - 32px)); padding: 16px 44px 16px 20px; border-radius: var(--r-panel); z-index: 6; animation: introIn .4s var(--ease); }
#intro[hidden] { display: none; }
#intro .it { font-size: 15px; font-weight: 600; letter-spacing: -.01em; line-height: 1.35; }
#intro .in { color: var(--text-2); line-height: 1.5; margin-top: 6px; font-size: 13.5px; }
#intro .ix { position: absolute; top: 10px; right: 10px; width: 28px; height: 28px; }
@keyframes introIn { from { opacity: 0; transform: translateY(8px) scale(.98); } }
@media (max-width: 640px) { #intro { left: 8px; right: 8px; width: auto; } }
`;
  document.head.appendChild(style);

  const card = document.createElement('div');
  card.id = 'intro';
  card.className = 'glass';
  card.hidden = true;
  card.setAttribute('role', 'region');
  card.setAttribute('aria-label', 'About this map');
  card.innerHTML = `<button class="btn icon ix" data-x title="Close (Esc)" aria-label="Close">${SC.iconI('x')}</button>
    <div class="it">How to read this map</div>
    <div class="in">Each circle is a part of the code. Lines show which parts use each other. Select a circle to see what it does.</div>`;
  document.body.appendChild(card);

  const close = () => { if (card.hidden) return; card.hidden = true; SC.store.set(SEEN, true); };
  card.querySelector('[data-x]').onclick = close;
  window.addEventListener('keydown', (ev) => {
    if (card.hidden || ev.key !== 'Escape' || ev.target?.tagName === 'INPUT' || ev.target?.tagName === 'TEXTAREA') return;
    close();
  });
  let shown = false;
  const open = () => { if (shown) return; shown = true; if (!SC.store.get(SEEN, false) && location.hash.length <= 1) card.hidden = false; };
  SC.on('ready', open);
  if (SC.state.layout) open();
})();
