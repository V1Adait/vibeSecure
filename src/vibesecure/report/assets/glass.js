// Refraction for the page's glass controls: what is behind a capsule bends at its edge and splits slightly into colours.
//
// The displacement map and the three-channel displacement filter are ported from liquid-glass
// (https://github.com/nikdelvin/liquid-glass, src/utils/liquidGlass.ts), MIT License, Copyright (c) 2025 Nikita Stadnik;
// the licence text is in THIRD_PARTY.md. Changed for this page: the filter lives in the document itself and is referenced
// as url(#id) (the page's policy allows no outside resource), one filter per control, redrawn when the control resizes.
//
// Only Chromium can use an SVG filter as a backdrop. Everywhere else, and when the device asks for less transparency,
// the controls keep the plain blur the stylesheet gives them.
(() => {
  const TARGETS = '.hl, .hr, #search-btn, #zoom, #intro';
  const DEPTH = 8, STRENGTH = 46, ABERRATION = 5, BLUR = 5;

  const probe = document.createElement('div');
  probe.style.cssText = 'backdrop-filter: url(#x)';
  const ok = probe.style.backdropFilter === 'url(#x)' || probe.style.backdropFilter === 'url("#x")';
  if (!ok || matchMedia('(prefers-reduced-transparency: reduce)').matches) return;

  // red moves a pixel sideways, green moves it up or down; mid grey leaves it where it is, so only the rim bends
  const map = (w, h, r) => 'data:image/svg+xml;utf8,' + encodeURIComponent(
    `<svg height="${h}" width="${w}" viewBox="0 0 ${w} ${h}" xmlns="http://www.w3.org/2000/svg"><style>.mix{mix-blend-mode:screen}</style><defs>` +
    `<linearGradient id="Y" x1="0" x2="0" y1="${Math.ceil((r / h) * 15)}%" y2="${Math.floor(100 - (r / h) * 15)}%"><stop offset="0%" stop-color="#0F0"/><stop offset="100%" stop-color="#000"/></linearGradient>` +
    `<linearGradient id="X" x1="${Math.ceil((r / w) * 15)}%" x2="${Math.floor(100 - (r / w) * 15)}%" y1="0" y2="0"><stop offset="0%" stop-color="#F00"/><stop offset="100%" stop-color="#000"/></linearGradient></defs>` +
    `<rect x="0" y="0" height="${h}" width="${w}" fill="#808080"/><g filter="blur(2px)"><rect x="0" y="0" height="${h}" width="${w}" fill="#000080"/>` +
    `<rect x="0" y="0" height="${h}" width="${w}" fill="url(#Y)" class="mix"/><rect x="0" y="0" height="${h}" width="${w}" fill="url(#X)" class="mix"/>` +
    `<rect x="${DEPTH}" y="${DEPTH}" height="${h - 2 * DEPTH}" width="${w - 2 * DEPTH}" fill="#808080" rx="${r}" ry="${r}" filter="blur(${DEPTH}px)"/></g></svg>`);

  const NS = 'http://www.w3.org/2000/svg';
  const holder = document.createElementNS(NS, 'svg');
  holder.setAttribute('aria-hidden', 'true');
  holder.style.cssText = 'position:absolute;width:0;height:0;pointer-events:none';
  document.body.appendChild(holder);

  const channel = (scale, row, name) =>
    `<feDisplacementMap in="SourceGraphic" in2="m" scale="${scale}" xChannelSelector="R" yChannelSelector="G"/>` +
    `<feColorMatrix type="matrix" values="${row}" result="${name}"/>`;
  let n = 0;
  function draw(el) {
    const box = el.getBoundingClientRect(), w = Math.round(box.width), h = Math.round(box.height);
    if (w < 2 * DEPTH + 4 || h < 2 * DEPTH + 4) return;  // hidden, or too small to have a rim
    if (el._glass && el._glass.w === w && el._glass.h === h) return;
    const r = Math.min(parseFloat(getComputedStyle(el).borderTopLeftRadius) || 0, h / 2, w / 2);
    const id = el._glass ? el._glass.id : 'vs-glass-' + (++n);
    let f = document.getElementById(id);
    if (!f) { f = document.createElementNS(NS, 'filter'); f.id = id; f.setAttribute('color-interpolation-filters', 'sRGB'); holder.appendChild(f); }
    f.setAttribute('x', '0'); f.setAttribute('y', '0'); f.setAttribute('width', String(w)); f.setAttribute('height', String(h)); f.setAttribute('filterUnits', 'userSpaceOnUse');
    f.innerHTML = `<feImage x="0" y="0" height="${h}" width="${w}" href="${map(w, h, r).replace(/&/g, '&amp;').replace(/"/g, '&quot;')}" result="m"/>` +
      channel(STRENGTH + ABERRATION * 2, '1 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 1 0', 'r') +
      channel(STRENGTH + ABERRATION, '0 0 0 0 0 0 1 0 0 0 0 0 0 0 0 0 0 0 1 0', 'g') +
      channel(STRENGTH, '0 0 0 0 0 0 0 0 0 0 0 0 1 0 0 0 0 0 1 0', 'b') +
      '<feBlend in="r" in2="g" mode="screen"/><feBlend in2="b" mode="screen"/>';
    el.style.backdropFilter = `blur(${BLUR / 2}px) url(#${id}) blur(${BLUR}px) brightness(1.06) saturate(1.7)`;
    el._glass = { id, w, h };
  }

  const watch = new ResizeObserver((entries) => entries.forEach((e) => draw(e.target)));
  const start = () => document.querySelectorAll(TARGETS).forEach((el) => { draw(el); watch.observe(el); });
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start); else start();
  window.addEventListener('load', start);  // the card is added by a later script
})();
