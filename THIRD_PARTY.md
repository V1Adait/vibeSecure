# Third-party code copied into vibeSecure

## floorplan (MIT)

Three things are copied from floorplan. First, the whole viewer page: `src/vibesecure/report/assets/floorplan/viewer.html`,
`graph-query.js` and `ui/` (05-theme, 10-glossary, 20-health, 40-tour; the tour file is kept but no longer loaded, vibeSecure's own report/assets/intro.js replaces it), unchanged except for the exact text edits listed in
`report/html.py` (circles instead of cards, a white default theme, the question bar moved into the search capsule by our own report/assets/ask.js, our logo). Second, `src/vibesecure/l1/httpcalls.py` is a Python port of the HTTP call extraction and call-to-route matching in floorplan
(`scripts/lib/extract.mjs` and `scripts/lib/routes.mjs`, https://github.com/haydenschmitty/floorplan). Third, `src/vibesecure/l1/fpscan/` is a Python port of floorplan's scan (`scripts/scan.mjs` and `scripts/lib/common.mjs`,
`extract.mjs`, `resolve.mjs`, `routes.mjs`) and of its build (`scripts/build.mjs`, `lib/names.mjs`, and the glob code in `lib/common.mjs`):
one file per original, each with the full MIT notice in its header, steps 1 and 2 of docs/plan-floorplan-engine.md. Step 4 adds `l1/fpscan/author.py` (a port of the summary scan.mjs prints, and a task adapted from SKILL.md steps 3 and 4) and copies floorplan's `references/schema.md` and `references/choosing-boundaries.md` unchanged, with its LICENSE, into `l1/fpscan/assets/`. Step 5 adds `l1/fpscan/describe.py` (a port of `scripts/describe.mjs`) and copies floorplan's `references/writing-descriptions.md` unchanged into the same folder. The rest of the map
(l1/floorplan.py and the page) reimplements floorplan's idea (parts inside parts, connections, ways in, guided flows)
and copies no code. `src/vibesecure/cli/map_ask.py` follows the ask protocol of floorplan's `serve.mjs` (routes, token header, server-sent events and failure codes, so its page works unchanged) and adapts the answer instructions of `floorplanAskInstructions` in `graph-query.js`; the file names its source.

```
MIT License

Copyright (c) 2026 Hayden Smith

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## elkjs (EPL-2.0)

`src/vibesecure/report/assets/floorplan/vendor/elk.bundled.js` is elkjs 0.9.3 (https://github.com/kieler/elkjs), the layout
engine of floorplan's viewer, shipped unmodified as a separate file inside the graph page. Its licence (Eclipse Public License
2.0, weak copyleft) is in `vendor/elkjs-LICENSE.md`. Any change to ELK itself would have to stay under EPL-2.0.

## Inter and JetBrains Mono (SIL OFL 1.1)

The fonts in `src/vibesecure/report/assets/floorplan/vendor/fonts/` are the ones floorplan bundles; their licences sit beside them.

## liquid-glass (MIT)

`src/vibesecure/report/assets/glass.js` ports the displacement map and the three-channel displacement filter of liquid-glass
(https://github.com/nikdelvin/liquid-glass, `src/utils/liquidGlass.ts`): what is behind a glass control bends at its rim. Changed
for our page: the filter is inside the document and referenced as `url(#id)` (no outside resource), one per control, redrawn on
resize; the rest of that project (its Astro component, animation, demo) is not used. Approved 2026-11-14 (the user: "A").

```
MIT License

Copyright (c) 2025 Nikita Stadnik

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
