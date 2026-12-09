// Capture golden scoring results from the ORIGINAL inline scoring code in PARRYMATRIX.html.
//
// Run once against the pre-extraction page (git show 9679b07:PARRYMATRIX.html > /tmp/orig.html):
//   node tools/capture_golden.mjs /tmp/orig.html tests/scoring/golden.json
// tests/scoring/golden.test.mjs then checks scoring/scoring.js reproduces every value.
import fs from 'node:fs';
import vm from 'node:vm';
import { GOLDEN_CONTEXTS, GOLDEN_GAP_IDS, GOLDEN_DETAIL_IDS } from '../tests/scoring/contexts.mjs';

const [, , srcPath = 'PARRYMATRIX.html', outPath = 'tests/scoring/golden.json'] = process.argv;
const html = fs.readFileSync(srcPath, 'utf8');
const dataStart = html.indexOf('<script id="data" type="application/json">');
const DATA = JSON.parse(html.slice(html.indexOf('>', dataStart) + 1, html.indexOf('</script>', dataStart)));
const cut = (a, b) => { const i = html.indexOf(a), j = html.indexOf(b, i); if (i < 0 || j < 0) throw new Error('marker not found: ' + a); return html.slice(i, j); };
// Original scoring region: presets, parentOf, viaParent, d3For/enFor, network passthrough, anFor, anEval, status;
// plus gapAnalysis. Nothing else from the page is evaluated.
const core = cut('const PRESETS=', 'const STL=');
const gap = cut('function gapAnalysis(ids){', 'function viewCov(){');
const wrapper = `
'use strict';
const T=DATA.techs, CATS=DATA.cats, RAW=DATA.raw, RAWCAT=DATA.rawcat;
const CATIX=Object.fromEntries(CATS.map((c,i)=>[c.k,i]));
const EDR_EQ=['sysmon','etw','auditd','linadv','macesf','winmisc'].map(k=>CATIX[k]);
let S;
${core}
${gap}
({setS:s=>{S=s;recomputeHave();}, status, gapAnalysis, anFor, anEval, platOK, PRESETS});`;
const api = vm.runInNewContext(wrapper, { DATA, console });

const IDS = Object.keys(DATA.techs).sort();
const defState = () => ({ sel: [], cats: [], raws: [], plats: [], inf: true, inh: true, edr: false, netPass: true, dcEq: true });
const code = { full: 'f', part: 'p', blind: 'b', na: 'n' };
const out = { source: srcPath, attack: DATA.meta.attack, ids: IDS, contexts: [] };
for (const c of GOLDEN_CONTEXTS) {
  const S = Object.assign(defState(), c.opts || {});
  S.cats = c.preset != null ? api.PRESETS[c.preset].slice() : (c.cats || []).slice();
  S.raws = (c.raws || []).slice();
  S.plats = (c.plats || []).slice();
  api.setS(S);
  const row = { name: c.name, cats: S.cats.slice(), raws: S.raws.slice(), plats: S.plats.slice(),
    opts: { inf: S.inf, inh: S.inh, edr: S.edr, netPass: S.netPass, dcEq: S.dcEq },
    statuses: IDS.map(id => code[api.status(id)]).join('') };
  if (c.gaps) row.gaps = api.gapAnalysis(GOLDEN_GAP_IDS).map(g => [g.c.k, g.n, g.ids, g.after]);
  if (c.detail) row.detail = Object.fromEntries(GOLDEN_DETAIL_IDS.map(id => {
    const r = api.anFor(id);
    return [id, { via: r.via, an: r.list.map(a => { const e = api.anEval(a); return [a.id, api.platOK(a), e.s, e.ok, e.n, e.eq.map(x => [x.dc, x.cat, x.p, x.n, x.tot])]; }) }];
  }));
  out.contexts.push(row);
}
fs.writeFileSync(outPath, JSON.stringify(out));
console.log(`wrote ${outPath}: ${out.contexts.length} contexts x ${IDS.length} techniques`);
