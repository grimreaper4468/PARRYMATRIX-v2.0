// Golden tests: scoring/scoring.js must give exactly what the original inline scoring in PARRYMATRIX.html gave.
// tests/scoring/golden.json was captured from the pre-extraction page (tools/capture_golden.mjs, commit 9679b07).
// Run: node --test tests/scoring/
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { GOLDEN_GAP_IDS, GOLDEN_DETAIL_IDS } from './contexts.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..', '..');
const require = createRequire(import.meta.url);
const PARRYScoring = require(path.join(root, 'scoring', 'scoring.js'));
const html = fs.readFileSync(path.join(root, 'PARRYMATRIX.html'), 'utf8');
const ds = html.indexOf('<script id="data" type="application/json">');
const DATA = JSON.parse(html.slice(html.indexOf('>', ds) + 1, html.indexOf('</script>', ds)));
const golden = JSON.parse(fs.readFileSync(path.join(here, 'golden.json'), 'utf8'));
const SC = PARRYScoring.create(DATA);
const code = { full: 'f', part: 'p', blind: 'b', na: 'n' };
const ctxOf = c => SC.context({ categories: c.cats, raws: c.raws, platforms: c.plats, options: {
  subtechniquesInherit: c.opts.inh, inferredD3fend: c.opts.inf, networkPassthrough: c.opts.netPass,
  dataSourceEquivalents: c.opts.dcEq, edrCoversNative: c.opts.edr } });

test('same ATT&CK data as when the goldens were captured', () => {
  assert.equal(DATA.meta.attack, golden.attack);
  assert.deepEqual(Object.keys(DATA.techs).sort(), golden.ids);
});

test(`status() matches the original for ${golden.contexts.length} contexts x ${golden.ids.length} techniques`, () => {
  let checked = 0;
  for (const c of golden.contexts) {
    const ctx = ctxOf(c);
    const got = golden.ids.map(id => code[SC.scoreTechnique(id, ctx)]).join('');
    if (got !== c.statuses) {
      const i = [...got].findIndex((ch, k) => ch !== c.statuses[k]);
      assert.fail(`${c.name}: ${golden.ids[i]} is ${got[i]}, original ${c.statuses[i]}`);
    }
    checked += golden.ids.length;
  }
  assert.ok(checked > 150000);
});

test('gapAnalysis() matches the original', () => {
  for (const c of golden.contexts.filter(c => c.gaps)) {
    const got = SC.gapAnalysis(GOLDEN_GAP_IDS.filter(id => SC.T[id]), ctxOf(c)).map(g => [g.c.k, g.n, g.ids, g.after]);
    assert.deepEqual(got, c.gaps, c.name);
  }
});

test('anFor() / anEval() / platOK() match the original analytic by analytic', () => {
  for (const c of golden.contexts.filter(c => c.detail)) {
    const ctx = ctxOf(c);
    for (const id of GOLDEN_DETAIL_IDS) {
      const r = SC.anFor(id, ctx);
      const got = { via: r.via, an: r.list.map(a => { const e = SC.anEval(a, ctx); return [a.id, SC.platOK(a, ctx), e.s, e.ok, e.n, e.eq.map(x => [x.dc, x.cat, x.p, x.n, x.tot])]; }) };
      assert.deepEqual(got, c.detail[id], `${c.name} ${id}`);
    }
  }
});

test('explain() names what made a technique visible, or what is missing', () => {
  const vis = SC.context({ categories: ['edr', 'sysmon', 'winsec'], platforms: ['Windows'], options: { edrCoversNative: true } });
  const e = SC.explain('T1003.001', vis);
  assert.equal(e.status, 'full');
  assert.ok(e.satisfied.length > 0 && e.missing.length === 0);
  assert.ok(e.satisfied.every(s => s.sources.length > 0));
  const blind = SC.context({ categories: ['dns'], platforms: ['Windows'] });
  const b = SC.explain('T1003.001', blind);
  assert.equal(b.status, 'blind');
  assert.ok(b.missing.length > 0 && b.missing[0].needs.length > 0, JSON.stringify(b));
  assert.equal(SC.explain('T0000', vis).status, 'na');
});

test('nodeContext() scores a map node on its own telemetry and platform', () => {
  const node = { telemetry: ['winsec'], onWire: ['flow', 'dns', 'unknown_key'], platform: 'Windows' };
  const ctx = SC.nodeContext(node, { dataSourceEquivalents: true, networkPassthrough: true, edrCoversNative: false, environmentPlatforms: [] });
  assert.deepEqual(ctx.categories.sort(), ['dns', 'flow', 'winsec']);
  assert.deepEqual(ctx.platforms, ['Windows']);
  const anyOs = SC.nodeContext({ telemetry: ['flow'], platform: '' }, {});
  assert.deepEqual(anyOs.platforms, ['Windows', 'Linux', 'macOS']);
  // an IP's telemetry[] is where it appears in other hosts' logs: only the network sources that see it count
  const ip = SC.nodeContext({ type: 'ip', telemetry: ['winsec', 'fw'], onWire: ['fw'] }, { environmentPlatforms: ['Windows'] });
  assert.deepEqual(ip.categories, ['fw']);
  assert.deepEqual(ip.platforms, ['Windows']);
});

test('the copy inlined in PARRYMATRIX.html is this file', () => {
  const src = fs.readFileSync(path.join(root, 'scoring', 'scoring.js'), 'utf8');
  const a = html.indexOf('/*<parry-scoring>*/'), b = html.indexOf('/*</parry-scoring>*/');
  assert.ok(a > 0 && b > a, 'PARRYMATRIX.html has no inlined scoring block: run python build.py');
  assert.equal(html.slice(a + '/*<parry-scoring>*/'.length, b).trim(), src.trim(), 'stale: run python build.py');
});
