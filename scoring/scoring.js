/* PARRY scoring: ATT&CK visibility from SIEM data sources.
 *
 * Shared by PARRYMATRIX.html and the map viewer (build.py inlines this file into both, so both still open from
 * disk). Pure functions: no DOM, no page state. The page passes its sidebar state in as a context:
 *
 *   const SC = PARRYScoring.create(DATA);                 // DATA: the matrix's embedded ATT&CK data
 *   const ctx = SC.context({categories: ['edr','winsec'], raws: [], platforms: ['Windows'],
 *                           options: {subtechniquesInherit, inferredD3fend, networkPassthrough,
 *                                     dataSourceEquivalents, edrCoversNative}});
 *   SC.scoreTechnique('T1003.001', ctx)  -> 'full' | 'part' | 'blind' | 'na'
 *   SC.explain('T1003.001', ctx)         -> {status, via, analytic, satisfied: [...], missing: [...]}
 *
 * The logic is the matrix's own (v8 network passthrough, v9 per-data-component evaluation with equivalents), moved
 * here unchanged; tests/scoring/golden.test.mjs pins it to results captured from the original inline code.
 * Option names match the asset map's `settings` block, so the map can pass that block straight in.
 */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.PARRYScoring = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';
  const STL = { full: 'Visible', part: 'Partial', blind: 'Blind', na: 'No analytic' };
  const EDR_EQ_KEYS = ['sysmon', 'etw', 'auditd', 'linadv', 'macesf', 'winmisc'];
  // v8: network passthrough. Traffic seen off-host (sensor, flow, network firewall, resolver) doesn't depend on
  // the endpoint's OS, but ATT&CK attaches these sources to some platform analytics and not others. For every
  // analytic that cites one, derive a network-only analytic for the technique's *other* platforms. Host-side
  // network logs (Windows Firewall, iptables, PF, sar), web-server logs and network-device self-logs are excluded.
  const NETPASS_RAW = ['ALB:HTTPLogs', 'AWS:VPCFlowLogs', 'azure:vpcflow', 'gcp:vpcflow', 'VPCFlowLogs:All', 'cni:netflow', 'dns:query',
    'IDS:TLSInspection', 'NetFlow:Flow', 'Network Traffic', 'networkdevice:Firewall', 'networkdevice:Flow', 'networkdevice:IDS',
    'NSM:Connections', 'NSM:Content', 'NSM:Firewall', 'NSM:firewall', 'NSM:Flow', 'NSM:FLow', 'NSX:FlowLogs', 'WIDS:AssociationLogs',
    'WLANLogs:Association'];
  // "Application Log Content" means different applications in different analytics: never an equivalent.
  const EQ_EXCL = new Set(['Application Log Content']);
  const DEFAULT_OPTIONS = { subtechniquesInherit: true, inferredD3fend: true, networkPassthrough: true,
    dataSourceEquivalents: true, edrCoversNative: false };
  const ALL_OS = ['Windows', 'Linux', 'macOS'];

  function create(DATA) {
    const T = DATA.techs, CATS = DATA.cats, RAW = DATA.raw, RAWCAT = DATA.rawcat, DCN = DATA.dcs;
    const CATIX = Object.fromEntries(CATS.map((c, i) => [c.k, i]));
    const EDR_EQ = EDR_EQ_KEYS.map(k => CATIX[k]);
    const NETPASS = new Set(NETPASS_RAW.map(r => RAW.indexOf(r)).filter(i => i >= 0));
    const parentOf = id => id.includes('.') ? id.split('.')[0] : null;

    // derived network legs per technique (the page used to store these on the technique as t.anNet)
    const ANNET = {};
    Object.entries(T).forEach(([id, t]) => {
      const seen = new Set(), list = [];
      t.an.forEach(a => {
        const r = [...new Set(a.r.filter(x => NETPASS.has(x)))]; if (!r.length) return;
        const pl = (t.p || []).filter(p => !a.pl.includes(p)); if (!pl.length) return;
        const key = r.slice().sort((x, y) => x - y).join(',') + '|' + pl.join(','); if (seen.has(key)) return; seen.add(key);
        list.push({ id: a.id + '·net', det: a.det, dn: a.dn, pl, c: [...new Set(r.map(x => RAWCAT[x]))], r, dc: [],
          ch: (a.ch || []).filter(x => NETPASS.has(x[0])), ld: (a.ld || []).filter(x => NETPASS.has(x[0])),
          derived: true, from: a.id, fromPl: a.pl, pure: r.length === new Set(a.r).size });
      });
      ANNET[id] = list;
    });

    // v9 equivalents: a data component (DC) is also covered by any source category ATT&CK itself uses for that
    // same DC on that platform elsewhere (>=3 analytics and >=10% of its citations).
    const EQ = {};
    (() => {
      const cnt = {};
      Object.values(T).forEach(t => t.an.forEach(a => {
        const seen = new Set();
        (a.ld || []).forEach(([r, dc]) => {
          const c = RAWCAT[r]; if (c == null || c < 0) return;
          a.pl.forEach(p => { const k = p + '|' + dc, kk = k + '|' + c; if (seen.has(kk)) return; seen.add(kk); const m = cnt[k] = cnt[k] || {}; m[c] = (m[c] || 0) + 1; });
        });
      }));
      Object.entries(cnt).forEach(([k, m]) => {
        const dc = +k.split('|')[1]; if (EQ_EXCL.has(DCN[dc].n)) return;
        const tot = Object.values(m).reduce((x, y) => x + y, 0), set = new Set(Object.entries(m).filter(([, n]) => n >= 3 && n / tot >= 0.10).map(([c]) => +c));
        if (set.size > 1) EQ[k] = { set, m, tot };
      });
    })();

    const GROUPS = new WeakMap();
    function dcGroups(a) {
      let g = GROUPS.get(a); if (g) return g;
      const m = new Map();
      (a.ld && a.ld.length ? a.ld : a.r.map(r => [r, -1])).forEach(([r, dc]) => { if (!m.has(dc)) m.set(dc, []); m.get(dc).push(r); });
      g = [...m].map(([dc, rs]) => ({ dc, rs }));
      GROUPS.set(a, g);
      return g;
    }

    const COMPILED = new WeakMap();
    /** A scoring context from {categories, raws, platforms, options}. Plain objects are compiled once and cached. */
    function context(c) {
      if (c && c.__compiled) return c;
      if (c && COMPILED.has(c)) return COMPILED.get(c);
      const o = Object.assign({}, DEFAULT_OPTIONS, (c && c.options) || {});
      const cats = ((c && c.categories) || []).slice(), raws = ((c && c.raws) || []).slice(), plats = ((c && c.platforms) || []).slice();
      const haveCat = new Set(cats.map(k => CATIX[k]).filter(i => i != null));
      if (o.edrCoversNative && haveCat.has(CATIX.edr)) EDR_EQ.forEach(i => haveCat.add(i));
      const rawMode = raws.length > 0;
      const haveRaw = new Set(raws.map(r => RAW.indexOf(r)).filter(i => i >= 0));
      if (rawMode && o.edrCoversNative && raws.some(r => /^edr:/i.test(r))) RAW.forEach((r, i) => { if (EDR_EQ.includes(RAWCAT[i])) haveRaw.add(i); });
      const out = { __compiled: true, categories: cats, raws, platforms: plats, options: o, haveCat, haveRaw, rawMode, memo: new Map() };
      if (c && typeof c === 'object') COMPILED.set(c, out);
      return out;
    }

    function viaParent(id, key, ctx) {
      ctx = context(ctx);
      const t = T[id]; if (t[key] && t[key].length) return { list: t[key], via: null };
      const p = parentOf(id); if (ctx.options.subtechniquesInherit && p && T[p] && T[p][key] && T[p][key].length) return { list: T[p][key], via: p };
      return { list: [], via: null };
    }
    function anFor(id, ctx) {
      ctx = context(ctx);
      const r = viaParent(id, 'an', ctx); if (!ctx.options.networkPassthrough) return r;
      const src = r.via || id;
      return { via: r.via, list: r.list.concat(T[src] ? ANNET[src] || [] : []) };
    }
    function platOK(a, ctx) {
      ctx = context(ctx);
      return !ctx.platforms.length || a.pl.some(p => ctx.platforms.includes(p));
    }
    // v9: analytics are evaluated per ATT&CK data component (DC), not per log source. Within an analytic, sources
    // that feed the same DC are alternatives; every DC needs at least one.
    function anEval(a, ctx) {
      ctx = context(ctx);
      const G = dcGroups(a); if (!G.length) return { s: 'none', eq: [], ok: 0, n: 0, hits: [] };
      let ok = 0; const eq = [], hits = [];
      for (const g of G) {
        let hit = ctx.rawMode ? g.rs.some(r => ctx.haveRaw.has(r)) : g.rs.some(r => ctx.haveCat.has(RAWCAT[r]));
        if (!hit && !ctx.rawMode && ctx.options.dataSourceEquivalents && g.dc >= 0) for (const p of a.pl) {
          const e = EQ[p + '|' + g.dc]; if (!e) continue;
          const c = [...e.set].find(c => ctx.haveCat.has(c)); if (c != null) { hit = true; eq.push({ dc: g.dc, cat: c, p, n: e.m[c], tot: e.tot }); break; }
        }
        hits.push(hit);
        if (hit) ok++;
      }
      let st = ok === G.length ? 'full' : ok ? 'part' : 'none';
      if (a.derived && !a.pure && st === 'full') st = 'part';  // a derived network leg of a multi-source analytic: Partial at most
      return { s: st, eq, ok, n: G.length, hits };
    }
    function status(id, ctx) {
      ctx = context(ctx);
      if (!T[id]) return 'na';
      const hit = ctx.memo.get(id); if (hit) return hit;
      const an = anFor(id, ctx).list.filter(a => platOK(a, ctx));
      let best = 'na';
      if (an.length) {
        best = 'blind';
        for (const a of an) { const s = anEval(a, ctx).s; if (s === 'full') { best = 'full'; break; } if (s === 'part') best = 'part'; }
      }
      ctx.memo.set(id, best);
      return best;
    }
    /** What-if: for each category not selected yet, which of `ids` become fully visible with it. */
    function gapAnalysis(ids, ctx) {
      ctx = context(ctx);
      if (ctx.rawMode) return [];
      const before = new Set(ids.filter(id => status(id, ctx) === 'full'));
      const out = [];
      CATS.forEach(c => {
        if (ctx.categories.includes(c.k)) return;
        const alt = context({ categories: [...ctx.categories, c.k], raws: [], platforms: ctx.platforms, options: ctx.options });
        const gained = ids.filter(id => !before.has(id) && status(id, alt) === 'full');
        if (gained.length) out.push({ c, n: gained.length, ids: gained, after: before.size + gained.length });
      });
      return out.sort((a, b) => b.n - a.n);
    }
    /** For tooltips: which sources made a technique visible, or which data source is missing. */
    function explain(id, ctx) {
      ctx = context(ctx);
      const st = status(id, ctx), r = T[id] ? anFor(id, ctx) : { list: [], via: null };
      const an = r.list.filter(a => platOK(a, ctx));
      const rank = { full: 3, part: 2, none: 1 };
      let best = null, bestEv = null;
      for (const a of an) {
        const ev = anEval(a, ctx);
        if (!best || rank[ev.s] > rank[bestEv.s] || (rank[ev.s] === rank[bestEv.s] && ev.ok * bestEv.n > bestEv.ok * ev.n)) { best = a; bestEv = ev; }
      }
      const out = { id, name: T[id] ? T[id].n : id, status: st, label: STL[st], via: r.via, analytics: an.length, analytic: null, satisfied: [], missing: [] };
      if (!best) return out;
      out.analytic = { id: best.id, det: best.det, platforms: best.pl, derived: !!best.derived, from: best.from || null };
      const srcName = i => ctx.rawMode ? RAW[i] : (RAWCAT[i] >= 0 && CATS[RAWCAT[i]] ? CATS[RAWCAT[i]].n : RAW[i]);
      dcGroups(best).forEach((g, gi) => {
        const dc = g.dc >= 0 && DCN[g.dc] ? DCN[g.dc].n : 'Log source';
        const eqHit = bestEv.eq.find(e => e.dc === g.dc);
        if (bestEv.hits[gi]) {
          const via = [...new Set(g.rs.filter(x => ctx.rawMode ? ctx.haveRaw.has(x) : ctx.haveCat.has(RAWCAT[x])).map(srcName))];
          out.satisfied.push({ dataComponent: dc, sources: via.length ? via : (eqHit ? [CATS[eqHit.cat].n + ' (equivalent)'] : []) });
        } else {
          out.missing.push({ dataComponent: dc, needs: [...new Set(g.rs.map(srcName))] });
        }
      });
      return out;
    }
    /** Context for one asset-map node: its own telemetry + network sources that see it, on its own platform.
     *  Same inputs as PARRYMATRIX's key-terrain visibility (ktProfile): an IP node's telemetry[] lists where the IP
     *  appears (other hosts' logs), not telemetry of its own, so only its onWire[] sources count. */
    function nodeContext(node, settings) {
      const s = settings || {};
      const own = node.type === 'ip' ? [] : (node.telemetry || []);
      const cats = [...new Set([...own, ...(node.onWire || [])])].filter(k => CATIX[k] != null);
      const env = (s.environmentPlatforms || []).length ? s.environmentPlatforms : ALL_OS;
      const plats = node.platform ? [node.platform] : env;
      return context({ categories: cats, raws: [], platforms: plats, options: {
        subtechniquesInherit: s.subtechniquesInherit !== false, inferredD3fend: true,
        networkPassthrough: s.networkPassthrough !== false, dataSourceEquivalents: s.dataSourceEquivalents !== false,
        edrCoversNative: !!s.edrCoversNative } });
    }
    return { DATA, T, CATS, CATIX, RAW, RAWCAT, STL, parentOf, context, viaParent, anFor, anEval, platOK, status,
      scoreTechnique: status, gapAnalysis, explain, nodeContext };
  }

  return { create, STL, DEFAULT_OPTIONS, version: 1 };
});
