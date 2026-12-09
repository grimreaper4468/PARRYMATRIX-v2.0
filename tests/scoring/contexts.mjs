// Fixed scoring contexts used for the golden tests. Each one is a sidebar state of PARRYMATRIX.
// preset: a PRESETS key (categories), or cats: explicit category keys; raws: raw-source mode; plats: Environment.
// opts: inf / inh / edr / netPass / dcEq (defaults: true / true / false / true / true).
const PRESETS = ['None', 'Win Security only', 'Win + Sysmon + PS', 'EDR enterprise', 'Microsoft cloud', 'AWS', 'Linux servers', 'Network only', 'Everything'];
const PLATS = [[], ['Windows'], ['Linux'], ['macOS'], ['Windows', 'Linux', 'macOS'], ['IaaS', 'SaaS'], ['Containers'], ['ESXi'], ['Network Devices']];
const ctx = [];
for (const p of PRESETS) for (const pl of PLATS) ctx.push({ name: `${p}|${pl.join('+') || 'all'}`, preset: p, plats: pl, opts: p === 'EDR enterprise' ? { edr: true } : {} });
const bool = [true, false];
for (const p of ['Win + Sysmon + PS', 'EDR enterprise', 'Network only'])
  for (const pl of [[], ['Windows'], ['Linux']])
    for (const inh of bool) for (const netPass of bool) for (const dcEq of bool) for (const edr of bool)
      ctx.push({ name: `${p}|${pl.join('+') || 'all'}|inh=${inh},net=${netPass},eq=${dcEq},edr=${edr}`, preset: p, plats: pl, opts: { inh, netPass, dcEq, edr } });
// host-like category sets (what key terrain / map nodes look like)
const HOSTS = { agentWin: ['edr', 'sysmon', 'winsec', 'flow', 'dns'], wefOnly: ['winsec', 'sysmon', 'winsys'], linux: ['auditd', 'linsys'], wireOnly: ['flow', 'dns', 'nsmcontent'], fwOnly: ['fw'], edrOnly: ['edr'] };
for (const [k, cats] of Object.entries(HOSTS)) for (const pl of [['Windows'], ['Linux'], ['Windows', 'Linux', 'macOS']])
  for (const edr of bool) ctx.push({ name: `host:${k}|${pl.join('+')}|edr=${edr}`, cats, plats: pl, opts: { edr } });
// raw-source mode
ctx.push({ name: 'raw:sec+sysmon', raws: ['WinEventLog:Security', 'WinEventLog:Sysmon'], plats: [] });
ctx.push({ name: 'raw:edr', raws: ['EDR:Telemetry', 'EDR:file'], plats: ['Windows'], opts: { edr: true } });
ctx.push({ name: 'raw:net', raws: ['NSM:Flow', 'NSM:Connections', 'dns:query'], plats: [] });
// gap analysis and analytic-level detail on a few
for (const c of ctx) if (/^(Win \+ Sysmon \+ PS|EDR enterprise|Linux servers|None)\|(all|Windows)$/.test(c.name)) c.gaps = true;
for (const c of ctx) if (/^(EDR enterprise\|Windows|Win Security only\|all|Network only\|Linux)$/.test(c.name) || c.name === 'raw:sec+sysmon') c.detail = true;
export const GOLDEN_CONTEXTS = ctx;
export const GOLDEN_GAP_IDS = ['T1566.001', 'T1204.002', 'T1059.001', 'T1547.001', 'T1003.001', 'T1021.001', 'T1021.002', 'T1087.002', 'T1018', 'T1105', 'T1071.001', 'T1490', 'T1486', 'T1048.003', 'T1078', 'T1055', 'T1110.003', 'T1059', 'T1070.004', 'T1569.002'];
export const GOLDEN_DETAIL_IDS = ['T1003.001', 'T1021.002', 'T1059.001', 'T1071.001', 'T1105', 'T1046', 'T1110', 'T1110.003', 'T1486', 'T1566.001', 'T1078.004', 'T1530', 'T1611', 'T1048.003', 'T1018'];
