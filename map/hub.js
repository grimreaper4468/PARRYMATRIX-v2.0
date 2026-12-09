/* ---------- hub mode ----------
 * build.py inlines this file into the viewer's main script, so it shares the viewer's scope (D, N, cy, st,
 * ann, $, esc, modal, toast...). Opened from disk, hubBoot() returns false at once and nothing here runs:
 * offline file mode is unchanged.
 *
 * Opened from a PARRY hub (/map?case=<id>) the map loads the case's published snapshot and talks to OpenCTI
 * through the hub, as the signed-in analyst. Everything that comes from OpenCTI is data: text goes through
 * esc(), note bodies through marked (raw HTML escaped) and then DOMPurify, links open in a new tab.
 */
const HUB_ST=['patient-zero','compromised','suspicious','contained','cleared'];
const HUB={on:false,case:null,user:null,binding:null,unbound:false,model:null,ir:{},linked:new Set(),chains:[],steps:[],
  byStep:new Map(),chainNodes:new Map(),colors:{},intel:new Map(),busy:new Set(),sum:{},pins:{},es:null,poll:null,sel:null,
  published:null,offline:false,presence:[],timers:{},bk:false,reloading:false,pinAsked:new Set()};
const CH={sel:'',only:false,draw:false,active:'',src:null,tl:null,play:null,step:null,hidden:0,noPins:false};
let prefTab='det',cyReady=false,MD=null,SCO=null;
/* visibility: a solid colour under white text (the same in both themes), always with its word or its mark */
const VISK={full:'okS',part:'warnS',blind:'badS',na:'naS',none:'noneS'},VISV={full:'--ok-s',part:'--warn-s',blind:'--bad-s',na:'--na-s',none:'--none-s'};
const visc=st0=>C[VISK[st0]||'naS'];
const VISL={full:'Visible',part:'Partial',blind:'Blind',na:'No analytic',none:'No technique'};
const VISM={full:'✓',part:'~',blind:'✕',na:'–',none:'?'};
/* chain colours: ten hues, one set per theme so each stays readable on its background */
const CHC={light:['#7a3fc4','#c2187a','#00796b','#c75300','#3949ab','#6d4c41','#0277bd','#4d7c2a','#ad1457','#5e35b1'],
  dark:['#b794f6','#ff7ab8','#4dd0c1','#ffa04d','#8c9eff','#c9a48f','#5cc8ff','#a5d66b','#ff8fb0','#b39dff']};
const isDark=()=>{const m=String(C.bg||'').match(/\d+(\.\d+)?/g);return !!m&&(+m[0]*.299+ +m[1]*.587+ +m[2]*.114)<128};
const enc=encodeURIComponent;
const capi=p=>`/api/cases/${enc(HUB.case)}${p}`;
const tagOf=id=>HUB.on?HUB.ir[id]:ann[id]?.tag;
const tshort=t=>t?String(t).slice(0,16).replace('T',' '):'—';
const slug=v=>String(v||'').trim().toLowerCase().replace(/[^a-z0-9._-]+/g,'-').replace(/-{2,}/g,'-').replace(/^[-.]+|[-.]+$/g,'').slice(0,60);
const firstLine=s=>(String(s||'').split('\n').find(x=>x.trim())||'(no title)').slice(0,100);
const olink=(u,t='Open in OpenCTI')=>u?`<a class="ext" href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(t)} ↗</a>`:'';
const caps=()=>(HUB.user&&HUB.user.capabilities)||[];
const canWrite=()=>{const c=caps();return !c.length||c.includes('BYPASS')||c.some(x=>x==='KNOWLEDGE_KNUPDATE'||x.startsWith('KNOWLEDGE_KNUPDATE_'))};
const canDel=()=>{const c=caps();return !c.length||c.includes('BYPASS')||c.some(x=>x.startsWith('KNOWLEDGE_KNUPDATE_KNDELETE'))};
function soon(k,fn,ms=350){clearTimeout(HUB.timers[k]);HUB.timers[k]=setTimeout(fn,ms)}

/* ---------- hub API ---------- */
async function api(method,path,body){
  let r;
  try{r=await fetch(path,{method,credentials:'same-origin',cache:'no-store',
    headers:{'Content-Type':'application/json','X-Requested-With':'parry'},body:body===undefined?undefined:JSON.stringify(body)})}
  catch(e){throw Object.assign(new Error('The hub is not reachable. Is parry serve still running?'),{status:0,body:{}})}
  let j=null;try{j=await r.json()}catch(e){}
  const msg=j&&(typeof j.detail==='string'?j.detail:Array.isArray(j.detail)?j.detail.map(d=>d.msg||'').join('; '):j.error);
  if(r.status===401&&!path.startsWith('/api/auth/')){showLogin();throw Object.assign(new Error('Sign in to the hub, then try again.'),{status:401,body:j||{}})}
  if(!r.ok)throw Object.assign(new Error(msg||('HTTP '+r.status)),{status:r.status,body:j||{}});
  return j;
}

/* ---------- boot, sign-in, case picker ---------- */
async function hubBoot(){
  if(!/^https?:$/.test(location.protocol))return false;
  let h=null;try{const r=await fetch('/api/health',{credentials:'same-origin',cache:'no-store'});if(r.ok)h=await r.json()}catch(e){}
  if(!h||h.hub!==true)return false;
  HUB.on=true;prefTab='intel';document.body.classList.add('hub');
  HUB.case=new URLSearchParams(location.search).get('case')||null;
  $('#annN').textContent='';$('#annBox').hidden=true;emptyMsg('<h2>Connecting to the hub…</h2>');
  if(cy)cy.style(styles(C));
  if(!h.user){showLogin();return true}
  HUB.user=h.user;hubStart();return true;
}
function emptyMsg(html){const e=$('#empty');e.hidden=false;e.innerHTML=`<div>${html}</div>`}
function showLogin(msg){
  if(HUB.es){HUB.es.close();HUB.es=null}clearInterval(HUB.poll);tlStop();
  $('#login').hidden=false;$('#loginE').textContent=msg||'';$('#loginE').hidden=!msg;
  setTimeout(()=>$('#loginT').focus(),0);
}
$('#loginF').addEventListener('submit',async e=>{
  e.preventDefault();const t=$('#loginT').value.trim(),b=$('#loginF button[type=submit]');if(!t)return;
  b.disabled=true;$('#loginE').hidden=true;
  try{HUB.user=await api('POST','/api/auth/login',{token:t});$('#loginT').value='';$('#login').hidden=true;hubStart()}
  catch(err){$('#loginE').textContent=err.message;$('#loginE').hidden=false}
  finally{b.disabled=false}
});
function hubStart(){if(HUB.case)openCase(HUB.case);else casePicker()}
async function casePicker(){
  let j;try{j=await api('GET','/api/cases')}catch(e){if(e.status!==401)emptyMsg(`<h2>Could not list cases</h2><p class="mut">${esc(e.message)}</p>`);return}
  const cs=j.cases||[];
  if(!cs.length){emptyMsg('<h2>No asset maps on this hub yet</h2><p class="mut" style="margin:0 0 12px">In PARRYMATRIX: bind the case to OpenCTI (Case details, OpenCTI case), then click Publish to map.</p><a class="lnk" href="/">Open PARRYMATRIX</a>');return}
  if(!D)emptyMsg('<h2>Choose a case</h2><p class="mut" style="margin:0 0 12px">Pick the case whose asset map you want to open.</p><button class="pri2" data-h="pick">Open a case</button>');
  const box=document.createElement('div');box.className='gt picker';box.tabIndex=0;box.setAttribute('role','region');box.setAttribute('aria-label','Cases on this hub');
  box.innerHTML=`<table><thead><tr><th>Case</th><th>Customer</th><th>OpenCTI case</th><th>Published</th><th class="n">Nodes</th></tr></thead><tbody>${cs.map(c=>
    `<tr${c.published_at?` data-h="case" data-id="${esc(c.id)}"`:''}><td><b>${esc(c.id)}</b><div class="mut">${esc(c.name||'')}</div></td><td>${esc(c.customer||'—')}</td>`+
    `<td>${c.octi_case_id?esc(c.octi_case_name||c.octi_case_id):'<span class="mut">not bound</span>'}</td>`+
    `<td>${c.published_at?esc(dt(c.published_at))+'<div class="mut">'+esc(c.published_by||'')+'</div>':'<span class="mut">not published</span>'}</td><td class="n">${esc(fmt(c.nodes))}</td></tr>`).join('')}</tbody></table>`;
  modal('Open a case',box,[]);
}
async function openCase(id){
  HUB.case=id;try{history.replaceState(null,'','?case='+enc(id))}catch(e){}
  closeModal();if(!D)emptyMsg(`<h2>Loading ${esc(id)}…</h2>`);
  let r,j=null;
  try{r=await fetch(capi('/assetmap'),{credentials:'same-origin',cache:'no-store'})}catch(e){emptyMsg('<h2>The hub is not reachable</h2>');return}
  if(r.status===401){showLogin();return}
  try{j=await r.json()}catch(e){}
  if(!r.ok){emptyMsg(`<h2>${esc(id)}: no asset map</h2><p class="mut" style="margin:0 0 12px">${esc((j&&j.detail)||('HTTP '+r.status))}</p><button data-h="pick">Open another case</button>`);return}
  HUB.published={at:r.headers.get('X-Parry-Published-At'),by:r.headers.get('X-Parry-Published-By')};
  HUB.intel.clear();HUB.sum={};VCTX.clear();HUB.sel=null;HUB.bk=false;HUB.fitChains=true;HUB.loading=true;HUB.reloading=false;HUB.pinAsked.clear();CH.sel='';CH.step=null;CH.src=null;CH.tl=null;tlStop();
  $('#hubmsg').hidden=true;$('#intel').innerHTML='<p class="mut">Click a host or IP to see what OpenCTI holds on it.</p>';
  await loadPins();
  const nid=new URLSearchParams(location.search).get('node');if(nid)pendingFocus=nid;
  load(j,false);   // -> hubLoaded()
}
async function hubLoaded(){
  const [b,m]=await Promise.allSettled([api('GET',capi('/binding')),api('GET','/api/model')]);
  HUB.binding=b.status==='fulfilled'&&b.value.bound?b.value:null;HUB.unbound=b.status==='fulfilled'&&!b.value.bound;HUB.bk=true;
  HUB.model=m.status==='fulfilled'?m.value:null;
  paintHub();annCount();
  if(HUB.binding)await Promise.all([loadStatuses(),loadChains()]);else{paintChains();paintDrawBar()}
  HUB.fitChains=false;HUB.loading=false;
  hubStream();clearInterval(HUB.poll);HUB.poll=setInterval(()=>hubPoll(false),60000);
}
async function hubReloadMap(){
  if(!HUB.case||!D)return;
  let r,j=null;
  try{r=await fetch(capi('/assetmap'),{credentials:'same-origin',cache:'no-store'});j=await r.json()}catch(e){return}
  if(r.status===401){showLogin();return}
  if(!r.ok||!j)return;
  VCTX.clear();for(const s of HUB.steps)delete s._v;HUB.intel.clear();
  HUB.reloading=true;keepView=true;load(j,false);
  if(HUB.binding){await Promise.all([loadChains(true),loadStatuses(false)])}
  if(HUB.sel&&N.has(HUB.sel)){$('#det').innerHTML=detailHTML(N.get(HUB.sel));paintIntel(HUB.sel);ensureIntel(HUB.sel)}
}
async function hubManualSave(req,node){
  const r=node?await api('PUT',capi(`/manual-nodes/${enc(node.id)}`),req):await api('POST',capi('/manual-nodes'),req);
  await hubReloadMap();return r.node;
}
async function hubManualRemove(node){await api('DELETE',capi(`/manual-nodes/${enc(node.id)}`));if(HUB.sel===node.id)HUB.sel=null;await hubReloadMap()}
function paintHub(){
  if(!HUB.on)return;
  const b=HUB.binding,p=HUB.published||{},parts=[];
  if(p.at)parts.push(`published ${esc(dt(p.at))}${p.by?' by '+esc(p.by):''}`);
  parts.push(!HUB.bk?'checking the OpenCTI binding…':b?`OpenCTI: <a href="${esc(b.url||'#')}" target="_blank" rel="noopener noreferrer">${esc(b.octiCaseName||b.octiCaseId)}</a> · cust:${esc(b.customer)}`:'<b>not bound to an OpenCTI case</b>');
  if(HUB.offline)parts.push('<b>OpenCTI offline: showing the last published map</b>');
  parts.push(`<span id="presence">${esc(presenceText())}</span>`);
  if(HUB.user)parts.push('signed in as '+esc(HUB.user.name));
  $('#hubmeta').innerHTML=parts.join(' · ');
  const bd=$('#bDraw');bd.disabled=!b||!canWrite();
  bd.title=!b?'Bind this case to OpenCTI in PARRYMATRIX first.':!canWrite()?'Your OpenCTI account is read-only.':'Draw attack-chain steps on the map (Esc to stop)';
}
function presenceText(){const o=(HUB.presence||[]).filter(u=>!HUB.user||u.id!==HUB.user.id);return o.length?'also open: '+o.map(u=>u.name).join(', '):'only you have this case open'}
function setPresence(u){HUB.presence=u||[];const e=$('#presence');if(e)e.textContent=presenceText()}

/* ---------- live updates ---------- */
function hubStream(){
  if(HUB.es)HUB.es.close();
  const es=new EventSource(capi('/events'));HUB.es=es;
  const on=(t,f)=>es.addEventListener(t,e=>{let m;try{m=JSON.parse(e.data)}catch(_){return}f(m)});
  on('hello',m=>{if(m.loggedOut){es.close();HUB.es=null;showLogin('Your hub session ended. Sign in again.');return}setPresence(m.users)});
  on('presence',m=>setPresence(m.users));
  for(const t of ['step.created','step.updated','step.deleted'])on(t,m=>{evtNote(m);soon('chains',()=>loadChains(false))});
  for(const t of ['host.linked','host.status'])on(t,m=>{evtNote(m);soon('stat',()=>loadStatuses(false));if(m.node&&m.node===HUB.sel)soon('intel',()=>loadIntel(HUB.sel,false))});
  for(const t of ['manual.created','manual.updated','manual.deleted'])on(t,m=>{evtNote(m);if(m.by!==(HUB.user&&HUB.user.name))soon('map',()=>hubReloadMap(),400)});
  for(const t of ['note.created','note.attached'])on(t,m=>{evtNote(m);if([...(m.nodes||[]),m.node].includes(HUB.sel))soon('intel',()=>loadIntel(HUB.sel,false))});
  on('snapshot.published',m=>{const b=$('#hubmsg');b.hidden=false;
    b.innerHTML=`<span>${esc(m.by||'A teammate')} published a new asset map${m.publishedAt?' at '+esc(dt(m.publishedAt)):''}.</span><button data-h="reload">Load it</button><button data-h="hidemsg">Later</button>`});
  es.onerror=()=>{if(es.readyState===2&&HUB.es===es){HUB.es=null;setTimeout(async()=>{try{await api('GET','/api/me');if(!HUB.es&&HUB.case)hubStream()}catch(e){}},5000)}};
}
function evtNote(m){
  if(!m.by||!HUB.user||m.by===HUB.user.name)return;
  const nm=id=>nameOf(N.get(id))||id||'a host';
  const t={'step.created':`added a step to ${m.chain||'a chain'}`,'step.updated':`edited a step of ${m.chain||'a chain'}`,'step.deleted':'deleted a chain step',
    'host.linked':`linked ${nm(m.node)} to OpenCTI`,'host.status':`set ${nm(m.node)} to ${m.status||'no status'}`,
    'note.created':'added an opnote','note.attached':`attached a note to ${nm(m.node)}`,
    'manual.created':`added ${m.label||'a host'} to the map`,'manual.updated':`edited ${m.label||'a manual host'}`,'manual.deleted':`removed ${m.label||'a manual host'} from the map`}[m.type];
  if(t)toast(`${m.by} ${t}`,3000);
}
async function hubPoll(manual){
  if(!HUB.on||!HUB.case||!HUB.user||!D)return;
  if(HUB.binding){await loadChains(true);await loadStatuses(false);if(HUB.sel&&HUB.intel.has(HUB.sel))loadIntel(HUB.sel,!!manual)}
  else{try{const j=await api('GET',capi('/binding'));if(j.bound){HUB.binding=j;HUB.unbound=false;paintHub();annCount();loadStatuses();loadChains();paintChains()}}catch(e){}}
  if(manual)toast(HUB.offline?'OpenCTI is not reachable: still showing the last published map.':'Re-read OpenCTI.');
}

/* ---------- IR statuses (node rings, ir: filter) ---------- */
async function loadStatuses(refresh){
  if(!HUB.binding)return;
  let j;try{j=await api('GET',capi('/statuses'+(refresh?'?refresh=true':'')))}catch(e){return}
  HUB.offline=j.status==='offline';
  if(!HUB.offline){HUB.ir=j.statuses||{};HUB.linked=new Set(j.linked||[])}
  paintRings();paintHub();if(/\bir:/i.test(st.q))applyFilter();
}
function paintRings(){if(!cy)return;cy.batch(()=>cy.nodes().forEach(e=>{if(e.hasClass('ext')||e.isParent())return;const t=tagOf(e.data('rid'));
  if(t&&TAGS[t]){if(e.data('tag')!==t)e.data('tag',t)}else if(e.data('tag'))e.removeData('tag')}));legend()}

/* ---------- Intel tab ---------- */
function ensureIntel(id){const j=HUB.intel.get(id);if(!j||Date.now()-j._at>60000)loadIntel(id,false)}
const SECK='parry.map.intel.open';
const secOpen=()=>{try{return new Set(JSON.parse(localStorage.getItem(SECK)||'[]'))}catch(e){return new Set()}};
// recorded on the analyst's own click (or Enter on the heading), not on the toggle event: the panel is redrawn whenever
// OpenCTI is re-read, and a redraw must never be mistaken for a choice
document.addEventListener('click',e=>{const s=e.target.closest&&e.target.closest('details.is[data-sec]>summary');if(!s)return;const d=s.parentElement,o=secOpen();
  if(d.open)o.delete(d.dataset.sec);else o.add(d.dataset.sec);try{localStorage.setItem(SECK,JSON.stringify([...o]))}catch(_){}},true);
async function loadIntel(id,refresh){
  const n=N.get(id);if(!HUB.binding||!n||(n.type!=='host'&&n.type!=='ip'&&n.type!=='external'))return;
  if(HUB.busy.has(id)&&!refresh)return;
  HUB.busy.add(id);if(HUB.sel===id)paintIntel(id);
  let j;
  try{j=await api('GET',capi(`/hosts/${enc(id)}/intel${refresh?'?refresh=true':''}`))}
  catch(e){if(e.status===401){HUB.busy.delete(id);return}j={node:id,status:'error',detail:e.message,code:e.body&&e.body.code}}
  HUB.busy.delete(id);j._at=Date.now();HUB.intel.set(id,j);
  if(j.status==='offline'&&!HUB.offline){HUB.offline=true;paintHub()}else if(HUB.offline&&j.status!=='offline'&&j.status!=='error'){HUB.offline=false;paintHub()}
  if(j.status==='linked'&&!j.external){HUB.linked.add(id);const v=(j.intel||{}).irStatus||undefined;if(HUB.ir[id]!==v){if(v)HUB.ir[id]=v;else delete HUB.ir[id];paintRings()}}
  if(HUB.sel===id)paintIntel(id);
}
function intelChip(s){return s==='linked'?'<span class="ichip ok">Linked</span>':s==='possible'?'<span class="ichip maybe">Possible matches</span>':
  s==='none'?'<span class="ichip">Not in OpenCTI</span>':s==='offline'?'<span class="ichip bad">OpenCTI offline</span>':'<span class="ichip bad">Error</span>'}
function paintIntel(id){
  const p=$('#intel');if(!p)return;const n=N.get(id);
  const drawing=CH.draw?`<p class="note">Drawing chain <b>${esc(CH.active||'(unnamed)')}</b>: click the source host, then the target host. Esc stops.</p>`:'';
  if(!n){p.innerHTML=drawing+(String(id||'').startsWith('ext:')?extHTML(id):'<p class="mut">Click a host or IP to see what OpenCTI holds on it.</p>');return}
  let h=drawing+`<h2>${esc(nameOf(n))}</h2><div class="sub">${esc(n.type)} · <code>${esc(n.id)}</code></div>`;
  if(n.type!=='host'&&n.type!=='ip'&&n.type!=='external'){p.innerHTML=h+'<p class="mut">Only hosts and IPs link to OpenCTI. Click one on the map.</p>';return}
  if(!HUB.binding){p.innerHTML=h+`<p class="note">${HUB.unbound?'This case is not bound to an OpenCTI case yet. In PARRYMATRIX open Case details, set the OpenCTI case, save, then Publish to map again.':'The OpenCTI binding could not be read from the hub.'}</p>`;return}
  const j=HUB.intel.get(id),busy=HUB.busy.has(id);
  if(!j){p.innerHTML=h+'<p class="mut">Loading from OpenCTI…</p>';return}
  h+=`<div class="ihead">${intelChip(j.status)}${busy?'<span class="mut">refreshing…</span>':''}<button class="lnk" data-h="irefresh" data-id="${esc(id)}">Refresh</button></div>`;
  if(j.status==='offline'||j.status==='error'){p.innerHTML=h+`<p class="err">${esc(j.detail||'')}</p><p class="hint">The map still works from the published snapshot. Try Refresh in a moment.</p>`;return}
  const r=j.resolution||{},w=canWrite();
  if(n.type==='external'){   // attacker infrastructure is an observable in the case: no System, no IR status, no opnotes of its own
    if(j.status==='linked')h+=`<p class="hint" style="margin:0 0 4px">${esc(r.observable.type)} observable ${olink(r.observable.url,r.observable.value)} · in this case</p>`+intelSections(id,j.intel||{});
    else h+=`<p class="hint" style="margin:0 0 6px">This address is not in the OpenCTI case yet. Using it in a chain step adds it too.</p>${w?`<div class="btnrow"><button data-h="anchor" data-id="${esc(id)}">Create observable in case</button></div><p class="hint">Creates the ${esc(r.observableType||n.kind)} observable <b>${esc(n.value)}</b> and adds it to the case.</p>`:''}`;
    p.innerHTML=h;return}
  if(j.status==='linked'){
    const ir=(j.intel||{}).irStatus||'';
    const cn=(j.intel||{}).counts||{},sumTxt=[[cn.opnotes,'opnote'],[cn.unlinked,'unlinked mention'],[cn.chainSteps,'chain step'],[cn.containers,'case or report','cases and reports'],[cn.relationships,'relationship'],[cn.sightings,'sighting'],[cn.indicators,'indicator']]
      .filter(x=>x[0]>0).map(([k,one,many])=>`${k} ${k===1?one:many||one+'s'}`).join(' · ');
    h+=`<p class="hint" id="isum" style="margin:0 0 4px">${ir?`<b>${esc(TAGS[ir]?.[0]||ir)}</b> · `:''}${esc(sumTxt||'Nothing recorded on this host yet')}</p>
<p class="hint" style="margin:0 0 4px">System ${olink(r.system.url,r.system.name)} · ${r.method==='auto'?'matched automatically (the one strong match in the case)':'linked by an analyst'}</p>`;
    h+=`<div class="btnrow">${w?`<select data-hir="${esc(id)}" aria-label="IR status"><option value="">IR status: none</option>${HUB_ST.map(s=>`<option value="${s}"${s===ir?' selected':''}>${esc(TAGS[s][0])}</option>`).join('')}</select><button data-h="note" data-id="${esc(id)}">New opnote</button>`:ir?`<span class="chip">IR status: ${esc(TAGS[ir]?.[0]||ir)}</span>`:''}${HUB.model&&HUB.model.available?`<button data-h="sum" data-id="${esc(id)}"${HUB.sum[id]&&HUB.sum[id].busy?' disabled':''}>Summarize host</button>`:''}</div>`;
    if(!w)h+='<p class="hint">Read-only OpenCTI account: you can look, not change.</p>';
    h+=sumHTML(id)+intelSections(id,j.intel||{});
  }else{
    const cs=r.candidates||[];
    if(cs.length)h+='<p class="hint" style="margin:0 0 6px">Nothing is assumed: link the one that is this host, or create a new System for it.</p>'+cs.map(c=>
      `<div class="it"><div class="t">${esc(c.name)} <span class="chip">${esc(c.entityType||c.kind)}</span><span class="chip">${esc(c.strength)}</span>${c.inCase?'':'<span class="chip">not in this case yet</span>'}</div>`+
      `<div class="m">${esc((c.reasons||[]).join('; '))}</div><div class="btnrow">${w?`<button data-h="link" data-id="${esc(id)}" data-oid="${esc(c.id)}">${c.kind==='system'||c.entityType==='System'?'Link':'Link (creates its System)'}</button>`:''}${olink(c.url)}</div></div>`).join('');
    else h+='<p class="hint" style="margin:0 0 6px">No System, Hostname or IP in this OpenCTI case matches this host.</p>';
    if(w)h+=`<div class="btnrow"><button data-h="anchor" data-id="${esc(id)}">Create System in case</button></div><p class="hint">Creates the System <b>${esc(r.anchorName||'')}</b> in the case and links its Hostname / IP observables (existing ones are reused).</p>`;
  }
  p.innerHTML=h;
}
function sec(key,title,items,render){
  // empty sections are left out; the rest start closed unless this analyst opened that kind of section before
  if(!items.length)return '';
  return `<details class="is" data-sec="${key}"${secOpen().has(key)?' open':''}><summary>${esc(title)}<span class="n">${items.length}</span></summary>${items.map(render).join('')}</details>`}
function intelSections(id,i){
  const w=canWrite(),hid=i.hidden||{};
  const by=(a,t)=>esc([a||'unknown',dt(t)].filter(Boolean).join(' · '));
  let h=sec('containers','Cases and reports',i.containers||[],c=>`<div class="it"><div class="t">${esc(c.name||c.id)}${c.isBoundCase?' <span class="chip">this case</span>':''}</div><div class="m">${esc(c.type)} · ${by(c.author,c.created)}</div>${olink(c.url)}</div>`);
  h+=sec('opnotes','Opnotes',i.opnotes||[],n=>`<div class="it"><details><summary><div class="t">${esc(n.abstract||firstLine(n.content))}${n.modelAssisted?' <span class="chip">model-assisted</span>':''}</div><div class="m">${by(n.author,n.created)} · show note</div></summary><div class="md">${md(n.content)}</div>${olink(n.url)}</details></div>`);
  h+=sec('unlinked','Unlinked mentions',i.unlinked||[],n=>`<div class="it"><div class="t">${esc(n.abstract||firstLine(n.content))}</div><div class="m">${by(n.author,n.created)} · mentions ${esc((n.matched||[]).join(', '))}</div>${n.snippet?`<span class="snip">${esc(n.snippet)}</span>`:''}<div class="btnrow">${w?`<button data-h="attach" data-id="${esc(id)}" data-note="${esc(n.id)}">Attach host</button>`:''}${olink(n.url)}</div></div>`);
  h+=sec('steps','Chain steps',i.chainSteps||[],s0=>{const s=HUB.byStep.get(s0.id)||s0,v=stepVis(s);return `<div class="it"><div class="t"><span class="sw2" style="background:${esc(HUB.colors[s.chain]||'#888')}"></span>${esc(s.chain)} #${esc(s.n)} · ${esc(epNm(s.source))} → ${esc(epNm(s.target))}</div><div class="m">${esc(s.technique||'no technique')} ${esc(ttpName(s.technique))} · ${esc(tshort(s.startTime))} UTC ${visBadge(v)}</div><div class="btnrow"><button data-h="showstep" data-sid="${esc(s.id)}">Show on map</button>${olink(s.url)}</div></div>`});
  h+=sec('rels','Relationships',i.relationships||[],r=>`<div class="it"><div class="t">${r.direction==='out'?'→':'←'} ${esc(r.type)} ${esc(r.other&&r.other.name)} <span class="chip">${esc(r.other&&r.other.type)}</span></div><div class="m">${r.via==='observable'?'via its observable · ':''}${by(r.author,r.startTime)}</div>${r.description?`<span class="snip">${esc(r.description)}</span>`:''}${olink(r.url)}</div>`);
  h+=sec('sightings','Sightings',i.sightings||[],s=>`<div class="it"><div class="t">${esc(s.observable)} seen in ${esc(s.where||'?')}${s.negative?' <span class="chip">negative</span>':''}${s.shared?' <span class="chip" title="An IP or hostname can belong to unrelated networks: check the source">shared observable</span>':''}</div><div class="m">${esc(s.count??'?')}× · ${esc(dt(s.firstSeen))} → ${esc(dt(s.lastSeen))} · ${esc(s.source||'')}</div>${olink(s.url)}</div>`);
  h+=sec('indicators','Indicators',i.indicators||[],x=>`<div class="it"><div class="t">${esc(x.name)}${x.revoked?' <span class="chip">revoked</span>':''}</div><div class="m">score ${esc(x.score??'—')} · on ${esc(x.observable||'')}${x.validUntil?' · valid until '+esc(dt(x.validUntil)):''}</div>${x.pattern?`<code class="snip">${esc(x.pattern)}</code>`:''}${olink(x.url)}</div>`);
  const hidTxt=[hid.otherCustomer?`${hid.otherCustomer} from another customer`:'',hid.unlabelled?`${hid.unlabelled} without a customer label`:''].filter(Boolean).join(', ');
  if(hidTxt)h+=`<p class="hint">Hidden from this panel: ${esc(hidTxt)}.</p>`;
  return h;
}
function md(src){
  if(!MD){
    MD=new marked.Marked({gfm:true,breaks:true,async:false,renderer:{html(t){return esc(t.raw!=null?t.raw:t.text)}}});
    DOMPurify.addHook('afterSanitizeAttributes',n=>{if(n.tagName==='A'){const h=n.getAttribute('href')||'';if(!/^(https?:|mailto:)/i.test(h))n.removeAttribute('href');n.setAttribute('target','_blank');n.setAttribute('rel','noopener noreferrer')}});
  }
  let html;try{html=MD.parse(String(src||''))}catch(e){return '<pre>'+esc(src)+'</pre>'}
  return DOMPurify.sanitize(html,{FORBID_TAGS:['img','style','form','input','button','textarea','select','iframe','svg','math','video','audio','source','picture','link','meta'],FORBID_ATTR:['style','class','id','srcset','name']});
}
function hubAnnBlock(n){
  if(n.type!=='host'&&n.type!=='ip')return '';const t=tagOf(n.id);
  return `<div class="ann"><b>IR status and notes</b><p class="hint" style="margin:0">Kept in OpenCTI.${t?` Status: <b>${esc(TAGS[t]?.[0]||t)}</b>.`:''} <button class="lnk" data-h="tab" data-tab="intel">Open the Intel tab</button></p></div>`}
function extHTML(rid){
  if(rid==='ext:*')return '<h2>External</h2><p class="mut">Stands for attacker infrastructure. While drawing a chain, click it and enter the IP address or domain.</p>';
  const ss=HUB.steps.filter(s=>s.source.nodeId===rid||s.target.nodeId===rid);
  return `<h2>${esc(rid.slice(4))}</h2><div class="sub">external · attacker infrastructure</div>${rows([['In steps',ss.map(s=>`<button class="lnk" data-h="showstep" data-sid="${esc(s.id)}">${esc(s.chain)} #${esc(s.n)}</button>`).join('')||'none']])}
<div class="btnrow"><button data-h="keepext" data-v="${esc(rid.slice(4))}">Keep on the map</button></div><p class="hint">Keeps this address as a node of its own, so it can be picked again for another step.</p>`}

/* ---------- write actions ---------- */
async function write(btn,id,fn,ok){
  if(btn)btn.disabled=true;
  try{const r=await fn();toast(ok+(r&&r.warning?' '+r.warning:''),r&&r.warning?6000:2600);await Promise.all([loadIntel(id,true),loadStatuses(false)]);return r}
  catch(e){if(e.status!==401)problem(e)}
  finally{if(btn&&btn.isConnected)btn.disabled=false}
}
function problem(e,title='OpenCTI did not take that change'){
  const b=e.body||{};let extra='';
  if(b.code==='MISSING_LABELS')extra=`<p class="hint">Your OpenCTI account cannot create labels. Ask an OpenCTI admin to create ${esc((b.labels||[]).join(', '))} (or run <code>parry labels</code> once with an admin token), then try again.</p>`;
  else if(b.code==='NEEDS_LINK'&&b.node)extra=`<p class="hint"><button class="lnk" data-h="openintel" data-id="${esc(b.node)}">Open the Intel tab for ${esc(nameOf(N.get(b.node))||b.node)}</button></p>`;
  else if(e.status===403)extra='<p class="hint">Your OpenCTI account is not allowed to make this change.</p>';
  modal(title,`<p style="margin:0">${esc(e.message)}</p>${extra}`,[]);
}
document.addEventListener('change',e=>{
  const s=e.target.closest('select[data-hir]');if(!s||!HUB.on)return;const id=s.dataset.hir,v=s.value||null;
  write(s,id,async()=>{const r=await api('PUT',capi(`/hosts/${enc(id)}/status`),{status:v});if(v)HUB.ir[id]=v;else delete HUB.ir[id];paintRings();return r},
    v?`IR status set to ${TAGS[v][0]}.`:'IR status cleared.');
});
function noteForm(id,pre={}){
  const n=N.get(id);if(!n||!HUB.binding)return;
  const others=[...HUB.linked].filter(x=>x!==id&&N.has(x)).sort((a,b)=>nameOf(N.get(a)).localeCompare(nameOf(N.get(b)),undefined,{numeric:true}));
  const f=document.createElement('div');f.className='form';
  f.innerHTML=`<label>Title<input type="text" id="nfA" maxlength="500" placeholder="One line: what you saw"></label>
<label>Note (Markdown)<textarea id="nfC" rows="10" maxlength="100000"></textarea></label>
<p class="hint" style="margin:0">Saved in the OpenCTI case as you, attached to <b>${esc(nameOf(n))}</b>, labelled cust:${esc(HUB.binding.customer)}${pre.modelAssisted?' and <b>model-assisted</b>. Edit it first: it becomes your note':''}.</p>
${others.length?`<label>Also attach to (Ctrl or Cmd-click for several)<select id="nfH" multiple>${others.map(x=>`<option value="${esc(x)}">${esc(nameOf(N.get(x)))}</option>`).join('')}</select></label>`:''}
<p class="err" id="nfE" hidden></p>`;
  $('#nfA',f).value=pre.abstract||'';$('#nfC',f).value=pre.content||'';
  let busy=false;
  modal(pre.modelAssisted?'Save summary as opnote':'New opnote',f,[['Save to OpenCTI',async()=>{
    if(busy)return;const c=$('#nfC',f).value.trim();if(!c){$('#nfE',f).textContent='Write the note first.';$('#nfE',f).hidden=false;return}
    busy=true;const hs=$('#nfH',f),hosts=[id,...(hs?[...hs.selectedOptions].map(o=>o.value):[])];
    try{await api('POST',capi('/notes'),{abstract:$('#nfA',f).value.trim(),content:c,hosts,modelAssisted:!!pre.modelAssisted});
      closeModal();toast('Opnote saved to OpenCTI.');if(pre.modelAssisted)delete HUB.sum[id];loadIntel(id,true)}
    catch(e){if(e.status!==401){$('#nfE',f).textContent=e.message;$('#nfE',f).hidden=false}}
    finally{busy=false}},1]]);
  $('#modal').dataset.sticky='1';setTimeout(()=>$('#nfA',f).focus(),0);
}

/* ---------- local model (suggest only) ---------- */
async function summarize(id){
  HUB.sum[id]={busy:true};paintIntel(id);
  try{HUB.sum[id]=await api('POST',capi(`/hosts/${enc(id)}/summary`))}
  catch(e){if(e.status===401){delete HUB.sum[id];return}HUB.sum[id]={error:e.message}}
  if(HUB.sel===id)paintIntel(id);
}
function sumHTML(id){
  const s=HUB.sum[id];if(!s)return '';
  if(s.busy)return '<div class="sum"><span class="lab">Model summary — verify</span><p class="mut">The local model is reading this host’s notes and chain steps…</p></div>';
  if(s.error)return `<div class="sum"><span class="lab">The local model could not summarize</span><p>${esc(s.error)}</p><div class="btnrow"><button data-h="dropsum" data-id="${esc(id)}">Dismiss</button></div></div>`;
  const refs=Object.entries(s.refs||{});
  return `<div class="sum"><div><span class="lab">${esc(s.label||'Model summary — verify')}</span> <span class="mut">${esc(s.model||'')} · ${esc(fmt(s.tookMs))} ms · from ${esc(s.noteCount)} notes and ${esc(s.stepCount)} steps</span></div>`+
    (s.sentences||[]).map(x=>`<p${x.cited?'':' class="unc" title="Cites no note: check this against the notes"'}>${esc(x.text)}</p>`).join('')+
    (s.uncited?`<p class="hint">${esc(s.uncited)} sentence(s) cite no source (dotted underline): check them.</p>`:'')+
    (refs.length?`<b style="font-size:12px">Sources</b><ol>${refs.map(([k,r])=>`<li>[${esc(k)}] ${r.url?olink(r.url,r.title||k):esc(r.title||r.type||k)}${r.author?' · '+esc(r.author):''}</li>`).join('')}</ol>`:'')+
    `<div class="btnrow">${canWrite()?`<button data-h="savesum" data-id="${esc(id)}">Save as opnote</button>`:''}<button data-h="dropsum" data-id="${esc(id)}">Discard</button></div></div>`;
}
function saveSummary(id){
  const s=HUB.sum[id];if(!s||!s.text)return;
  const src=Object.entries(s.refs||{}).map(([k,r])=>`- [${k}] ${r.title||r.type||''}${r.url?` (${r.url})`:''}`).join('\n');
  noteForm(id,{abstract:`Model-assisted summary: ${nameOf(N.get(id))}`,content:s.text+(src?`\n\nSources:\n${src}`:''),modelAssisted:true});
}

/* ---------- one-time import of this browser's annotations ---------- */
function annHosts(){return Object.keys(ann).filter(k=>{const n=N.get(k),a=ann[k]||{};return n&&(n.type==='host'||n.type==='ip')&&((a.tag&&HUB_ST.includes(a.tag))||(a.note||'').trim())})}
function hubAnnCount(){
  const k=annHosts().length;
  $('#annN').textContent=k?`${k} node${k===1?' has':'s have'} annotations in this browser from before the hub. Move them into OpenCTI:`:'IR status and notes are kept in OpenCTI: see the Intel tab.';
  $('#bAnnImp').hidden=!k||!HUB.binding||!canWrite();$('#annBox').hidden=!k;
}
function importAnn(){
  const ids=annHosts();if(!ids.length||!HUB.binding)return;
  const nt=ids.filter(k=>HUB_ST.includes(ann[k].tag)).length,nn=ids.filter(k=>(ann[k].note||'').trim()).length;
  modal('Import annotations into OpenCTI',`<p style="margin:0">This browser holds annotations for <b>${ids.length}</b> node(s) of this case: ${nt} status tag(s) and ${nn} note(s). Import writes them to the OpenCTI case as you: tags become the hosts' ir: labels, notes become opnotes attached to the host. Imported annotations are then removed from this browser.</p><p class="hint">Hosts not linked to OpenCTI yet are skipped and stay here: link them from the Intel tab, then import again.</p>`,
    [['Import',async()=>{closeModal();await doImport(ids)},1]]);
}
async function doImport(ids){
  let ok=0;const skip=[];
  for(const id of ids){const a=ann[id];
    try{if(HUB_ST.includes(a.tag))await api('PUT',capi(`/hosts/${enc(id)}/status`),{status:a.tag});
      if((a.note||'').trim())await api('POST',capi('/notes'),{abstract:`Map annotation: ${nameOf(N.get(id))}`,content:a.note.trim(),hosts:[id]});
      delete ann[id];ok++}
    catch(e){if(e.status===401)break;skip.push([id,e.message])}}
  saveAnn();loadStatuses(false);HUB.intel.clear();if(HUB.sel)loadIntel(HUB.sel,true);
  modal('Import finished',`<p style="margin:0">Imported ${ok} annotation(s) into OpenCTI.${skip.length?` Skipped ${skip.length}, still in this browser:`:''}</p>${skip.length?`<ul>${skip.map(([id,m])=>`<li><b>${esc(nameOf(N.get(id)))}</b>: ${esc(m)}</li>`).join('')}</ul>`:''}`,[]);
}

/* ---------- pinned layouts (shared per case and view) ---------- */
const pinSafe=v=>String(v).replace(/[^A-Za-z0-9._ -]/g,'_').slice(0,70);
function pinKey(){
  if(st.view==='overview')return st.cluster&&N.has(st.cluster)?'cluster:'+pinSafe(N.get(st.cluster).label):'overview';
  if(st.view==='subnet')return st.hq?null:'subnet:'+pinSafe(N.get(st.subnet)?.cidr||'none')+(st.page?' p'+(st.page+1):'');
  if(st.view==='chain')return 'chain:'+pinSafe(st.chain);
  return st.view;
}
async function loadPin(k){
  HUB.pinAsked.add(k);
  try{const j=await api('GET',capi('/layout/'+enc(k)));if(j&&j.positions&&Object.keys(j.positions).length){HUB.pins[k]=j;return true}}catch(e){}
  return false;
}
async function loadPins(){HUB.pins={};HUB.pinAsked.clear();await Promise.all(['overview','subnets','logflow','keyterrain'].map(loadPin))}
function applyPins(){const k=pinKey(),L0=k&&HUB.pins[k],p=L0&&L0.positions;if(!p||!cy)return 0;let n=0;
  cy.batch(()=>cy.nodes().forEach(e=>{if(e.isParent())return;const q=p[e.id()];if(q&&isFinite(q.x)&&isFinite(q.y)){e.position({x:q.x,y:q.y});n++}}));return n}
function paintPinHint(k,ignored){const h=$('#pinHint'),key=pinKey(),L0=key&&HUB.pins[key];
  if(ignored&&L0){h.hidden=false;h.textContent='Automatic layout (the pinned one is ignored until you drag a node or reload).';return}
  if(k&&L0){h.hidden=false;h.textContent=`Pinned layout${L0.updatedBy?' by '+L0.updatedBy:''}. Drag nodes to change it for everyone; Re-layout ignores it.`}else h.hidden=true}
let pinT;
function savePins(){
  if(!HUB.on||!HUB.user||!cy)return;clearTimeout(pinT);
  pinT=setTimeout(async()=>{const pos={};if(!cy)return;cy.nodes().forEach(e=>{if(e.isParent()||e.hasClass('extany')||e.hasClass('peer'))return;const q=e.position();pos[e.id()]={x:Math.round(q.x),y:Math.round(q.y)}});
    const v=pinKey();if(!v)return;try{await api('PUT',capi('/layout/'+enc(v)),{positions:pos});HUB.pins[v]={positions:pos,updatedBy:HUB.user.name,updatedAt:new Date().toISOString()};if(pinKey()===v)paintPinHint(1)}catch(e){}},700);
}

/* ---------- attack chains: data, colours, visibility ---------- */
async function loadChains(refresh){
  if(!HUB.binding)return;
  let j;try{j=await api('GET',capi('/chains'+(refresh?'?refresh=true':'')))}catch(e){return}
  if(j.status==='offline'){if(!HUB.offline){HUB.offline=true;paintHub()}return}
  HUB.chains=j.chains||[];HUB.steps=HUB.chains.flatMap(c=>c.steps);HUB.byStep=new Map(HUB.steps.map(s=>[s.id,s]));
  HUB.chainNodes=new Map();
  for(const s of HUB.steps){let m=HUB.chainNodes.get(s.chain);if(!m)HUB.chainNodes.set(s.chain,m=new Set());for(const e of [s.source,s.target])if(e.nodeId)m.add(e.nodeId)}
  HUB.colors=chainColors();
  if(CH.sel&&!HUB.chainNodes.has(CH.sel))CH.sel='';
  if(CH.step&&!HUB.byStep.has(CH.step))CH.step=null;
  if(CH.tl!=null&&CH.tl>tlSteps().length)CH.tl=null;
  const dl=$('#chainList');if(dl)dl.innerHTML=HUB.chains.map(c=>`<option value="${esc(c.chain)}"></option>`).join('');
  const first=HUB.fitChains;HUB.fitChains=false;
  drawChains();paintChains();paintDrawBar();
  if(first&&cyReady&&HUB.steps.length)fit();   // the case's chains came in after the first fit: bring them into view, once
  if(/\bchain:/i.test(st.q))applyFilter();
  if(HUB.sel&&HUB.intel.has(HUB.sel)&&$('#intel')&&!$('#intel').hidden)paintIntel(HUB.sel);
}
function chainColors(){
  // stable for everyone: a chain's colour depends on its name and the set of chains in the case, not on load order
  const names=[...new Set(HUB.steps.map(s=>s.chain))].sort(),used=new Set(),out={};
  const P=CHC[isDark()?'dark':'light'];
  for(const n of names){let h=0;for(const c of n)h=(h*31+c.charCodeAt(0))>>>0;let i=h%P.length,k=0;while(used.has(i)&&k++<P.length)i=(i+1)%P.length;used.add(i);out[n]=P[i]}
  return out;
}
const VCTX=new Map();
function sc(){if(!SCO)SCO=PARRYScoring.create(JSON.parse($('#scoring-data').textContent));return SCO}
function nodeCtx(n){let c=VCTX.get(n.id);if(!c){c=sc().nodeContext(n,D.settings||{});VCTX.set(n.id,c)}return c}
function ttpName(id){if(!id)return '';const T=sc().T,t=T[id];if(!t)return '';const p=id.includes('.')?T[id.split('.')[0]]:null;return p?`${p.n}: ${t.n}`:t.n}
/* A step's badge: its technique scored on the target host (the source host when the target is external), from that
   host's own telemetry plus the network sources that see it. Same module and inputs as PARRYMATRIX. */
function visOn(node,tech){if(!tech)return {st:'none',node};if(!node)return {st:'na',node:null};const ex=sc().explain(tech,nodeCtx(node));return {st:ex.status,node,ex}}
function stepVis(s){
  if(s._v)return s._v;
  const ext=!!s.target.external,ep=ext?s.source:s.target,node=ep.nodeId&&!ep.external?N.get(ep.nodeId):null;
  return s._v={...visOn(node,s.technique),ext};
}
function visText(v){
  if(v.st==='none')return 'No technique set for this step.';
  if(!v.node)return 'The host is not in this asset map: no score.';
  const ex=v.ex,on=nameOf(v.node)+(v.ext?' (the source host: the target is external)':'');
  if(!ex)return '';
  if(ex.status==='full'||ex.status==='part'){const src=[],base=x=>x.replace(/ \(equivalent\)$/,'');
    for(const x of ex.satisfied.flatMap(y=>y.sources))if(!src.some(y=>base(y)===base(x)))src.push(x);
    return `on ${on} via ${src.join(', ')||'—'}`+(ex.status==='part'&&ex.missing.length?`; missing ${ex.missing.map(m=>m.dataComponent).join(', ')}`:'')}
  if(ex.status==='blind')return `on ${on}: missing ${ex.missing.map(m=>`${m.dataComponent} (needs ${m.needs.slice(0,3).join(' / ')}${m.needs.length>3?' …':''})`).join('; ')||'its data sources'}`;
  return `no ATT&CK analytic for ${ex.id} on ${nameOf(v.node)}'s platform`;
}
const visBadge=v=>`<span class="vb" style="background:var(${VISV[v.st]||VISV.na})" title="${esc(visText(v))}">${VISM[v.st]||''} ${esc(VISL[v.st]||v.st)}</span>`;
function hubRestyle(){HUB.colors=chainColors();if(cy&&cyReady)drawChains();paintChains();if(HUB.sel&&N.has(HUB.sel)&&HUB.intel.has(HUB.sel))paintIntel(HUB.sel)}

/* ---------- attack chains: drawing on the graph ---------- */
function hubStyles(c){if(!HUB.on)return [];return [
  {selector:'edge.step',style:{width:3.5,'line-color':'data(ccol)','target-arrow-shape':'triangle','target-arrow-color':'data(ccol)','arrow-scale':1.25,
    'curve-style':'unbundled-bezier','control-point-distances':'data(cpd)','control-point-weights':.5,opacity:1,'z-index':40,label:'data(badge)',
    'font-family':'Inter, system-ui, sans-serif','font-size':13,'font-weight':700,color:'#fff','text-background-color':'data(vcol)','text-background-opacity':1,
    'text-background-shape':'roundrectangle','text-background-padding':4,'text-border-color':'data(ccol)','text-border-width':2,'text-border-opacity':1,
    'text-outline-width':0,'min-zoomed-font-size':0}},
  {selector:'edge.step.agg',style:{width:5}},
  {selector:'edge.step.loop',style:{'curve-style':'bezier','loop-direction':'-45deg','loop-sweep':'-60deg','control-point-step-size':70}},
  {selector:'node.ext',style:{shape:'pentagon',width:26,height:26,'background-color':c.ext,label:'data(label)','font-size':10,'font-weight':600}},
  {selector:'node.extany',style:{shape:'round-rectangle',width:30,height:30,'background-color':c.red,'border-width':3,'border-style':'dashed','border-color':c.ink}},
  {selector:'node.src',style:{'underlay-color':c.red,'underlay-padding':12,'underlay-opacity':.55}},
  {selector:'edge.step.stepsel',style:{width:7}},
  {selector:'edge.step.hop',style:{width:8}},
  {selector:'node.hopn',style:{'underlay-color':c.fwd,'underlay-padding':12,'underlay-opacity':.65}},
  {selector:'.step.dim',style:{opacity:.1}},
  {selector:'.cdim',style:{opacity:.12}},
  {selector:'edge.tfut',style:{opacity:.07,label:''}},
  {selector:'.chide',style:{display:'none'}},
]}
function afterLayout(){
  cyReady=true;if(!HUB.on)return;
  const ign=CH.noPins;CH.noPins=false;paintPinHint(ign?0:applyPins(),ign);drawChains();
  // a pinned layout for a drill-down level is fetched the first time that level is shown
  const k=pinKey();if(k&&!HUB.pinAsked.has(k)&&HUB.user)loadPin(k).then(ok=>{if(ok&&cy&&cyReady&&pinKey()===k&&!CH.noPins){paintPinHint(applyPins(),false);drawChains();fit()}});
}
/* where a step's end is drawn on the level that is showing: the host itself, else its subnet tile, else its cluster tile */
function rep(id){
  if(!cy||!id)return null;if(cy.getElementById(id).length)return id;
  const s=subOf(id);if(s&&cy.getElementById(s).length&&cy.getElementById(s).hasClass('subleaf'))return s;
  const c=s&&clusterOf.get(s);if(c&&cy.getElementById(c).length)return c;
  return null;
}
function drawChains(){
  if(!HUB.on||!cy||!cyReady)return;
  const old={};cy.nodes('.ext, .peer').forEach(e=>{old[e.id()]={...e.position()}});
  let hidden=0;
  cy.batch(()=>{
    cy.remove('.step, .ext, .peer');
    const steps=st.view==='chain'?HUB.steps.filter(s=>s.chain===st.chain):HUB.steps;
    const bb=cy.elements().boundingBox(),pk=pinKey(),pins=(pk&&HUB.pins[pk]||{}).positions||{};let slot=0;
    const x0=isFinite(bb.x2)?bb.x2+170:0,y0=isFinite(bb.y1)?bb.y1+30:0;
    const taken=[],place=id=>{let q=old[id]||pins[id];
      while(!q||taken.some(t=>Math.abs(t.x-q.x)<40&&Math.abs(t.y-q.y)<60))q={x:x0,y:y0+(slot++)*96};   // never two on the same spot
      taken.push(q);return q};
    // external addresses: those the drawn steps use, plus (while drawing) the quick External node and every kept address
    const exts=new Set();
    const near=s=>[s.source,s.target].some(e=>!e.external&&rep(e.nodeId));
    for(const s of steps)for(const e of [s.source,s.target])if(e.external&&e.nodeId&&near(s))exts.add(e.nodeId);
    if(CH.draw){for(const n of D.nodes)if(n.type==='external')exts.add(n.id);exts.add('ext:*')}
    for(const id of [...exts].sort((a,b)=>(a==='ext:*')-(b==='ext:*')||a.localeCompare(b))){
      if(cy.getElementById(id).length)continue;          // a kept address already drawn by this view
      cy.add({group:'nodes',data:{id,rid:id,type:'ext',label:id==='ext:*'?'External (attacker infrastructure)':id.slice(4)},classes:'ext'+(id==='ext:*'?' extany':''),position:place(id)});
    }
    // a step that leaves this level ends on a tile for the other host's subnet, so no hop is lost when you drill down
    const nat=e=>e.external?(cy.getElementById(e.nodeId).length?e.nodeId:null):rep(e.nodeId);
    const peersOk=st.view==='subnet'||st.view==='chain';
    const peer=e=>{
      if(!peersOk||e.external||!e.nodeId||!N.has(e.nodeId))return null;
      const sid=subOf(e.nodeId);if(!sid)return null;
      if(!cy.getElementById(sid).length){const el=leafEl(N.get(sid),'peer');el.data.col=lensCol(N.get(sid));el.position=place(sid);el.group='nodes';cy.add(el)}
      return cy.getElementById(sid).hasClass('subleaf')?sid:null;
    };
    const agg=new Map(),pc=new Map(),arc=(a,b)=>{const k=a<b?a+'|'+b:b+'|'+a,n=pc.get(k)||0;pc.set(k,n+1);return 40+30*n};
    for(const s of steps){
      let a2=nat(s.source),b=nat(s.target);
      if(a2&&!b)b=peer(s.target);else if(b&&!a2)a2=peer(s.source);
      if(!a2||!b){hidden++;continue}
      const v=stepVis(s);
      if(a2!==s.source.nodeId||b!==s.target.nodeId){const k=a2+'|'+b+'|'+s.chain;let g=agg.get(k);if(!g)agg.set(k,g={a:a2,b,chain:s.chain,steps:[]});g.steps.push(s);continue}
      cy.add({group:'edges',data:{id:'step:'+s.id,source:a2,target:b,type:'step',sids:[s.id],chain:s.chain,ccol:HUB.colors[s.chain]||C.link,vcol:visc(v.st),badge:`${s.n} ${VISM[v.st]||''}`,cpd:arc(a2,b)},classes:'step'});
    }
    const worst=['blind','part','na','none','full'];
    for(const [k,g] of agg){
      const vs=g.steps.map(s=>stepVis(s).st),w=worst.find(x=>vs.includes(x))||'na';
      cy.add({group:'edges',data:{id:'step:agg:'+k,source:g.a,target:g.b,type:'step',sids:g.steps.map(s=>s.id),chain:g.chain,ccol:HUB.colors[g.chain]||C.link,
        vcol:visc(w),badge:(g.steps.length===1?String(g.steps[0].n):`${g.steps.length} steps`)+' '+(VISM[w]||''),cpd:arc(g.a,g.b)},classes:'step agg'+(g.a===g.b?' loop':'')});
    }
  });
  CH.hidden=hidden;markSrc();chainView();applyFilter();
}
function tlSteps(){
  const ss=CH.sel?HUB.steps.filter(s=>s.chain===CH.sel):HUB.steps.slice();
  return CH.sel?ss.sort((a,b)=>a.n-b.n):ss.sort((a,b)=>String(a.startTime||'').localeCompare(String(b.startTime||''))||a.chain.localeCompare(b.chain)||a.n-b.n);
}
function chainView(){
  if(!cy)return;
  cy.batch(()=>{
    cy.elements().removeClass('cdim chide hop hopn stepsel tfut');
    const steps=cy.edges('.step');if(!steps.length)return;
    if(CH.sel||CH.only){
      let keep=cy.collection();
      steps.filter(e=>!CH.sel||e.data('chain')===CH.sel).forEach(e=>{keep=keep.union(e).union(e.connectedNodes()).union(e.connectedNodes().ancestors())});
      cy.elements().difference(keep).addClass(CH.only?'chide':'cdim');
    }
    const T=tlSteps();
    if(CH.tl!=null&&T.length){
      const fut=new Set(T.slice(CH.tl).map(s=>s.id)),cur=CH.tl>0?T[CH.tl-1].id:null;
      steps.forEach(e=>{const ids=e.data('sids')||[];if(ids.length&&ids.every(i=>fut.has(i)))e.addClass('tfut');
        if(cur&&ids.includes(cur)){e.addClass('hop');e.connectedNodes().addClass('hopn')}});
    }
    if(CH.step)steps.filter(e=>(e.data('sids')||[]).includes(CH.step)).addClass('stepsel');
  });
}
function stepTip(e){
  const ss=(e.data('sids')||[]).map(i=>HUB.byStep.get(i)).filter(Boolean);
  return ss.slice(0,5).map(s=>{const v=stepVis(s);return `<b>${esc(s.chain)} #${esc(s.n)}</b> ${esc(epNm(s.source))} → ${esc(epNm(s.target))}<br>${esc(s.technique||'no technique')} ${esc(ttpName(s.technique))}<br>${esc(tshort(s.startTime))} UTC · <b>${esc(VISL[v.st])}</b> ${esc(visText(v))}`}).join('<br><br>')+(ss.length>5?`<br>+${ss.length-5} more`:'');
}
function hubBindCy(){
  if(!HUB.on)return;
  const tip=$('#tip');
  cy.on('dragfree','node',e=>{if(!e.target.hasClass('extany'))savePins()});
  cy.on('mouseover','edge.step',e=>{tip.innerHTML=stepTip(e.target);tip.hidden=false;placeTip(e)});
  cy.on('mousemove','edge.step',placeTip);
  cy.on('mouseout','edge.step',()=>tip.hidden=true);
  cy.on('tap','edge.step',e=>{if(!CH.draw)selectStep((e.target.data('sids')||[])[0],false)});
}
function stepEdge(sid){return cy?cy.edges('.step').filter(x=>(x.data('sids')||[]).includes(sid)):null}
function selectStep(sid,focus){
  const s=HUB.byStep.get(sid);if(!s)return;
  CH.step=sid;if(CH.sel&&CH.sel!==s.chain)CH.sel='';
  let e=stepEdge(sid);
  // not drawn host to host on this level: open the chain's own view, which shows every host it touches
  if(focus&&cy&&(!e.length||e.hasClass('agg'))&&!(st.view==='chain'&&st.chain===s.chain)){CH.sel=s.chain;openChain(s.chain);e=stepEdge(sid)}
  showTab('chains');chainView();
  if(focus&&cy&&e.length)cy.animate({fit:{eles:e.union(e.connectedNodes()),padding:90}},{duration:250});
  const row=$(`#chains tr[data-sid="${CSS.escape(sid)}"]`);if(row)row.scrollIntoView({block:'nearest'});
}
const chainOnScreen=name=>{const set=HUB.chainNodes.get(name);return !!cy&&!!set&&[...set].every(id=>cy.getElementById(id).length)};
function fitChain(){if(!cy)return;const e=cy.edges('.step').filter(x=>x.data('chain')===CH.sel);if(e.length)cy.animate({fit:{eles:e.union(e.connectedNodes()),padding:70}},{duration:300})}

/* ---------- attack chains: Chains tab ---------- */
function tlLabel(){
  const T=tlSteps();if(!T.length)return '';
  if(CH.tl==null)return `Showing all ${T.length} step${T.length===1?'':'s'}. Drag or press play to replay them in time order.`;
  if(CH.tl===0)return 'Before the first step.';
  const s=T[CH.tl-1];return `Step ${CH.tl} of ${T.length} · ${tshort(s.startTime)} UTC · ${s.chain} #${s.n}: ${epNm(s.source)} → ${epNm(s.target)}`;
}
function paintChains(){
  const p=$('#chains');if(!p||!HUB.on)return;
  if(!HUB.binding){p.innerHTML=`<p class="mut">${HUB.unbound?'Bind this case to an OpenCTI case in PARRYMATRIX (Case details, OpenCTI case) to draw attack chains.':'The OpenCTI binding could not be read from the hub.'}</p>`;return}
  const w=canWrite(),T=tlSteps(),M=T.length,n=HUB.steps.length;
  let h=`<div class="btnrow"><select id="chSel" aria-label="Chain"><option value="">All chains (${n} step${n===1?'':'s'})</option>${HUB.chains.map(c=>`<option value="${esc(c.chain)}"${c.chain===CH.sel?' selected':''}>${esc(c.chain)} (${c.steps.length})</option>`).join('')}</select>`+
    `<label class="chk"><input type="checkbox" id="chOnly"${CH.only?' checked':''}> Chain only</label></div>`+
    (n?`<div class="btnrow"><button data-h="copy">Copy chain as Markdown</button></div>`:'');
  if(M)h+=`<div class="tl"><button data-h="play" aria-label="${CH.play?'Pause':'Replay the steps in time order'}">${CH.play?'❚❚':'▶'}</button><input type="range" id="tlR" min="0" max="${M}" value="${CH.tl==null?M:CH.tl}" aria-label="Timeline"><button data-h="tlreset" title="Show every step">All</button></div><p class="hint" id="tlL" style="margin:0 0 6px">${esc(tlLabel())}</p>`;
  if(CH.hidden)h+=`<p class="hint">${CH.hidden} step${CH.hidden===1?' is':'s are'} between hosts that are not on this level of the map${st.view==='subnets'?' (not on this asset map)':': pick a chain above to see all of its hosts'}.</p>`;
  if(!n)h+=`<p class="mut">No attack chains in this case yet.${w?' Click <b>Draw chain</b> at the top, name the chain, then click the source host and the target host of the first hop.':''}</p>`;
  else{
    h+='<div class="gt" tabindex="0" role="region" aria-label="Chain steps"><table class="steps"><thead><tr><th class="n">#</th><th>Time (UTC)</th><th>Hop</th><th>Technique</th><th>Visibility</th></tr></thead><tbody>';
    for(const c of HUB.chains){if(CH.sel&&c.chain!==CH.sel)continue;
      h+=`<tr class="ch"><td colspan="5"><span class="sw2" style="background:${esc(HUB.colors[c.chain]||'#888')}"></span>${esc(c.chain)} · ${c.steps.length} step${c.steps.length===1?'':'s'}</td></tr>`;
      for(const s of c.steps){const v=stepVis(s);
        h+=`<tr data-h="srow" data-sid="${esc(s.id)}"${s.id===CH.step?' class="sel"':''}><td class="n">${esc(s.n)}</td><td>${esc(tshort(s.startTime))}</td><td>${esc(epNm(s.source))} → ${esc(epNm(s.target))}</td><td title="${esc(ttpName(s.technique))}">${esc(s.technique||'—')}</td><td>${visBadge(v)}</td></tr>`}}
    h+='</tbody></table></div>';
    const s=CH.step&&HUB.byStep.get(CH.step);if(s)h+=stepDetail(s,w);
  }
  p.innerHTML=h;
  const sel=$('#chSel');if(sel)sel.onchange=e=>{CH.sel=e.target.value;CH.tl=null;tlStop();if(CH.draw&&CH.sel)CH.active=CH.sel;
    // selecting a chain drills to the hosts it touches (unless they are all on screen already)
    if(CH.sel&&!chainOnScreen(CH.sel))openChain(CH.sel);else if(!CH.sel&&st.view==='chain')goView('overview');
    chainView();paintChains();paintDrawBar();if(CH.sel)fitChain()};
  const o=$('#chOnly');if(o)o.onchange=e=>{CH.only=e.target.checked;chainView()};
  const r=$('#tlR');if(r)r.oninput=e=>{tlStop();CH.tl=+e.target.value;chainView();$('#tlL').textContent=tlLabel()};
}
const epNm=e=>!e?'':e.external?(e.value||e.name):(e.nodeId&&N.has(e.nodeId)?nameOf(N.get(e.nodeId)):e.name);
const epLink=e=>e.external?`<b>${esc(epNm(e))}</b> <span class="chip">external</span>`:e.nodeId&&N.has(e.nodeId)?`<button class="lnk" data-goto="${esc(e.nodeId)}" title="OpenCTI System: ${esc(e.name)}">${esc(epNm(e))}</button>`:`<b>${esc(e.name)}</b> <span class="chip">not on this map</span>`;
function stepDetail(s,w){
  const v=stepVis(s);
  return `<div class="vis" id="stepDet"><div style="margin-bottom:6px"><span class="sw2" style="background:${esc(HUB.colors[s.chain]||'#888')}"></span><b>${esc(s.chain)} · step ${esc(s.n)}</b></div>`+
    rows([['Hop',`${epLink(s.source)} → ${epLink(s.target)}`],['Technique',s.technique?`${esc(s.technique)} ${esc(ttpName(s.technique))}`:'<span class="mut">not set</span>'],
      ['Visibility',`${visBadge(v)} <span class="mut">${esc(visText(v))}</span>`],['Start (UTC)',esc(tshort(s.startTime))],['End (UTC)',s.stopTime?esc(tshort(s.stopTime)):''],
      ['Evidence',s.evidence?`<span style="white-space:pre-wrap">${esc(s.evidence)}</span>`:''],['Drawn by',esc([s.createdBy,tshort(s.created)].filter(Boolean).join(' · '))]])+
    `<div class="btnrow">${w?`<button data-h="sedit" data-sid="${esc(s.id)}">Edit</button>`:''}${canDel()&&w?`<button data-h="sdel" data-sid="${esc(s.id)}">Delete</button>`:''}${olink(s.url)}</div></div>`;
}
function tlPlay(){
  if(CH.play){tlStop();paintChains();return}
  const M=tlSteps().length;if(!M)return;CH.tl=0;
  CH.play=setInterval(()=>{CH.tl=Math.min(M,(CH.tl||0)+1);if(CH.tl>=M)tlStop();chainView();
    const r=$('#tlR');if(r)r.value=CH.tl;const l=$('#tlL');if(l)l.textContent=tlLabel();const b=$('#chains [data-h=play]');if(b)b.textContent=CH.play?'❚❚':'▶'},1200);
  chainView();paintChains();
}
function tlStop(){if(CH.play){clearInterval(CH.play);CH.play=null}}
function copyChain(){
  const cs=HUB.chains.filter(c=>!CH.sel||c.chain===CH.sel);if(!cs.length)return;
  const cell=x=>String(x??'').replace(/\|/g,'\\|').replace(/\r?\n/g,' ').trim();
  const out=cs.map(c=>{const r=['| Step | Time (UTC) | Source | Target | Technique | Visibility | Evidence |','|---|---|---|---|---|---|---|'];
    for(const s of c.steps){const v=stepVis(s);
      r.push(`| ${s.n} | ${cell(tshort(s.startTime))} | ${cell(epNm(s.source))} | ${cell(epNm(s.target))} | ${cell(s.technique?`${s.technique} ${ttpName(s.technique)}`:'—')} | ${cell(VISL[v.st]+(v.node?` (${nameOf(v.node)})`:''))} | ${cell(s.evidence)} |`)}
    return `**Attack chain: ${cell(c.chain)}** (${c.steps.length} step${c.steps.length===1?'':'s'}, case ${cell(D.case?.id)})\n\n${r.join('\n')}`});
  copyText(out.join('\n\n')+`\n\nVisibility: each technique scored on the target host (the source host when the target is external) from its own telemetry plus the network sources that see it, asset map ${tshort(HUB.published?.at||D.exported)} UTC.`,'Chain table');
}
function pngChainLines(){
  if(!HUB.steps.length||!cy||!cy.edges('.step').length)return [];
  const out=[];let k=0;
  for(const c of HUB.chains.filter(c=>!CH.sel||c.chain===CH.sel)){
    out.push([`Attack chain ${c.chain}: ${c.steps.length} step(s)`,C.ink,'700']);
    for(const s of c.steps){if(k++>=40){out.push(['… more steps: use Copy chain for the full table',C.muted,'400']);return out}
      const v=stepVis(s);out.push([`${s.n}. ${tshort(s.startTime)}  ${epNm(s.source)} → ${epNm(s.target)}  ${s.technique||'—'} ${ttpName(s.technique)}  [${VISL[v.st]}]`.slice(0,220),C.ink,'400'])}
  }
  return out;
}

/* ---------- attack chains: draw mode, step form ---------- */
function setDraw(on){
  if(on&&(!HUB.binding||!canWrite())){toast(!HUB.binding?'Bind this case to OpenCTI in PARRYMATRIX first.':'Your OpenCTI account is read-only.');return}
  CH.draw=!!on;CH.src=null;$('#bDraw').setAttribute('aria-pressed',CH.draw);$('#cy').classList.toggle('drawing',CH.draw);
  if(CH.draw&&!CH.active)CH.active=CH.sel||(HUB.chains[0]||{}).chain||'';
  paintDrawBar();drawChains();paintChains();if(HUB.sel)paintIntel(HUB.sel);
  if(CH.draw&&!CH.active)newChain();
}
function paintDrawBar(){
  const b=$('#drawBar');b.hidden=!CH.draw;if(!CH.draw)return;
  const names=[...new Set([...HUB.chains.map(c=>c.chain),CH.active].filter(Boolean))];
  $('#dbChain').innerHTML=(CH.active?'':'<option value="">(name a chain)</option>')+names.map(n=>`<option value="${esc(n)}"${n===CH.active?' selected':''}>${esc(n)}</option>`).join('')+'<option value="__new">New chain…</option>';
  $('#dbMsg').textContent=!CH.active?'Name the chain first.':CH.src?`From ${epName(CH.src)}: now click the target. Esc cancels.`:'Click the source host, then the target host.';
}
$('#dbChain').onchange=e=>{if(e.target.value==='__new'){paintDrawBar();newChain();return}CH.active=e.target.value;paintDrawBar()};
$('#dbStop').onclick=()=>setDraw(false);
function newChain(){
  const f=document.createElement('div');f.className='form';
  f.innerHTML='<label>Chain name<input type="text" id="ncN" maxlength="80" placeholder="initial access, ransomware deploy…"></label><p class="hint" style="margin:0">Saved in OpenCTI as the label chain:&lt;name&gt; (lower case, dashes for spaces) on each step.</p>';
  const go=()=>{const v=slug($('#ncN',f).value);if(!v){$('#ncN',f).focus();return}CH.active=v;closeModal();paintDrawBar();if(HUB.sel)paintIntel(HUB.sel)};
  $('#ncN',f).addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();go()}});
  modal('New attack chain',f,[['Use this name',go,1]]);setTimeout(()=>$('#ncN',f).focus(),0);
}
const epName=ep=>ep.ext||nameOf(N.get(ep.node))||ep.node;
function markSrc(){if(!cy)return;cy.nodes('.src').removeClass('src');const s=CH.src;if(!s)return;const id=s.ext?'ext:'+s.ext:s.node;const e=cy.getElementById(rep(id)||id);if(e.length)e.addClass('src')}
function drawTap(ele){
  const id=ele.data('rid')||ele.id(),n=N.get(id);
  if(!CH.active){newChain();return}
  if(ele.hasClass('ext')){if(id==='ext:*')askExternal(v=>drawPick({ext:v}));else drawPick({ext:id.slice(4)});return}
  if(!n)return;
  if(n.type==='external'){drawPick({ext:n.value});return}          // a kept address: a real node, picked like any other
  if(n.type==='subnet'){toast('Click a host or IP inside the subnet, not the subnet itself.',4000);return}
  if(n.type==='sensor'){toast('A sensor is not a host: pick a host or IP.');return}
  drawPick({node:id});
}
function drawPick(ep){
  if(!CH.src){CH.src=ep;markSrc();paintDrawBar();return}
  const src=CH.src;CH.src=null;markSrc();paintDrawBar();
  if(src.node&&ep.node&&src.node===ep.node){toast('Source and target are the same host.');return}
  if(src.ext&&ep.ext){toast('A step needs at least one host from the map: External to External is not a hop on this network.',4500);return}
  stepForm({source:src,target:ep});
}
function askExternal(cb){
  const f=document.createElement('div');f.className='form';
  f.innerHTML='<label>Attacker IP address or domain<input type="text" id="exV" maxlength="253" placeholder="185.220.101.4 or evil.example" spellcheck="false"></label><label class="chk" style="color:var(--ink)"><input type="checkbox" id="exK"> Keep it on the map, to pick it again for other steps</label><p class="hint" style="margin:0">Saved in OpenCTI as an IP address or domain observable. Private and internal addresses belong on the map: use Add host.</p><p class="err" id="exE" role="alert" hidden></p>';
  const go=async()=>{const v=$('#exV',f).value.trim(),bad=m=>{$('#exE',f).textContent=m;$('#exE',f).hidden=false};if(!/^[^\s/<>"']+$/.test(v))return bad('Enter one IP address or domain.');
    if($('#exK',f).checked&&!N.has('ext:'+v.toLowerCase())){try{const src=CH.src;await hubManualSave({kind:'external',value:v,note:'Added while drawing chain '+(CH.active||'')});CH.src=src;markSrc()}catch(e){if(e.status!==401)bad(e.message);return}}
    closeModal();cb(v)};
  $('#exV',f).addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();go()}});
  modal('External endpoint',f,[['Use',go,1]]);setTimeout(()=>$('#exV',f).focus(),0);
}
function ensureLists(){
  if($('#ttpList'))return;
  const T=sc().T,dl=document.createElement('datalist');dl.id='ttpList';
  dl.innerHTML=Object.keys(T).sort((a,b)=>a.localeCompare(b,undefined,{numeric:true})).map(id=>`<option value="${esc(id+' · '+ttpName(id))}"></option>`).join('');
  const cl=document.createElement('datalist');cl.id='chainList';cl.innerHTML=HUB.chains.map(c=>`<option value="${esc(c.chain)}"></option>`).join('');
  document.body.append(dl,cl);
}
const parseTech=v=>{const m=String(v||'').match(/\b(T\d{4}(?:\.\d{3})?)\b/i);return m?m[1].toUpperCase():null};
const isoUTC=v=>v?(v.length===16?v+':00Z':v.replace(/Z?$/,'Z')):null;
function stepForm({source,target,step}){
  ensureLists();
  const ed=!!step,w=(ep,se)=>se?epLink(se):ep.ext?`<b>${esc(ep.ext)}</b> <span class="chip">external</span>`:`<b>${esc(epName(ep))}</b>`;
  const tgtNode=ed?(step.target.external?(step.source.nodeId&&N.get(step.source.nodeId)):N.get(step.target.nodeId)):(target.ext?N.get(source.node):N.get(target.node));
  const scoredExt=ed?step.target.external:!!target.ext;
  const chain=ed?step.chain:(CH.active||CH.sel||'');
  const prev=!ed&&HUB.chains.find(c=>c.chain===chain);
  const start=ed?tshort(step.startTime).replace(' ','T'):(prev&&prev.steps.length?tshort(prev.steps[prev.steps.length-1].startTime).replace(' ','T'):new Date().toISOString().slice(0,16));
  const f=document.createElement('div');f.className='form';
  f.innerHTML=`<p style="margin:0">Hop: ${w(source,ed&&step.source)} → ${w(target,ed&&step.target)}</p>
<label>Chain<input type="text" id="sfC" list="chainList" maxlength="80" placeholder="initial access"></label>
<label>Technique (ATT&amp;CK)<input type="text" id="sfT" list="ttpList" placeholder="Type an ID or a name: T1021.002, SMB, LSASS…" spellcheck="false"></label>
<p class="hint" id="sfV" style="margin:0"></p>
<div class="two"><label>Start, UTC (first evidence)<input type="datetime-local" id="sfS" step="60"></label><label>End, UTC (optional)<input type="datetime-local" id="sfE" step="60"></label></div>
<label>Evidence<textarea id="sfEv" rows="5" maxlength="20000" placeholder="What shows this hop: event IDs, log lines, file names…"></textarea></label>
<label>Link an opnote (optional)<select id="sfN"><option value="">None</option></select></label>
${ed?'<p class="hint" style="margin:0">The hosts of a step cannot change: delete it and draw it again.</p>':''}
<p class="err" id="sfErr" hidden></p>`;
  $('#sfC',f).value=chain;$('#sfT',f).value=ed&&step.technique?`${step.technique} · ${ttpName(step.technique)}`:'';
  $('#sfS',f).value=start;$('#sfE',f).value=ed&&step.stopTime?tshort(step.stopTime).replace(' ','T'):'';$('#sfEv',f).value=ed?step.evidence||'':'';
  const prevw=()=>{const t=parseTech($('#sfT',f).value);const v=visOn(tgtNode,t);v.ext=scoredExt;
    $('#sfV',f).innerHTML=t?`${visBadge(v)} ${esc(visText(v))}`:'Visibility is scored on the target host once a technique is set.'};
  $('#sfT',f).addEventListener('input',prevw);prevw();
  const notes=()=>{const ids=ed?[step.source.nodeId,step.target.nodeId]:[source.node,target.node];const seen=new Map();
    for(const id of ids){const j=id&&HUB.intel.get(id);const i=j&&j.intel;if(!i)continue;for(const n of [...(i.opnotes||[]),...(i.unlinked||[])])if(!seen.has(n.id))seen.set(n.id,n)}
    const s=$('#sfN',f),cur=s.value;s.innerHTML='<option value="">None</option>'+[...seen.values()].map(n=>`<option value="${esc(n.id)}">${esc((n.abstract||firstLine(n.content)).slice(0,70))} · ${esc(n.author||'')} ${esc(tshort(n.created))}</option>`).join('');s.value=cur};
  notes();
  Promise.all((ed?[step.source.nodeId,step.target.nodeId]:[source.node,target.node]).filter(Boolean).map(id=>HUB.intel.has(id)?null:loadIntel(id,false))).then(()=>{if(f.isConnected)notes()});
  let busy=false;
  const save=async()=>{
    if(busy)return;const err=$('#sfErr',f),bad=m=>{err.textContent=m;err.hidden=false};err.hidden=true;
    const tv=$('#sfT',f).value.trim(),tech=parseTech(tv);
    if(tv&&!tech)return bad('Pick a technique from the list or type its ID, e.g. T1021.002.');
    const sv=$('#sfS',f).value;if(!sv)return bad('A step needs a start time: the first evidence of this hop, in UTC.');
    const ch=slug($('#sfC',f).value);if(!ch)return bad('Name the chain, e.g. initial access.');
    const body={chain:ch,technique:tech,startTime:isoUTC(sv),stopTime:isoUTC($('#sfE',f).value),evidence:$('#sfEv',f).value,noteId:$('#sfN',f).value||null};
    busy=true;
    try{
      let r;
      if(ed){const p={};if(ch!==step.chain)p.chain=ch;if((tech||null)!==(step.technique||null))p.technique=tech||'';
        if(tshort(body.startTime)!==tshort(step.startTime))p.startTime=body.startTime;if(tshort(body.stopTime)!==tshort(step.stopTime))p.stopTime=body.stopTime;
        if(body.evidence!==(step.evidence||''))p.evidence=body.evidence;if(body.noteId)p.noteId=body.noteId;
        if(!Object.keys(p).length){closeModal();return}
        r=await api('PATCH',capi(`/chains/steps/${enc(step.id)}`),p);
      }else{
        body.source=source.ext?{external:source.ext}:{node:source.node};body.target=target.ext?{external:target.ext}:{node:target.node};
        r=await api('POST',capi('/chains/steps'),body);
      }
      closeModal();CH.active=ch;if(r&&r.step&&r.step.id)CH.step=r.step.id;
      toast((ed?'Step updated in OpenCTI.':'Step saved to OpenCTI.')+(r&&r.warning?' '+r.warning:''),r&&r.warning?6000:2600);
      for(const id of [body.source&&body.source.node,body.target&&body.target.node])if(id)HUB.intel.delete(id);
      await loadChains(false);paintDrawBar();
    }catch(e){
      if(e.status===401)return;const b=e.body||{};
      if(b.code==='MISSING_LABELS')bad(`${e.message} Ask an OpenCTI admin to create them (or run parry labels once with an admin token).`);
      else if(b.code==='NEEDS_LINK')bad(`${e.message}`);
      else bad(e.message);
    }finally{busy=false}
  };
  modal(ed?`Edit step ${step.n} of ${step.chain}`:'New chain step',f,[[ed?'Save changes':'Save to OpenCTI',save,1]]);
  $('#modal').dataset.sticky='1';setTimeout(()=>$('#sfT',f).focus(),0);
}
function delStep(sid){
  const s=HUB.byStep.get(sid);if(!s)return;
  modal('Delete chain step',`<p style="margin:0">Delete step <b>${esc(s.n)}</b> of chain <b>${esc(s.chain)}</b> (${esc(epNm(s.source))} → ${esc(epNm(s.target))}${s.technique?', '+esc(s.technique):''})?</p><p class="hint">This deletes the relationship in OpenCTI. The hosts, observables and notes stay.</p>`,
    [['Delete step',async()=>{try{await api('DELETE',capi(`/chains/steps/${enc(sid)}`));closeModal();toast('Step deleted from OpenCTI.');if(CH.step===sid)CH.step=null;await loadChains(false)}
      catch(e){if(e.status!==401){closeModal();problem(e)}}},1]]);
}

/* ---------- hub buttons and actions ---------- */
$('#bCases').onclick=()=>casePicker();
$('#bDraw').onclick=()=>setDraw(!CH.draw);
$('#bRefresh').onclick=()=>hubPoll(true);
$('#bOut').onclick=async()=>{try{await api('POST','/api/auth/logout')}catch(e){}if(CH.draw)setDraw(false);HUB.user=null;showLogin()};
document.addEventListener('click',e=>{const b=e.target.closest('[data-h]');if(!b||!HUB.on)return;e.preventDefault();hubAct(b.dataset.h,b.dataset,b)});
function hubAct(a,d,el){
  switch(a){
    case 'pick':return casePicker();
    case 'case':closeModal();return openCase(d.id);
    case 'reload':$('#hubmsg').hidden=true;return openCase(HUB.case);
    case 'hidemsg':$('#hubmsg').hidden=true;return;
    case 'irefresh':return loadIntel(d.id,true);
    case 'link':return write(el,d.id,()=>api('POST',capi(`/hosts/${enc(d.id)}/link`),{octiId:d.oid}),'Linked to OpenCTI.');
    case 'anchor':return write(el,d.id,()=>api('POST',capi(`/hosts/${enc(d.id)}/anchor`)),N.get(d.id)&&N.get(d.id).type==='external'?'Observable created in the OpenCTI case.':'System created in the OpenCTI case.');
    case 'keepext':return manualForm(null,{kind:'external',value:d.v});
    case 'attach':return write(el,d.id,()=>api('POST',capi(`/notes/${enc(d.note)}/refs`),{node:d.id}),'Host attached to the note.');
    case 'note':return noteForm(d.id);
    case 'sum':return summarize(d.id);
    case 'savesum':return saveSummary(d.id);
    case 'dropsum':delete HUB.sum[d.id];return paintIntel(d.id);
    case 'openintel':closeModal();prefTab='intel';return focusNode(d.id);
    case 'tab':if(d.tab==='intel')prefTab='intel';return showTab(d.tab);
    case 'imp':return importAnn();
    case 'showstep':return selectStep(d.sid,true);
    case 'srow':return selectStep(d.sid,true);
    case 'sedit':{const s=HUB.byStep.get(d.sid);return s&&stepForm({step:s})}
    case 'sdel':return delStep(d.sid);
    case 'copy':return copyChain();
    case 'play':return tlPlay();
    case 'tlreset':tlStop();CH.tl=null;chainView();return paintChains();
  }
}
/* read-only hook for browser automation (tests): where a node or a step edge is on screen, and whether the layout is done */
window.parryMap=Object.freeze({
  ready:()=>!!cy&&cyReady&&$('#busy').hidden,
  colors:()=>({bg:C.bg,card:C.card,ink:C.ink,agent:C.agent,dark:C.dark}),
  nodeColor:id=>{if(!cy)return null;const e=cy.getElementById(id);return e.length?e.style('background-color'):null},
  view:()=>({view:st.view,cluster:st.cluster,subnet:st.subnet,page:st.page,chain:st.chain,q:st.q,nodes:cy?cy.nodes().length:0,edges:cy?cy.edges().length:0,total:D?D.nodes.length:0}),
  perf:()=>({...PERF}),
  drawn:()=>cy?cy.nodes().map(e=>e.id()):[],
  node:id=>{const n=N.get(id);return n?{id:n.id,type:n.type,label:nameOf(n),manual:!!n.manual,subnet:subOf(id),onWire:n.onWire||[],telemetry:n.telemetry||[]}:null},
  settled:()=>!!cy&&cyReady&&$('#busy').hidden&&(!HUB.on||(HUB.bk&&!HUB.loading)),
  nodePoint:id=>{if(!cy)return null;const e=cy.getElementById(id);if(!e.length||!e.visible())return null;const p=e.renderedPosition(),r=$('#cy').getBoundingClientRect();return {x:r.left+p.x,y:r.top+p.y}},
  stepPoint:sid=>{if(!cy)return null;const e=cy.edges('.step').filter(x=>(x.data('sids')||[]).includes(sid));if(!e.length)return null;const p=e[0].renderedMidpoint(),r=$('#cy').getBoundingClientRect();return {x:r.left+p.x,y:r.top+p.y}},
  steps:()=>cy?cy.edges('.step').map(e=>({sids:e.data('sids'),badge:e.data('badge'),vcol:e.data('vcol'),ccol:e.data('ccol'),source:e.data('source'),target:e.data('target')})):[],
  ring:id=>{if(!cy)return null;const e=cy.getElementById(id);return e.length?e.data('tag')||null:(HUB.on?HUB.ir[id]:ann[id]?.tag)||null},
  vis:(id,techs)=>{const n=N.get(id);return n?techs.map(t=>visOn(n,t).st):null},
});
document.addEventListener('keydown',e=>{
  if(e.key!=='Escape'||!HUB.on||!CH.draw||!$('#modal').hidden)return;
  if(CH.src){CH.src=null;markSrc();paintDrawBar()}else setDraw(false);
},true);
