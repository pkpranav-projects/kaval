// KAVAL shell: shared helpers, the open set of complaints, page switching and the open menu.
// Text from complaints and web pages is always escaped and never becomes a link.
const $=id=>document.getElementById(id), e=x=>String(x??'').replace(/[&<>"']/g,c=>'&#'+c.charCodeAt(0)+';')
const VIEWS={home:'Today',patrol:'Patrol',complaints:'Complaints',groups:'Linked groups',places:'Places',lab:'Check a website',sites:'Websites',check:'Check a message',rules:'Set the rules',i4c:'I4C look-up',conflicts:'Disagreements',agent:'Ask KAVAL',notices:'Notices',packages:'Packages',sources:'Connections',history:'History',proof:'Proof',guide:'Guide'}
const drawn={}, ICON={
 pass:'<svg viewBox="0 0 24 24" aria-label="Passed"><circle cx="12" cy="12" r="11" fill="#00704d"/><path class="tick" pathLength="1" d="M7 12.500l3.500 3.500L17 9" fill="none" stroke="#fff" stroke-width="2.400" stroke-linecap="round" stroke-linejoin="round"/></svg>',
 block:'<svg viewBox="0 0 24 24" aria-label="Not ready"><path d="M7.600 1.200h8.800l6.400 6.400v8.800l-6.400 6.400H7.600l-6.400-6.400V7.600z" fill="#b9241a"/><path d="M8.300 8.300l7.400 7.400M15.700 8.300l-7.400 7.400" fill="none" stroke="#fff" stroke-width="2.400" stroke-linecap="round"/></svg>',
 unknown:'<svg viewBox="0 0 24 24" aria-label="Unknown"><circle cx="12" cy="12" r="10" fill="#fff" stroke="#6b4a00" stroke-width="2"/><path d="M9.300 9.500a2.700 2.700 0 1 1 3.700 2.500c-.700.300-1 .800-1 1.600M12 16.600v.100" fill="none" stroke="#6b4a00" stroke-width="2" stroke-linecap="round"/></svg>'}
let state,previous=null,view='home',loading=0

const decisionOf=r=>{const d=state.decisions.get(r.id);return d&&d.state!=='Reopened'?d:undefined}
const decidedCount=s=>[...s.decisions.values()].filter(d=>d.state!=='Reopened').length
const caseOf=id=>state.data.find(r=>r.id===id)
const plural=(n,one,many=one+'s')=>n+' '+(n===1?one:many)
const utc=at=>new Date(at).toLocaleString('en-GB',{timeZone:'UTC',dateStyle:'medium',timeStyle:'short'})+' UTC'
const ist=at=>new Date(at).toLocaleString('en-GB',{timeZone:'Asia/Kolkata',dateStyle:'medium',timeStyle:'short'})
const day=d=>new Date(d+'T00:00:00Z').toLocaleDateString('en-GB',{timeZone:'UTC',day:'numeric',month:'short'})
const list=a=>a.length<2?a.join(''):a.slice(0,-1).join(', ')+' and '+a[a.length-1]
const tidy=v=>v.replace(/^\+91(\d{5})(\d{5})$/,'+91 $1 $2')
const sitesOf=r=>[...new Set((r.findings||[]).filter(f=>f.kind==='domain'&&f.status!=='excluded'&&(!f.spoken||f.mark)).map(f=>f.value.replace(/^www\./,'')))]

function note(text,undo=false){$('noteText').textContent=text;$('undo').hidden=!undo}
function fail(err){note('');$('msg').textContent=err.message}
function save(name,text){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'application/octet-stream'}));a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)}

// ---- Open a set of complaints ----
function show(next,message=''){
 const lost=state&&!Api.app?decidedCount(state):0
 previous=lost?state:null
 state={...next,selected:next.data[0].id}
 $('search').value='';$('filter').selectedIndex=0;$('msg').textContent='';cameFrom='';showAll=false
 note([message,...next.warnings.slice(0,3),next.warnings.length>3?'And '+(next.warnings.length-3)+' more.':'',lost?plural(lost,'decision')+' cleared.':''].filter(Boolean).join(' '),lost>0)
 redraw()
}
// Older results must not replace newer ones when two sets are opened quickly.
function open(get,message){
 const turn=++loading
 try{
  const got=get()
  if(!got?.then){show(got,message);return Promise.resolve()}
  return got.then(s=>{if(turn===loading)show(s,s.repeat&&message?'This file is already open here. Your earlier decisions are kept.':message)}).catch(fail)
 }catch(err){fail(err);return Promise.resolve()}
}
function redraw(){for(const k in drawn)delete drawn[k];pfNow=null;refilter();draw();counts()}
// What banks, phone companies, I4C and other lists add to this set. Read once, and again after any change.
const others=(s=state)=>s.others||=Api.intel(s).catch(err=>{s.others=null;throw err})
function changed(...views){state.others=null;for(const v of views)delete drawn[v];draw();counts()}
// Small numbers in the menu: what is waiting for this person.
let waitingPapers=[]
// The yellow dot beside a word at the top. It takes room, so the header measures itself again.
function dot(set,n,title=''){
 const h=document.querySelector(`#rail [data-set=${set}]`).firstElementChild;h.title=title;if(h.classList.contains('wait')===n>0)return
 h.classList.toggle('wait',n>0);mark()
}
async function counts(){
 const s=state
 try{
  const [x,papers]=await Promise.all([others(s),Api.papers()]);if(s!==state)return
  waitingPapers=papers.filter(p=>p.state==='waiting'&&can('approve')&&p.makerId!==me?.id)
  const put=(id,n)=>{$(id).textContent=n||''},half=x.checks.filter(c=>c.state==='waiting'&&c.byId!==me?.id&&can('i4c')).length
  siteCount();dailyPull();put('navConflicts',x.disagreements.filter(d=>d.state!=='settled').length);put('navI4c',half);put('navNotices',waitingPapers.filter(p=>p.kind==='notice').length);put('navPackages',waitingPapers.filter(p=>p.kind==='package').length)
  for(const k of ['i4c','notices']){const s=document.querySelector(`#rail [data-set=${k}]`),n=[...s.querySelectorAll('.count')].reduce((a,c)=>a+(+c.textContent||0),0);dot(k,n,n?n+' waiting':'')}
  mark()
 }catch{}
}
let siteList=null
const siteCount=()=>Api.allSites(state).then(x=>{siteList=x;if($('firstList')){const h=firstHTML();if($('firstList').dataset.was!==h){$('firstList').dataset.was=h;$('firstList').innerHTML=h}}const n=x.alerts.filter(a=>!a.seen).length;$('navSites').textContent=Api.app&&n||'';dot('lab',Api.app?n:0);return x}).catch(()=>null)
function shell(){
 const {data}=state,done=decidedCount(state),high=data.filter(r=>r.priority==='High').length,shared=new Set(data.filter(r=>r.peers.length).map(r=>r.payee.toLowerCase())).size
 $('stats').innerHTML=[[data.length,data.length===1?'complaint':'complaints'],[shared,shared===1?'shared payee':'shared payees'],[high,'high priority'],[done+' / '+data.length,'reviewed']].map(([n,k])=>`<span><b>${n}</b> ${k}</span>`).join('')+`<span class="from">${e(state.source)}</span>`
 $('navOpen').textContent=data.length-done;$('navGroups').textContent=state.campaigns.length
}
function draw(){
 shell()
 const opened=$('view-'+view).hidden
 for(const v in VIEWS)$('view-'+v).hidden=v!==view
 document.body.dataset.view=view;$('title').textContent=VIEWS[view];mark()
 if(opened)arrive($('view-'+view))
 if(!drawn[view]){drawn[view]=true;({home:drawHome,patrol:drawPatrol,complaints:render,groups:drawGroups,places:drawPlaces,lab:drawLab,sites:drawSites,check:drawCheck,rules:drawRules,i4c:drawI4c,conflicts:drawConflicts,agent:drawAgent,notices:drawNotices,packages:drawPackages,sources:drawSources,history:drawHistory,proof:drawProof,guide:drawGuide})[view]()}
}
// The header: a word for each group of pages, and the pages of the open group below it in large letters.
addEventListener('scroll',()=>document.body.classList.toggle('down',scrollY>60),{passive:true})
// Tamil words and long ranks need more room than English ones, so the header measures itself and gives up the least useful parts first.
function fitTop(){
 const t=$('top'),mast=t.querySelector('.mast'),tools=t.querySelector('.tools'),wide=innerWidth>=900
 t.className='';if(!wide)return
 const spill=()=>tools.getBoundingClientRect().right>mast.getBoundingClientRect().right-parseFloat(getComputedStyle(mast).paddingRight)+1||$('rail').lastElementChild.previousElementSibling.getBoundingClientRect().right>tools.getBoundingClientRect().left-4
 for(const c of ['t1','t2','t3','t4','t5','t6','t7','t8']){if(!spill())break;t.classList.add(c)}
 const last=t.querySelector('.on>.pages a:last-child'),meets=()=>last&&last.getBoundingClientRect().right>$('stats').getBoundingClientRect().left-20
 for(const c of ['s1','s2','s3'])if(meets())t.classList.add(c);else break
}
function mark(){
 document.querySelectorAll('#rail .set').forEach(s=>{const on=s.dataset.set===view||!!s.querySelector(`a[href="#${view}"]`);s.classList.toggle('on',on);on?s.firstElementChild.setAttribute('aria-current','true'):s.firstElementChild.removeAttribute('aria-current')})
 document.querySelectorAll('#rail a').forEach(a=>a.hash==='#'+view?a.setAttribute('aria-current','page'):a.removeAttribute('aria-current'))
 fitTop();const b=document.querySelector('#rail .on .head');if(b){$('rail').style.setProperty('--rail',($('rail').offsetLeft-$('brand').offsetLeft)+'px');$('under').style.cssText=`left:${b.offsetLeft}px;width:${b.offsetWidth}px`;if(innerWidth<900)b.scrollIntoView({block:'nearest',inline:'center'})}
}
$('rail').onclick=ev=>{const b=ev.target.closest('.head');if(b)go(b.parentElement.dataset.set)}
new ResizeObserver(()=>{document.documentElement.style.setProperty('--top',$('top').offsetHeight+'px');mark()}).observe($('top'));{const again=new ResizeObserver(mark);again.observe($('stats'));again.observe($('me'))}
function go(to,focus=true){
 if(location.hash!=='#'+to)location.hash=to
 if(view!==to){if($('undo').hidden)note('');view=to;scrollTo(0,0);draw();if(focus)$('title').focus({preventScroll:true})}
}
window.onhashchange=()=>{const v=location.hash.slice(1);if(VIEWS[v])go(v)}
function openCase(id){go('complaints');choose(id);if(innerWidth<900)$('detail').scrollIntoView()}
async function decide(ids,value,reason=''){
 try{
  const s=state
  for(const id of ids){if(state!==s)break;const d=state.decisions.get(id);if(d?.state===value)continue;state.decisions.set(id,await Api.decide(state,id,value,reason))}
  note('')
 }catch(err){
  if(err.status===409)await Api.batch(state.batchId).then(s=>{state.decisions=s.decisions})
  fail(err)
 }
 for(const k in drawn)if(k!=='lab'&&k!=='check')delete drawn[k]
 state.others=null;render();if(view!=='complaints')draw();else shell()
 counts()
}

// ---- Open menu ----
const close=()=>$('sets').hidePopover?.()
const pick=(id,name)=>{$(id).onclick=()=>{close();open(()=>Api.set(name))}}
pick('demo','demo');pick('reset','six');pick('examples','sites');pick('big','big');$('big').hidden=!Api.app
$('importer').onclick=()=>{close();$('file').click()}
$('template').onclick=()=>{close();save('cases.csv',sample)}
$('undo').onclick=()=>{state=previous;previous=null;cameFrom='';note('Restored '+state.source+' with '+plural(decidedCount(state),'decision')+'.');redraw()}
$('sets').ontoggle=async ev=>{
 if(ev.newState!=='open'||!Api.app)return
 const all=await Api.batches().catch(()=>[])
 $('saved').innerHTML=all.length?'<h3>Opened before</h3>'+all.slice(0,12).map(b=>`<button data-batch="${e(b.id)}">${e(b.name)}<small>${plural(b.records,'complaint')}, ${b.decided} reviewed</small></button>`).join(''):''
}
$('saved').onclick=ev=>{const b=ev.target.closest('[data-batch]');if(b){close();open(()=>Api.batch(b.dataset.batch))}}
$('importHint').textContent=Api.app?'Up to 500 complaints, 5 MB':'CSV here. Excel needs the KAVAL app'
$('file').accept=Api.app?'.xlsx,.csv':'.csv'
$('file').onchange=async ev=>{
 const f=ev.target.files[0];if(!f)return
 try{
  if(!Api.app){
   if(/\.xls/i.test(f.name))throw Error('Excel files need the KAVAL app. Start it, or save this sheet as CSV.')
   if(f.size>1048576)throw Error('Maximum size 1 MiB.')
   show(Api.local(await f.text(),f.name||'Imported file'),'Import complete.')
  }else if(f.size>5_000_000)throw Error('This file is larger than 5 MB.')
  else await chooseColumns(f,await Api.preview(f))
 }catch(err){fail(Error('Import failed. Nothing was changed. '+err.message))}finally{ev.target.value=''}
}
const FIELD={id:'Complaint number',district:'District',language:'Language',story:'What happened',payee:'Money was sent to',contact:'Phone or contact',role:'Whose contact it is',date:'Date',more:'More details (Crime Additional Information)',suspect:'Details about the suspect'}
function chooseColumns(file,p,at=0){
 const s=p.sheets[at],exact=s.header.every((h,i)=>h===p.fields[i])&&s.header.length>=7
 if(exact&&p.sheets.length===1)return Api.importFile(file,s.name,s.mapping).then(b=>show(b,b.repeat?'This file is already open here. Your earlier decisions are kept.':'Import complete.'))
 const d=$('mapping')
 d.innerHTML=`<form method="dialog"><h2 id="mapTitle">Match your columns</h2><p>KAVAL guessed these from ${e(p.name)}. Change any that are wrong.${s.headerRow>1?` The headings were found in row ${s.headerRow}.`:''}</p>
 ${p.sheets.length>1?`<label>Sheet <select id="mapSheet">${p.sheets.map((x,i)=>`<option value="${i}" ${i===at?'selected':''}>${e(x.name)} (${x.count} rows)</option>`).join('')}</select></label>`:''}
 <div class="maps">${p.fields.map(f=>`<label>${FIELD[f]}${p.required.includes(f)?' *':''}<select name="${f}"><option value="">Not in this file</option>${s.header.map((h,i)=>`<option value="${i}" ${s.mapping[f]===i?'selected':''}>${e(h||'Column '+(i+1))}</option>`).join('')}</select></label>`).join('')}</div>
 <div class="scroll"><table><tr>${s.header.map(h=>`<th>${e(h)}</th>`).join('')}</tr>${s.rows.map(r=>`<tr>${s.header.map((_,i)=>`<td>${e(String(r[i]??'').slice(0,70))}</td>`).join('')}</tr>`).join('')}</table></div>
 <p id="mapError" class="red" role="alert"></p><div class="actions"><button value="cancel" formnovalidate>Cancel</button><button class="primary" id="mapGo" type="button">Import ${plural(s.count,'complaint')}</button></div></form>`
 if(!d.open)d.showModal()
 if($('mapSheet'))$('mapSheet').onchange=ev=>chooseColumns(file,p,+ev.target.value)
 $('mapGo').onclick=async()=>{
  const m={};d.querySelectorAll('.maps select').forEach(x=>{m[x.name]=x.value===''?null:+x.value})
  $('mapGo').disabled=true
  try{const b=await Api.importFile(file,s.name,m);d.close();show(b,b.repeat?'This file is already open here. Your earlier decisions are kept.':'Import complete.')}catch(err){$('mapError').textContent=err.message;$('mapGo').disabled=false}
 }
}
// Every file link: fetched first, so a refusal is shown in words.
document.addEventListener('click',ev=>{const a=ev.target.closest?.('a[data-file]');if(!a)return;ev.preventDefault();$('msg').textContent='';Api.download(a.href).then(()=>{delete drawn.history}).catch(fail)})
window.onbeforeunload=ev=>{if(!Api.app&&state&&decidedCount(state))ev.preventDefault()}
