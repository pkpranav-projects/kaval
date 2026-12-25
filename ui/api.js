// Where data comes from. Two modes, always labelled on screen:
//   app   served by the KAVAL program on this computer. Saves decisions, opens Excel, checks real and practice sites.
//   file  this page opened on its own. Same rules, nothing saved, site checks are recordings.
// The app mode never falls back to recorded or sample data when something fails.
const Api=(()=>{
const app=/^https?:$/.test(location.protocol)
async function call(path,options={}){
 let r
 try{r=await fetch('/api/v1/'+path,options)}catch{throw Error('KAVAL has stopped. Start it again with Start-KAVAL, then reload this page.')}
 const body=r.headers.get('content-type')?.includes('json')?await r.json():null
 if(r.status===401&&body?.code==='sign-in')globalThis.onSignedOut?.()
 if(!r.ok)throw Object.assign(Error(body?.message||'KAVAL could not do that.'),{status:r.status,fields:body?.fields||[]})
 return body
}
const post=(path,data)=>call(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data||{})})
const form=(file,fields={})=>{const f=new FormData;for(const [k,v] of Object.entries(fields))f.append(k,v);f.append('file',file);return f}
const batch=b=>({batchId:b.batchId,source:b.name,data:b.rows,campaigns:b.campaigns,notJoined:b.notJoined,trend:b.trend,warnings:b.warnings||[],repeat:b.repeat,decisions:new Map(Object.entries(b.decisions||{}))})
const judgeRows=(rows,marks={})=>Kaval.review(rows,{demoWatchlist:true,marks})
const local=(text,source)=>{const rows=Kaval.parseCSV(text),r=judgeRows(rows);return {batchId:'',source,rows,marks:{},data:r.results,campaigns:r.campaigns,notJoined:r.notJoined,trend:r.trend,warnings:[],decisions:new Map}}
const SETS={demo:()=>[demoData,'Practice complaints'],six:()=>[sample,'Six linked complaints'],sites:()=>[siteExamples,'Site examples']}
const recorded=()=>(globalThis.RECORDED?.captures||[])
// The single page carries the same practice replies the app can load, and the recorded site checks.
let kept=null
const records=()=>kept||=Object.entries(practiceSources).flatMap(([id,text])=>Kaval.readSource(id,text.trim().split('\n').map(l=>l.split(','))).records)
const given=s=>({results:s.data,records:records(),checks:[],captures:recorded().map(c=>({id:c.id,host:c.host,at:c.at,live:c.live})),watchlist:Kaval.watchlist,settled:{},now:new Date().toISOString()})
// The single page works out the full picture of every site itself, from the recordings and the open complaints.
const answers={};let riskHere=null
const board=s=>{
 const by={},ids={},caps=new Map(recorded().map(c=>[c.host,c])),past=globalThis.RECORDED?.earlier||[]
 for(const r of s?.data||[]){for(const h of sitesOf(r))(by[h]||=[]).push({id:r.id,type:r.type.id,typeLabel:r.type.label});for(const v of new Set(r.findings.filter(f=>['upi','account','crypto'].includes(f.kind)&&f.status!=='excluded').map(f=>f.value)))ids[v]=(ids[v]||0)+1}
 return Kaval.siteTable({sites:[...caps.keys(),...Object.keys(by).filter(h=>!caps.has(h))].map(host=>({host,capture:caps.get(host),past:past.filter(c=>c.host===host).map(c=>Kaval.keyFacts(c)),complaints:by[host]||[],internal:[],review:answers[host]})),records:records(),settings:riskHere||undefined,mentions:ids})
}
const facts2=h=>[...(globalThis.RECORDED?.earlier||[]).filter(c=>c.host===h),...recorded().filter(c=>c.host===h)].map(c=>Kaval.keyFacts(c))
const oneSite=(s,host)=>{
 const p=board(s).sites.find(p=>p.host===host);if(!p)throw Error('KAVAL knows no site with this name.')
 const f=facts2(host);return {...p,looks:f.map(x=>({at:x.at,id:x.id,outcome:x.outcome,verdict:x.verdict,shot:x.shot})),history:Kaval.changesOf(f).map((changes,i)=>({at:f[i+1].at,id:f[i+1].id,changes})).reverse(),alerts:[],choices:Kaval.typeList(riskHere)}
}
const siteGate=(s,h)=>{const p=oneSite(s,h),r=p.review;return {checked:p.checked,suggested:p.type.id?p.type.label:'',kind:p.saidType?.label||'',by:r?.by||'',answer:r?.answer||'',stale:r?.stale||[]}}
const markOf=f=>f.state==='yes'&&f.said!=='rejected'?f.light?'l':'y':f.state==='no'||f.state==='yes'?'n':f.state==='unknown'?'u':'a'
const query=o=>'?'+new URLSearchParams(Object.entries(o).filter(x=>x[1]!==''&&x[1]!=null))
// A patrol inside the page itself: the same rules, in short turns, so the page keeps moving. The list never leaves the page.
const saidHere=new Map,withSaid=p=>{for(const t of p.targets){const s=saidHere.get(t.id);t.said=s&&{...s,new:s.state==='rejected'?t.signs.filter(g=>!s.basis.includes(g.id)).map(g=>g.label):[]}}return p}
async function herePatrol(s,ask,on,ctl){
 const began=performance.now(),run=Kaval.patrol(ask.category,{known:Kaval.knownClues(s.data)}),road=new MessageChannel,rest=()=>new Promise(r=>{road.port1.onmessage=r;road.port2.postMessage(0)});let last=0
 const breathe=async more=>{const t=performance.now();if(t-last>120){last=t;on({...run.state(),...more})}await rest();if(ctl.stopped)throw Error(STOPPED)}
 const done=(r,more)=>withSaid({...r,...more,id:'here',by:'you',at:new Date().toISOString(),seconds:Math.round((performance.now()-began)/100)/10})
 if(ask.rows){
  const truth=new Map;for(let i=0;i<ask.rows;){const t=performance.now();do{const p=Kaval.pile(i++);if(p.gang)truth.set(i,p.gang);run.add(p.text)}while(i<ask.rows&&(i&31||performance.now()-t<12));await breathe({of:ask.rows})}
  return done(Kaval.finishPractice(run,truth),{practice:true,name:'Practice pile',column:'',more:false,warning:'',digest:''})
 }
 const reader=Kaval.patrolReader(ask.file.name,t=>run.add(t)),stream=ask.file.stream().getReader();let at=0,decoder=null
 const take=async text=>{for(let i=0;i<text.length;i+=40000){reader.push(text.slice(i,i+40000));await breathe({of:ask.file.size,at})}}
 for(;;){const {done:end,value:b}=await stream.read();if(end)break;decoder||=new TextDecoder(b[0]===255&&b[1]===254?'utf-16le':b[0]===254&&b[1]===255?'utf-16be':'utf-8');at+=b.length;await take(decoder.decode(b,{stream:true}))}
 if(decoder)await take(decoder.decode())
 const info=reader.end();if(!run.state().read)throw Error('There is nothing to read in this file.')
 return done(run.finish(),{practice:false,name:ask.file.name,digest:'',...info})
}
const STOPPED='You stopped this patrol. Nothing was saved.'
// Files are fetched first, so a refusal is shown as words and never saved as a broken file.
async function download(url){
 let r
 try{r=await fetch(url)}catch{throw Error('KAVAL has stopped. Start it again with Start-KAVAL, then reload this page.')}
 if(!r.ok){const b=await r.json().catch(()=>null);if(r.status===401)globalThis.onSignedOut?.();throw Error(b?.message||'The file could not be made.')}
 const name=/filename="([^"]+)"/.exec(r.headers.get('content-disposition')||'')?.[1]||'KAVAL-file',a=document.createElement('a');a.href=URL.createObjectURL(await r.blob());a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000)
}
return {
 app,local,download,
 session:()=>call('session'),setup:d=>post('setup',d),signIn:(username,password)=>post('session',{username,password}),signOut:()=>post('session/end'),password:(old,password)=>post('session/password',{old,password}),
 people:()=>call('people'),addPerson:d=>post('people',d),changePerson:(id,d)=>post('people/'+encodeURIComponent(id),d),approvers:()=>call('approvers'),
 sources:()=>app?call('sources'):Promise.resolve({connections:CONNECTIONS.map(c=>c.takesFile?{...c,state:'working',stateText:'Working',text:plural(records().filter(r=>r.source===c.id).length,'practice fact')+' built into this page.',files:[]}:c),recent:[]}),
 giveSource:(id,file)=>call('sources/'+id+'/file',{method:'POST',body:form(file)}),practiceSource:id=>post('sources/'+id+'/practice'),removeSource:id=>post('sources/files/'+id+'/remove'),switchSource:(id,on)=>post('sources/'+id+'/switch',{on}),facts:id=>app?call('sources/'+id+'/facts'):Promise.resolve(records().filter(r=>r.source===id)),
 intel:s=>app?call('intel'+query({batchId:s.batchId})):Promise.resolve({...Kaval.intel(given(s)),checks:[],records:records()}),
 answer:d=>post('checks',d),settle:(s,d,trust,reason)=>post('disagreements',{batchId:s.batchId,id:d.id,basis:d.basis,trust,reason}),
 mapFile:(s,f)=>app?download('/api/v1/places.geojson'+query({batchId:s.batchId,type:f.type,group:f.group,since:f.from,until:f.to})):Promise.resolve(save('KAVAL-places.geojson',JSON.stringify(Kaval.geojson(Kaval.places(s.data,{...f,records:records()}),{made:new Date().toISOString(),set:s.source,filters:Object.fromEntries(Object.entries(f).filter(x=>x[1]))}),null,1))),
 checkPackage:(s,d,x)=>{
  if(app)return post('packages/check',{batchId:s.batchId,...d})
  const g=s.campaigns.find(g=>g.id===d.group),ids=g?.complaints||[],of=k=>ids.filter(i=>s.decisions.get(i)?.state===k),yes=of('Flagged'),no=of('Dismissed')
  return Promise.resolve(Kaval.checkPackage({...d,maker:'',approver:''},{complaints:ids.length,flagged:yes.length,dismissed:no.length,waiting:ids.length-yes.length-no.length,disagreements:x.disagreements.filter(q=>q.complaints.some(i=>yes.includes(i)))}))
 },
 sendPackage:(s,d)=>post('packages',{batchId:s.batchId,...d}),papers:()=>app?call('papers'):Promise.resolve([]),paper:ref=>call('papers/'+encodeURIComponent(ref)+'/details'),
 decidePaper:(p,answer,note)=>post('papers/'+encodeURIComponent(p.ref)+'/decide',{answer,note,expectedVersion:p.version}),paperUrl:(ref,kind)=>'/api/v1/papers/'+encodeURIComponent(ref)+'.'+kind,checkFile:file=>call('papers/check-file',{method:'POST',body:form(file)}),
 historyHas:hash=>call('history/has'+query({hash})),
 set:name=>app?post('samples/'+name).then(batch):local(...SETS[name]()),
 batches:()=>app?call('batches'):Promise.resolve([]),
 batch:id=>call('batches/'+encodeURIComponent(id)).then(batch),
 preview:file=>call('preview',{method:'POST',body:form(file)}),
 importFile:(file,sheet,mapping)=>call('batches',{method:'POST',body:form(file,{sheet,mapping:JSON.stringify(mapping)})}).then(batch),
 decide:(s,id,state,reason)=>app?post('decisions',{batchId:s.batchId,id,state,reason,expectedVersion:s.decisions.get(id)?.version||0}):Promise.resolve({state,reason,at:new Date().toISOString(),version:(s.decisions.get(id)?.version||0)+1}),
 evidence:(s,id)=>app?call('cases/'+encodeURIComponent(id)+'/evidence?batchId='+encodeURIComponent(s.batchId)):Promise.resolve(null),
 packUrl:(s,id)=>app?'/api/v1/cases/'+encodeURIComponent(id)+'/pack.zip?batchId='+encodeURIComponent(s.batchId):'',
 sites:()=>app?call('lab/sites'):Promise.resolve(recorded().map(c=>({host:c.host,note:c.note}))),
 captures:()=>app?call('lab/captures'):Promise.resolve(recorded()),
 // Tells the page about every step while a check runs, and hands over the finished check.
 check:async(url,yes,on)=>{
  const wait=ms=>new Promise(r=>setTimeout(r,ms))
  if(app){let j=await post('lab/jobs',{url,yes});on(j);while(!j.done){await wait(350);j=await call('lab/jobs/'+j.id);on(j)}if(j.error)throw Object.assign(Error(j.error.message),{code:j.error.code});return j.capture}
  const host=Kaval.inspectAddress(url).host,c=recorded().find(c=>c.host===host)
  if(!c)throw Error('This page only holds recordings of the practice sites below. It has no recording of that one.')
  const said={address:c.judged?.signs.find(s=>s.part)?.label||'Nothing odd in the address itself',scanner:c.views.scanner.title||c.views.scanner.error,phone:c.views.phone.title||c.views.phone.error,compare:c.result.title},label={address:'Reading the address',scanner:'Opened as a scanner',phone:'Opened as a phone',compare:'Comparing the two pages'},ids=Object.keys(label)
  if(!calm())for(let i=0;i<ids.length;i++){on({host,real:false,recorded:true,steps:ids.map((id,n)=>({id,label:label[id],state:n<i?'ok':n===i?'now':'wait',text:n<i?said[id]:''}))});await wait(300)}
  on({host,recorded:true,capture:c,done:true,steps:[]});return c
 },
 // Websites: the table, the full picture of one, the officer's answer and timed looks.
 allSites:s=>{if(app)return call('sites');const t=board(s);return Promise.resolve({...t,sites:t.sites.map(p=>({...p,black:p.blacklist.label,mode:p.payment.mode,hosting:p.about.hosting||'',days:p.age?.days,visit:p.outcome.phone?.label||'',marks:Object.fromEntries(p.flags.map(f=>[f.id,markOf(f)]))})),alerts:[...new Set((globalThis.RECORDED?.earlier||[]).map(c=>c.host))].map(h=>{const f=facts2(h);return {id:h,host:h,at:f.at(-1).at,seen:'',changes:Kaval.siteChanges(f.at(-2),f.at(-1))}})})},
 site:(s,h)=>app?call('sites/'+encodeURIComponent(h)):new Promise(r=>r(oneSite(s,h))),capturesOf:h=>app?call('lab/captures'+query({host:h})):Promise.resolve(recorded().filter(c=>c.host===h)),
 reviewSite:async(s,h,d)=>{
  if(app)return post('sites/'+encodeURIComponent(h)+'/review',d)
  if(d.answer!=='accepted'&&(d.remarks||'').trim().length<3)throw Error('Write a short remark that says why.')
  if(d.answer==='changed'&&!d.type)throw Error('Choose the kind of website from the list.')
  const p=oneSite(s,h);answers[h]={...d,type:d.answer==='accepted'?p.type.id:d.answer==='benign'?'genuine':d.answer==='changed'?d.type:'',by:'you',at:new Date().toISOString(),capture:p.id,version:(answers[h]?.version||0)+1};return oneSite(s,h)
 },
 watchSite:(h,d)=>post('sites/'+encodeURIComponent(h)+'/watch',d),unwatchSite:h=>post('sites/'+encodeURIComponent(h)+'/unwatch'),seenAlert:id=>post('alerts/'+id+'/seen'),sitesUrl:(kind,host='')=>'/api/v1/sites.'+kind+query({host}),
 risk:()=>app?call('risk'):Promise.resolve({settings:riskHere||Kaval.firstRisk(),wrong:[],file:'',text:Kaval.riskText(riskHere||{}),...Kaval.riskChoices(riskHere||undefined)}),saveRisk:d=>post('risk',d),tryRisk:s=>{riskHere=s},
 ai:()=>call('ai'),aiStart:()=>post('ai/start'),
 weights:()=>app?call('weights'):Promise.resolve({weights:Kaval.parseWeights('').weights,first:Kaval.parseWeights('').weights,wrong:[],file:'',text:Kaval.weightsText({})}),saveWeights:weights=>post('weights',{weights}),
 // What an officer says about one clue. The rules then run again with it.
 mark:(s,r,d)=>{
  if(app)return post('marks',{batchId:s.batchId,id:r.id,...d}).then(batch)
  const m={...s.marks,[r.id]:{...s.marks[r.id]}},f=Kaval.withMarks(Kaval.extractFindings(r),{},r).find(f=>Kaval.findingKey(f)===d.key),bad=t=>Promise.reject(Error(t)),same=k=>k==='whatsapp'?'phone':k,at=new Date().toISOString()
  if(d.state==='cleared')delete m[r.id][d.key]
  else if(d.state==='added'){const got=Kaval.readClue(d.kind,d.value);if(!got)return bad('KAVAL cannot read that as a phone number, payment ID or site. Check the spelling.');m[r.id][`new:${got.kind}:${d.start}:${d.end}`]={state:'added',...got,start:d.start,end:d.end,reason:d.reason||'',by:'you',at}}
  else if(!f)return bad('That clue is no longer there.')
  else if(d.state==='rejected'&&(d.reason||'').trim().length<3)return bad('Say why it is wrong.')
  else if(d.state==='edited'){const got=Kaval.readClue(f.kind,d.value);if(!got||got.kind!==same(f.kind))return bad('KAVAL cannot read that as the same kind of clue. Check the spelling.');if(got.value===f.value)return bad('That is what KAVAL already read. Press Confirm instead.');m[r.id][d.key]={...f,state:'edited',value:got.value,was:f.value,reason:d.reason||'',by:'you',at}}
  else m[r.id][d.key]={state:d.state,kind:f.kind,value:f.value,start:f.start,end:f.end,reason:d.reason||'',by:'you',at}
  const x=judgeRows(s.rows,m);return Promise.resolve({...s,marks:m,data:x.results,campaigns:x.campaigns,notJoined:x.notJoined,trend:x.trend})
 },
 point:(s,r)=>post('cases/'+encodeURIComponent(r.id)+'/point',{batchId:s.batchId}),
 trials:()=>app?call('trials'):Promise.resolve(globalThis.TRIALS||[]),addTrial:t=>app?post('trials',t):Promise.resolve(globalThis.TRIALS=[{...t,by:'you',at:new Date().toISOString()},...(globalThis.TRIALS||[])]),
 resultsUrl:(s,kind)=>'/api/v1/batches/'+encodeURIComponent(s.batchId)+'/results.'+kind,
 delivered:(p,to)=>post('papers/'+encodeURIComponent(p.ref)+'/delivered',{to,expectedVersion:p.version}),
 read:c=>app?post('lab/captures/'+c.id+'/read'):Promise.resolve(c.ai||{status:'unavailable',reason:'No AI answer was recorded for this site.'}),
 readPicture:file=>call('read-picture',{method:'POST',body:form(file)}),
 shot:v=>!v?.sha256?'':app?'/api/v1/lab/shots/'+v.sha256+'.png':RECORDED.shots[v.sha256]||'',
 checkNotice:async(s,d,r)=>{
  if(app)return post('drafts/check',{batchId:s.batchId,id:r.id,...d})
  const host=/^https?:\/\/(?:www\.)?([^\/?#:]+)/i.exec(d.url||'')?.[1]?.toLowerCase(),c=recorded().find(c=>c.host===host)
  return Kaval.checkNotice(d,{now:new Date().toISOString(),decision:s.decisions.get(r.id)?.state,complaintId:r.id,sites:sitesOf(r),watchlist:Kaval.watchlist,capture:c&&{at:c.at,live:c.live},site:c?siteGate(s,host):null,disagreements:Kaval.intel(given(s)).disagreements})
 },
 draft:(s,d,r)=>post('drafts',{batchId:s.batchId,id:r.id,...d}),
 verify:(ref,code)=>post('verify',{ref,code}),
 // Patrol. ask: {category,rows} for the practice pile or {category,file}. on gets the numbers so far, and ctl.stop() ends it.
 patrols:()=>app?call('patrols'):Promise.resolve({patrols:[],running:[]}),patrol:id=>call('patrols/'+encodeURIComponent(id)),
 runPatrol:async(s,ask,on,ctl)=>{
  if(!app){ctl.stop=()=>{ctl.stopped=true};return herePatrol(s,ask,on,ctl)}
  let j=ask.job||await post('patrols/jobs',{category:ask.category,...(ask.file?{name:ask.file.name,size:ask.file.size}:{rows:ask.rows})});const at=()=>'patrols/jobs/'+j.id
  ctl.stop=()=>{ctl.stopped=true;return post(at()+'/stop')};if(ctl.stopped)await ctl.stop()
  for(let from=0;ask.file&&from<ask.file.size&&!j.done&&!ctl.stopped;from+=4e6){j=await call(at()+'/part?at='+from,{method:'POST',headers:{'Content-Type':'application/octet-stream'},body:ask.file.slice(from,from+4e6)}).catch(err=>{if(ctl.stopped)throw Error(STOPPED);throw err});on({copied:j.got,of:j.size})}
  while(!j.done){await new Promise(r=>setTimeout(r,250));j=await call(at());if(j.state)on(j.state)}
  if(j.error)throw Error(j.error);return call('patrols/'+j.patrol)
 },
 // The search of new website names. It goes online, so the app does it, and only after a yes.
 daily:()=>call('daily'),setDaily:d=>post('daily',d),stopDaily:()=>post('daily/stop'),sawDaily:()=>post('daily/seen'),
 runSearch:async(s,ask,on,ctl)=>{
  let d=await post('daily/run',{yes:true,amount:ask.search,kinds:[ask.category]}),j=d.job;ctl.stop=()=>{ctl.stopped=true;return post('daily/stop')};if(ctl.stopped)await ctl.stop()
  while(!j.done){await new Promise(r=>setTimeout(r,500));d=await call('daily');if(d.job?.id!==j.id)throw Error('KAVAL was closed before the search ended.');j=d.job;on({...j.state?.[ask.category],of:j.of,at:j.read,waiting:j.waiting})}
  if(j.error)throw Error(j.error);return call('patrols/'+j.patrols[ask.category])
 },
 sayTarget:async(p,t,d)=>{
  if(app)return post(`patrols/${encodeURIComponent(p.id)}/targets/${encodeURIComponent(t.id)}`,{...d,expectedVersion:t.said?.version||0})
  if(d.state==='rejected'&&(d.reason||'').trim().length<3)throw Error('Say in a few words why it is not a scam.')
  saidHere.set(t.id,{...d,basis:t.signs.map(g=>g.id),by:'you',at:new Date().toISOString(),version:(t.said?.version||0)+1});return withSaid({targets:[t]}).targets[0]
 },
 history:(q={})=>app?call('history'+query(q)):Promise.resolve(null),
 agentStatus:()=>call('agent/status'),
 agentMessages:(batchId,caseId='')=>call('agent/messages'+query({batchId,caseId})),
 agentAsk:(batchId,question,caseId='',useAi=true)=>post('agent/ask',{batchId,question,caseId,useAi}),
 agentTriage:(batchId,useAi=false)=>post('agent/triage',{batchId,useAi}),
 agentClear:(batchId,caseId='')=>post('agent/clear',{batchId,caseId}),
 agentProfile:value=>call('agent/profile'+query({value}))
}})()
