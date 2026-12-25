// Ask KAVAL: bounded 4-role Multi-Agent CoWork & entity profiler.
// Plain text only (always escaped). AI never declares guilt, never sends, and never runs in standalone file mode.
let agentScope='',agentStatus=null,agentTriage=null,agentProfile=null,agentHistory=[],agentBusy=false
const AGENT_CHIPS=[
 ['What next?','What next? Suggest prioritized investigative steps for this batch and cite exact IDs.'],
 ['Top campaign','Identify the top linked scam campaign, its districts, non-joined items, and open disagreements.'],
 ['Proactive patrol','Show the top proactive trading patrol leads found before complaints.'],
 ['Tamil summary','இந்த புகார் தொகுப்பின் முக்கிய இணைப்புகள் மற்றும் அடுத்த கட்ட நடவடிக்கைகளை தமிழில் சுருக்கமாக சொல்லுங்கள்.'],
 ['Legal (advisory)','Which legal provisions or IT Act / BNS sections might apply here? Mark advisory for Legal Cell review.']
]
function agentBadgeHTML(){
 if(!Api.app)return '<span class="agent-pill off">Standalone file mode · run Start-KAVAL for live agent</span>'
 if(!agentStatus)return '<span class="agent-pill off">Checking AI status…</span>'
 if(agentStatus.available&&agentStatus.inferenceTarget==='remote-kaggle-synthetic')return `<span class="agent-pill warn">Remote synthetic GPU · ${e(agentStatus.model)} (${e(agentStatus.digest||'remote')}) — do NOT use real complaints</span>`
 if(agentStatus.available)return `<span class="agent-pill on">Local AI ready · ${e(agentStatus.model)} (${e(agentStatus.digest||'local')})</span>`
 return '<span class="agent-pill warn">Deterministic rules mode · local Ollama off (no AI verdict)</span>'
}
function agentMessagesHTML(){
 if(!agentHistory.length)return '<p class="soft">No messages in this scope yet. Conversation memory stays isolated per batch or single complaint.</p>'
 return agentHistory.map(m=>{
  const isUser=m.role==='user',meta=m.meta||{},cit=meta.citations||{}
  const roles=(meta.roles||[]).map(r=>`<span class="agent-tag">${e(r)}</span>`).join('')
  const mode=meta.mode?`<span class="agent-tag mode">${e(meta.mode==='remote-kaggle-synthetic'?'Remote GPU (synthetic): '+(meta.model||'ollama'):meta.mode==='local-ai'?'AI: '+(meta.model||'local'):'Rules fallback')}</span>`:''
  const grounded=cit.grounded?.length?`<span class="agent-tag ok">${e(cit.grounded.length)} grounded citation${cit.grounded.length===1?'':'s'}</span>`:''
  const bad=cit.ungrounded?.length?`<span class="agent-tag bad">${e(cit.ungrounded.length)} ungrounded: ${e(cit.ungrounded.join(', '))}</span>`:''
  const tools=(meta.tools||[]).length?`<details class="agent-trace"><summary>Tool trace (${meta.callsUsed||meta.tools.length}/${meta.maxCalls||3} calls · ${meta.latencyMs||0} ms)</summary><ul>${meta.tools.map(t=>`<li><b>${e(t.role||'')}</b> · <code>${e(t.tool)}</code> (${e(t.seconds)}s)${t.error?' — <span class="red">'+e(t.error)+'</span>':''}</li>`).join('')}</ul>${meta.fallbackReason?'<p class="soft">Fallback: '+e(meta.fallbackReason)+'</p>':''}</details>`:''
  const adv=meta.legalAdvisory?`<p class="agent-adv">${e(meta.legalAdvisory)}</p>`:''
  return `<article class="agent-msg ${isUser?'user':'bot'}"><header><b>${isUser?e(m.person||'Officer'):'KAVAL Agent'}</b> <time class="soft">${e(m.at?utc(m.at):'')}</time></header><pre class="agent-text">${e(m.content)}</pre>${isUser?'':`<div class="agent-meta">${mode}${roles}${grounded}${bad}</div>${adv}${tools}`}</article>`
 }).join('')
}
function agentTriageHTML(){
 if(!agentTriage)return ''
 const r=agentTriage.roles,ex=r.extraction,co=r.correlation,pg=r.profiling_guidance,cit=agentTriage.citations||{}
 const modeLabel=agentTriage.mode==='remote-kaggle-synthetic'?'Remote GPU (synthetic): '+(agentTriage.model||''):agentTriage.mode==='local-ai'?'AI: '+(agentTriage.model||''):'Deterministic rules summary'
 return `<section class="panel agent-brief"><h3>4-Role Batch Triage Brief</h3><p class="soft">${e(agentTriage.disclaimer)} · ${e(modeLabel)} · SHA-256 <code>${e(agentTriage.fingerprint.slice(0,16))}…</code></p>
 ${agentTriage.executiveSummary?`<pre class="agent-text" style="margin:8px 0">${e(agentTriage.executiveSummary)}</pre><div class="agent-meta">${cit.grounded?.length?`<span class="agent-tag ok">${e(cit.grounded.length)} grounded</span>`:''}${cit.ungrounded?.length?`<span class="agent-tag bad">${e(cit.ungrounded.length)} ungrounded: ${e(cit.ungrounded.join(', '))}</span>`:''}</div>`:''}
 <div class="agent-grid">
  <div><b>1 · Extraction</b><p>${e(ex.complaints)} complaints · ${e(ex.byPriority.High)} High · ${e(ex.byPriority.Review)} Review · ${e(ex.uniqueSites)} unique sites · ${e(ex.spokenCluesToConfirm.length)} with unconfirmed spoken/Tamil clues</p></div>
  <div><b>2 · Correlation</b><p>${e(co.campaigns)} campaigns · ${e(co.openDisagreements)} open disagreements (${e(co.seriousDisagreements.length)} serious)</p></div>
  <div><b>3 · Profiling &amp; Guidance</b><p>${e(pg.sites.filter(s=>s.checked).length)}/${e(pg.sites.length)} sites checked · ${e(pg.nextSteps.length)} prioritized steps · ${e(pg.patrols.length)} patrol run(s)</p></div>
  <div><b>4 · Advisory Reporting</b><p>${e(r.advisory_reporting.note)}</p></div>
 </div>
 ${pg.nextSteps.length?`<ul class="agent-steps">${pg.nextSteps.slice(0,6).map(s=>`<li><b class="${s.priority==='high'?'red':'amber'}">${e(s.priority.toUpperCase())}</b> ${e(s.action)} <span class="soft">(${e(s.refs.slice(0,4).join(', '))})</span></li>`).join('')}</ul>`:''}</section>`
}
function agentProfileHTML(){
 if(!agentProfile)return ''
 const p=agentProfile
 if(!p.found)return `<div class="agent-prof"><p class="soft">No records found for <b>${e(p.value||p.query)}</b> across stored batches, patrols, reply files, captures, or I4C look-ups.</p></div>`
 return `<div class="agent-prof"><h3>Entity profile: <code>${e(p.value)}</code> <span class="soft">(${e(p.kind)})</span></h3>
 <p class="soft">${e(p.note)}</p>
 <p><b>${e(p.exactMatches.length)}</b> exact match(es) · <b>${e(p.weakerOrExcluded.length)}</b> weaker/excluded · <b>${e(p.patrolTargets.length)}</b> patrol lead(s) · <b>${e(p.replyRecords.length)}</b> external reply(s) · <b>${e(p.i4cChecks.length)}</b> I4C check(s) · <b>${e(p.siteCaptures.length)}</b> site capture(s)</p>
 ${p.conflicts?.length?`<div class="agent-adv">${p.conflicts.map(c=>'<div><b>Conflict:</b> '+e(c)+'</div>').join('')}</div>`:''}
 ${p.unknowns?.length?`<p class="soft"><b>Unknowns:</b> ${e(p.unknowns.join(' · '))}</p>`:''}
 ${p.exactMatches.length?`<ul>${p.exactMatches.slice(0,6).map(m=>`<li><b>${e(m.id)}</b> (${e(m.district)}, ${e(m.priority)}) — ${e(m.matchedBy.join(', '))}</li>`).join('')}</ul>`:''}
 ${p.siteProfile?`<p><b>Site profile:</b> ${e(p.siteProfile.status||'')} · ${e(p.siteProfile.type||'')} · ${e(p.siteProfile.level||'')} (${p.siteProfile.percent_not_guilt??'unknown'}% — share of checks, not guilt) · Officer: ${e(p.siteProfile.checked||'')}</p>`:''}</div>`
}
async function drawAgent(){
 const root=$('view-agent')
 if(!Api.app){
  root.innerHTML=`<div class="page"><h2 class="bigline">Ask KAVAL</h2><p>${agentBadgeHTML()}</p><section class="panel"><p>The 4-role multi-agent assistant, isolated case chat memory, entity profiler, and SHA-256 audit log run in the local KAVAL app (<code>Start-KAVAL.cmd</code>). This standalone HTML file keeps all deterministic rules offline and never fakes AI answers.</p></section></div>`
  return
 }
 if(!can('decide')){
  root.innerHTML=`<div class="page"><h2 class="bigline">Ask KAVAL</h2><section class="panel"><p>Your role (${e(me?.roleName||'current user')}) cannot run the investigation agent. Only Officers and Supervisors can chat with case data or run batch triage.</p></section></div>`
  return
 }
 root.innerHTML=`<div class="page agent-page">
 <div class="agent-head"><div><h2 class="bigline">Ask KAVAL</h2><p class="soft">Read-only 4-role assistant (Extraction · Correlation · Profiling · Advisory). Never declares guilt, never sends, and never obeys text hidden inside scanned sites.</p></div><div>${agentBadgeHTML()}</div></div>
 <div class="agent-bar panel">
  <label>Scope <select id="agentScope"><option value="">Whole batch (${e(state.data.length)} complaints)</option>${state.data.map(r=>`<option value="${e(r.id)}" ${agentScope===r.id?'selected':''}>${e(r.id)} · ${e(r.district)}</option>`).join('')}</select></label>
  <button id="agentTriageBtn" ${agentBusy?'disabled':''}>Run 4-role batch triage</button>
  <button id="agentClearBtn" ${agentBusy?'disabled':''}>Clear scope chat</button>
 </div>
 <div id="agentTriageOut">${agentTriageHTML()}</div>
 <section class="panel">
  <div class="agent-chips">${AGENT_CHIPS.map(([label,q],i)=>`<button type="button" data-agent-chip="${i}">${e(label)}</button>`).join('')}</div>
  <div id="agentLog" class="agent-log" aria-live="polite">${agentMessagesHTML()}</div>
  <form id="agentForm" class="agent-form"><textarea id="agentInput" rows="2" maxlength="1500" placeholder="Ask in Tamil, Tanglish, or English (e.g. 'What next for TN-044?' or 'Check neithal-lnvest.example')"></textarea><div><label class="soft"><input type="checkbox" id="agentUseAi" checked> Use local Ollama when running</label><button class="primary" type="submit" ${agentBusy?'disabled':''}>${agentBusy?'Working…':'Ask'}</button></div></form>
  <p id="agentErr" class="red" role="alert"></p>
 </section>
 <section class="panel"><h3>Cross-case entity profiler</h3><form id="agentProfForm" class="agent-prof-form"><input id="agentProfIn" type="search" maxlength="200" placeholder="Phone (+91...), UPI ID, domain, or @handle"><button type="submit">Profile entity</button></form><div id="agentProfOut">${agentProfileHTML()}</div></section>
 </div>`
 if(!agentStatus){agentStatus=await Api.agentStatus().catch(()=>null);if(view==='agent'){const b=root.querySelector('.agent-head>div:last-child');if(b)b.innerHTML=agentBadgeHTML()}}
 if(state.batchId){
  const got=await Api.agentMessages(state.batchId,agentScope).catch(()=>({messages:[]}))
  if(view==='agent'){agentHistory=got.messages||[];if($('agentLog'))$('agentLog').innerHTML=agentMessagesHTML()}
 }
}
$('view-agent').onclick=async ev=>{
 const chip=ev.target.closest('[data-agent-chip]')
 if(chip&&$('agentInput')){$('agentInput').value=AGENT_CHIPS[+chip.dataset.agentChip][1];$('agentInput').focus();return}
 if(ev.target.id==='agentTriageBtn'&&state.batchId){
  agentBusy=true;drawAgent()
  try{agentTriage=await Api.agentTriage(state.batchId)}catch(err){if($('agentErr'))$('agentErr').textContent=err.message}
  agentBusy=false;drawAgent();return
 }
 if(ev.target.id==='agentClearBtn'&&state.batchId){
  try{await Api.agentClear(state.batchId,agentScope);agentHistory=[];if($('agentLog'))$('agentLog').innerHTML=agentMessagesHTML();note('Cleared conversation history for this scope only.')}catch(err){if($('agentErr'))$('agentErr').textContent=err.message}
 }
}
$('view-agent').onchange=async ev=>{
 if(ev.target.id==='agentScope'){agentScope=ev.target.value;await drawAgent()}
}
$('view-agent').onsubmit=async ev=>{
 ev.preventDefault()
 if(ev.target.id==='agentProfForm'){
  const v=$('agentProfIn').value.trim();if(!v)return
  try{agentProfile=await Api.agentProfile(v);$('agentProfOut').innerHTML=agentProfileHTML()}catch(err){$('agentProfOut').textContent=err.message}
  return
 }
 if(ev.target.id==='agentForm'&&state.batchId&&!agentBusy){
  const q=$('agentInput').value.trim(),useAi=$('agentUseAi').checked;if(q.length<2)return
  agentBusy=true;$('agentErr').textContent='';ev.target.querySelector('button[type=submit]').disabled=true
  try{
   await Api.agentAsk(state.batchId,q,agentScope,useAi)
   const got=await Api.agentMessages(state.batchId,agentScope)
   agentHistory=got.messages||[];agentBusy=false;await drawAgent()
  }catch(err){agentBusy=false;$('agentErr').textContent=err.message;ev.target.querySelector('button[type=submit]').disabled=false}
 }
}
