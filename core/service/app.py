"""KAVAL local app. Listens on this computer only. Run: python -m core.service"""
import hashlib,json,re,secrets,threading
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from fastapi import FastAPI,File,Form,Request,UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse,HTMLResponse,JSONResponse,RedirectResponse,Response
from pydantic import BaseModel,Field
from . import agent,checks,daily,desk,lab,notices,patrols,people,practice_sites,reader,rules,sheets,sites
from .desk import need
from .store import Conflict,Store,now
ROOT=Path(__file__).resolve().parents[2];VERSION='7.0'
SAMPLES={'demo':('Practice complaints','qa/demo.csv'),'six':('Six linked complaints','qa/cases.csv'),'sites':('Site examples','core/tests/narratives.csv'),'big':('500 practice complaints','qa/batch-500.csv')}
class Problem(Exception):
    def __init__(self,status,code,message,fields=()): self.status,self.body=status,{'code':code,'message':message,'fields':list(fields)}
class Decision(BaseModel):
    batchId:str;id:str;state:Literal['Flagged','Dismissed','Reopened'];reason:str=Field('',max_length=1000);expectedVersion:int=Field(ge=0)
class Visit(BaseModel): url:str=Field(max_length=2000);yes:bool=False
class Draft(BaseModel):
    batchId:str;id:str;url:str=Field('',max_length=2000);ground:str=Field('',max_length=120);approver:str=Field('',max_length=20);reference:str=Field('',max_length=120)
class Check(BaseModel): ref:str=Field(max_length=60);code:str=Field(max_length=60)
# The only calls that work before anyone has signed in.
OPEN={('GET','/api/v1/health'),('GET','/api/v1/session'),('POST','/api/v1/session'),('POST','/api/v1/session/end'),('POST','/api/v1/setup')}
OWN_PASSWORD={('GET','/api/v1/session'),('POST','/api/v1/session/end'),('POST','/api/v1/session/password')}
def create(data):
    data=Path(data);data.mkdir(parents=True,exist_ok=True);shots=data/'shots';store=Store(data/'kaval.db')
    @asynccontextmanager
    async def life(_):
        begin,end=app.state.timed;search,close=app.state.daily;begin();search()
        yield
        end();close();app.state.end_patrols()
        reader.stop() # ends the local AI, but only when KAVAL started it
    app=FastAPI(title='KAVAL',lifespan=life,docs_url=None,redoc_url=None,openapi_url=None);app.state.store=store;app.state.shots=shots;app.state.people=people.People(store);app.state.setup_lock=threading.Lock()
    key=store.secret(lambda:secrets.token_hex(32));analysed={}
    @app.middleware('http')
    async def guard(request:Request,nxt):
        if request.method=='POST' and 'transfer-encoding' in request.headers: return JSONResponse({'code':'no-length','message':'The size of the upload is missing.','fields':[]},411)
        size=request.headers.get('content-length') or '0'
        if request.method=='POST' and (not size.isdigit() or int(size)>sheets.MAX_BYTES+100_000):
            # Read and drop the rest, so the browser gets this answer and not a broken connection.
            seen=0
            async for part in request.stream():
                seen+=len(part)
                if seen>80_000_000: break
            return JSONResponse({'code':'too-large','message':'This file is larger than 5 MB.','fields':[]},413)
        # Read everything before saying no. Windows cuts the line if an answer comes while a file is still arriving.
        if request.method=='POST': await request.body()
        # Only this computer, and only pages served by this app, may talk to it.
        host=request.headers.get('host','').rsplit(':',1)[0];origin=request.headers.get('origin')
        if host not in ('127.0.0.1','localhost') or origin and origin not in (f'http://{request.headers["host"]}',): return JSONResponse({'code':'refused','message':'Refused.','fields':[]},403)
        # Nothing under /api answers a stranger, so a new call cannot forget to ask who is there.
        call=(request.method,request.url.path);request.state.person=None
        if call[1].startswith('/api/'):
            request.state.person=who=app.state.people.who(request.cookies.get(desk.cookie(request)))
            if not who and call not in OPEN: return JSONResponse({'code':'sign-in','message':'Please sign in.','fields':[]},401,{'Cache-Control':'no-store'})
            if who and who['mustChange'] and call not in OWN_PASSWORD: return JSONResponse({'code':'new-password','message':'Choose your own password first.','fields':[]},403,{'Cache-Control':'no-store'})
        r=await nxt(request);r.headers.update({'X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY','Cross-Origin-Resource-Policy':'same-origin','Cache-Control':'no-store'});return r
    @app.exception_handler(Problem)
    async def problem(_,x): return JSONResponse(x.body,x.status)
    @app.exception_handler(people.PeopleError)
    async def person_problem(_,x): return JSONResponse({'code':'people','message':str(x),'fields':x.fields},422)
    @app.exception_handler(RequestValidationError)
    async def invalid(_,x): return JSONResponse({'code':'invalid','message':'Some details are missing or not valid.','fields':sorted({str(e['loc'][-1]) for e in x.errors()})},422)
    @app.exception_handler(Exception)
    async def crash(_,x): return JSONResponse({'code':'error','message':'Something went wrong inside KAVAL. Nothing was changed.','fields':[]},500)
    def load(id):
        b=store.batch(id)
        if not b: raise Problem(404,'not-found','That set of complaints was not found.')
        if id not in analysed:
            if len(analysed)>8: analysed.clear()
            analysed[id]=rules.call('review',b['rows'],{'demoWatchlist':True,'marks':store.marks(id)})
        return {**{k:v for k,v in b.items() if k!='rows'},**{k:v for k,v in analysed[id].items() if k!='results'},'rows':analysed[id]['results']}
    def record(batch,id):
        r=next((r for r in batch['rows'] if r['id']==id),None)
        if not r: raise Problem(404,'not-found','That complaint was not found.')
        return r
    def sites_of(r): return sorted({f['value'].removeprefix('www.') for f in r['findings'] if f['kind']=='domain' and f.get('mark',{}).get('state')!='rejected' and not (f.get('spoken') and not f.get('mark'))})
    def add(name,sheet,table,mapping,data,u):
        try: rows,warnings=sheets.to_rows(table,mapping)
        except sheets.SheetError as x: raise Problem(422,'cannot-import',str(x))
        digest=hashlib.sha256(data+b'\0'+json.dumps([sheet,mapping],sort_keys=True).encode()).hexdigest()
        id,new=store.add_batch(name,sheet,digest,rows,warnings,u);return JSONResponse({**load(id),'repeat':not new},201 if new else 200)
    async def opened(file):
        data=await file.read(sheets.MAX_BYTES+1);name=re.sub(r'[^\w .()\-]','_',Path((file.filename or 'file').replace('\\','/')).name)[:100]
        try: return name,data,sheets.read(name,data)
        except sheets.SheetError as x: raise Problem(422,'cannot-read',str(x))
    @app.get('/api/v1/health')
    def health(): return {'version':VERSION,'mode':'local app','localModelAvailable':reader.available(),'model':reader.MODEL}
    @app.get('/api/v1/batches')
    def batches(u=need('read')): return store.batches()
    @app.post('/api/v1/preview')
    async def preview(file:UploadFile=File(),u=need('source')):
        name,_,book=await opened(file)
        return {'name':name,'sheets':[{'name':n,'headerRow':t.nums[0],'header':t[0],'rows':t[1:4],'count':len(t)-1,'mapping':sheets.guess(t[0])} for n,t in book.items()],'fields':sheets.FIELDS+sheets.EXTRA,'required':sheets.REQUIRED}
    @app.post('/api/v1/batches')
    async def import_batch(file:UploadFile=File(),mapping:str=Form(''),sheet:str=Form(''),u=need('source')):
        name,data,book=await opened(file);sheet=sheet or next(iter(book))
        if sheet not in book: raise Problem(422,'cannot-import','That sheet is not in the workbook.',['sheet'])
        try: m=json.loads(mapping) if mapping else sheets.guess(book[sheet][0]);assert isinstance(m,dict)
        except (ValueError,AssertionError): raise Problem(422,'invalid','The column choices could not be read.',['mapping'])
        return add(name,sheet,book[sheet],m,data,u)
    @app.post('/api/v1/samples/{name}')
    def sample(name:str,u=need('read')):
        if name not in SAMPLES: raise Problem(404,'not-found','No such practice set.')
        title,path=SAMPLES[name];data=(ROOT/path).read_bytes();table=sheets.read(path,data)['CSV'];return add(title,'CSV',table,sheets.guess(table[0]),data,u)
    @app.get('/api/v1/batches/{id}')
    def batch(id:str,u=need('read')): return load(id)
    @app.get('/api/v1/cases/{id}/evidence')
    def evidence(id:str,batchId:str,u=need('read')):
        r=record(load(batchId),id);return {'findings':r['findings'],'links':[{**l,'otherBatchId':batchId} for l in r['links']],'events':store.events(batchId,id),'captures':[c for h in sites_of(r) for c in store.captures(h)[:3]]}
    @app.post('/api/v1/decisions')
    def decide(d:Decision,u=need('decide')):
        try: return store.decide(d.batchId,d.id,d.state,d.reason.strip(),d.expectedVersion,u)
        except KeyError: raise Problem(404,'not-found','That complaint was not found.')
        except Conflict: raise Problem(409,'changed','Someone changed this decision in another window. It has been refreshed. Check it and decide again.')
    @app.get('/api/v1/lab/sites')
    def practice(u=need('read')): return [{'host':h,'note':s['note']} for h,s in practice_sites.SITES.items()]
    @app.get('/api/v1/lab/captures')
    def captures(host:str='',u=need('read')): return store.captures(host.lower()[:253]) if host else store.captures()
    @app.post('/api/v1/lab/visits')
    def visit(v:Visit,u=need('lab')):
        try: c=lab.visit(v.url,shots,online=v.yes,weights=app.state.weights()[0],turn=app.state.turn(v.url),**app.state.hooks())
        except lab.LabError as x: raise Problem(422,x.code,str(x),['url'])
        store.add_capture(c,u);return c
    @app.post('/api/v1/lab/captures/{id}/read')
    def ai(id:str,u=need('lab')):
        c=next((c for c in store.captures() if c['id']==id),None)
        if not c or not c['views']['phone']['ok']: raise Problem(404,'not-found','That site check was not found.')
        v=c['views']['phone'];return reader.fill_form(v['text']+'\n'+'\n'.join(h['text'] for h in v['hidden']))
    @app.post('/api/v1/read-picture')
    async def picture(file:UploadFile=File(),u=need('read')):
        import io
        from PIL import Image
        from starlette.concurrency import run_in_threadpool
        data=await file.read(sheets.MAX_BYTES+1)
        if len(data)>sheets.MAX_BYTES: raise Problem(413,'too-large','This picture is larger than 5 MB.')
        try:
            im=Image.open(io.BytesIO(data),formats=('PNG','JPEG','WEBP'))
            if im.width*im.height>25_000_000: raise ValueError('large')
            im=im.convert('RGB');im.thumbnail((720,1100));f=io.BytesIO();im.save(f,'PNG')
        except Exception: raise Problem(422,'cannot-read','Use a PNG, JPG or WebP picture.')
        try: return {'text':(await run_in_threadpool(reader.read_picture,f.getvalue()))[:4000]}
        except (OSError,ValueError,KeyError): raise Problem(503,'no-ai','The local AI is not running, so pictures cannot be read. You can type the words instead.')
    @app.get('/api/v1/lab/shots/{sha}.png')
    def shot(sha:str,u=need('read')):
        p=shots/(sha+'.png')
        if not re.fullmatch('[0-9a-f]{64}',sha) or not p.exists(): raise Problem(404,'not-found','No such picture.')
        return FileResponse(p,media_type='image/png')
    def gate(d,reviewer,approver):
        """d: what the officer typed. approver: the signed-in person who would sign it, or None."""
        b=load(d['batchId']);r=record(b,d['id']);dec=b['decisions'].get(d['id'],{})
        try: host=lab.check_url(d['url'])[1]
        except lab.LabError: host=''
        c=next(iter(store.captures(host)),None) if host else None
        facts={'now':now(),'decision':dec.get('state'),'decidedBy':dec.get('by'),'complaintId':d['id'],'sites':sites_of(r),'watchlist':rules.listed(),'capture':c and {'at':c['at'],'live':c['live']},'disagreements':app.state.intel(d['batchId'])['disagreements'],'site':app.state.site_gate(host) if host else None}
        return r,c,rules.call('checkNotice',{**{k:d[k] for k in ('url','ground','reference')},'reviewer':reviewer,'approver':approver['name'] if approver else '','rank':approver['rank'] if approver else ''},facts)
    def signer(id):
        a=app.state.people.get(id) if id else None;return a if a and a['active'] and 'approve' in a['can'] else None
    app.state.capture_facts=lambda c:{'id':c['id'],'at':c['at'],'title':c['result']['title'],'reasons':c['result']['reasons'],'signs':[s['label']+'. '+s['reason'] for s in c.get('judged',{}).get('signs',[])][:8],'flags':c['result']['flags'],'files':{w:{'sha256':v['sha256']} for w,v in c['views'].items() if v['ok']}}
    @app.post('/api/v1/drafts/check')
    def check_draft(d:Draft,u=need('notice')): return gate(d.model_dump(),u['name'],signer(d.approver))[2]
    @app.post('/api/v1/drafts')
    def draft(d:Draft,u=need('notice')):
        a=signer(d.approver);r,c,g=gate(d.model_dump(),u['name'],a)
        if not g['ready'] or a['id']==u['id']: raise Problem(422,'not-ready','This notice is not ready. '+str(sum(i['status']!='pass' for i in g['items']))+' checks still need attention.',[i['id'] for i in g['items'] if i['status']!='pass'] or ['people'])
        ref='KVL-'+now()[:10].replace('-','')+'-'+secrets.token_hex(3).upper()
        n={**d.model_dump(),'ref':ref,'at':now(),'district':r['district'],'reviewer':u['name'],'makerId':u['id'],'approver':a['name'],'approverId':a['id'],'rank':a['rank'],'capture':app.state.capture_facts(c),'site':app.state.site_facts(c['host'],d.ground)}
        p=store.add_paper(ref,'notice',d.batchId,d.id,n,u);return JSONResponse({'ref':ref,'state':p['state'],'version':p['version'],'at':p['at'],'approver':a['name']},201)
    @app.post('/api/v1/verify')
    def verify(v:Check,u=need('read')):
        n=store.paper(v.ref.strip().upper());good=bool(n) and n['state'] in ('approved','old')
        if good:
            body={k:x for k,x in n['data'].items() if k not in ('fingerprint','delivered')};print_=notices.fingerprint(body)
            good=print_==n['data']['fingerprint'] and notices.same_code(v.code,notices.make_code(key,n['ref'],print_))
        return {'genuine':good,**({'ref':n['ref'],'kind':n['kind'],'url':n['data'].get('url') or n['data'].get('title',''),'at':n['data'].get('approvedAt') or n['at'],'approver':n['data']['approver'],'rank':n['data']['rank']} if good else {})}
    @app.get('/api/v1/cases/{id}/pack.zip')
    def pack(id:str,batchId:str,u=need('download')):
        b=load(batchId);r=record(b,id);e=evidence(id,batchId,u);x=app.state.intel(batchId)
        z=notices.case_pack({**r,'decision':b['decisions'].get(id)},e['captures'],e['events'],{'clues':[c for c in x['clues'] if id in c['ids']],'disagreements':[d for d in x['disagreements'] if id in d['complaints']]},shots)
        store.log('download',{'what':'evidence pack','batch':batchId,'id':id,'state':'evidence pack saved','digest':hashlib.sha256(z).hexdigest()},u)
        return Response(z,media_type='application/zip',headers={'Content-Disposition':f'attachment; filename="KAVAL-{re.sub(chr(91)+"^A-Za-z0-9_-]","_",id)[:60]}-evidence.zip"'})
    desk.add(app,store,shots,data/'papers',key,load,record,gate)
    def forget(id): analysed.pop(id,None);app.state.forget_site_index(id)
    def _agent_gate(d, approver):
        return gate(d, 'KAVAL Agent (read-only check)', approver)
    app.state._agent_gate=_agent_gate
    checks.add(app,store,shots,data,load,record,forget);app.state.timed=sites.add(app,store,shots,data,load,sites_of);app.state.end_patrols,known=patrols.add(app,store,data,load);app.state.daily=daily.add(app,store,data,known);agent.add(app,store,data,load,record,sites_of)
    @app.get('/')
    def home(): return RedirectResponse('/ui/index.html')
    @app.get('/ui/index.html')
    def index(): return HTMLResponse((ROOT/'ui/index.html').read_text(encoding='utf8').replace("connect-src 'none'","connect-src 'self'"))
    TYPES={'.js':'text/javascript','.css':'text/css','.csv':'text/csv','.html':'text/html','.png':'image/png','.pdf':'application/pdf'}
    @app.get('/{area}/{name:path}')
    def files(area:str,name:str):
        p=(ROOT/area/name).resolve()
        ok=area=='core' and re.fullmatch(r'[a-z]+\.js',name) or area=='ui' and re.fullmatch(r'[a-z\-]+\.(js|css)',name) or area=='guide' and re.fullmatch(r'[A-Za-z0-9_\-]+\.(html|png|pdf)',name)
        if not ok or not p.is_file(): raise Problem(404,'not-found','Not found.')
        return FileResponse(p,media_type=TYPES[p.suffix])
    return app
