"""SQLite storage. Every change adds one event, and each event is chained to the one before by SHA-256."""
import hashlib,json,re,sqlite3,threading,uuid
from contextlib import contextmanager
from datetime import datetime,timezone
SCHEMA=6
TABLES="""
CREATE TABLE batches(id TEXT PRIMARY KEY,name TEXT NOT NULL,sheet TEXT NOT NULL,digest TEXT NOT NULL UNIQUE,created TEXT NOT NULL,warnings TEXT NOT NULL);
CREATE TABLE records(batch TEXT NOT NULL REFERENCES batches(id),id TEXT NOT NULL,position INTEGER NOT NULL,data TEXT NOT NULL,PRIMARY KEY(batch,id));
CREATE TABLE decisions(batch TEXT NOT NULL,id TEXT NOT NULL,state TEXT NOT NULL,reason TEXT NOT NULL,at TEXT NOT NULL,version INTEGER NOT NULL,PRIMARY KEY(batch,id),FOREIGN KEY(batch,id) REFERENCES records(batch,id));
CREATE TABLE captures(id TEXT PRIMARY KEY,url TEXT NOT NULL,host TEXT NOT NULL,at TEXT NOT NULL,data TEXT NOT NULL);
CREATE INDEX captures_host ON captures(host,at);
CREATE TABLE notices(ref TEXT PRIMARY KEY,code TEXT NOT NULL,at TEXT NOT NULL,data TEXT NOT NULL);
CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE events(n INTEGER PRIMARY KEY AUTOINCREMENT,at TEXT NOT NULL,kind TEXT NOT NULL,data TEXT NOT NULL,previous TEXT NOT NULL,hash TEXT NOT NULL);
"""
# Version 2: people, other sources, I4C look-ups, settled disagreements and papers that a second person approves.
UPGRADE="""
ALTER TABLE decisions ADD COLUMN person TEXT NOT NULL DEFAULT '';
CREATE TABLE people(id TEXT PRIMARY KEY,username TEXT NOT NULL UNIQUE,name TEXT NOT NULL,role TEXT NOT NULL,rank TEXT NOT NULL,salt TEXT NOT NULL,hash TEXT NOT NULL,active INTEGER NOT NULL,practice INTEGER NOT NULL,must_change INTEGER NOT NULL,created TEXT NOT NULL);
CREATE TABLE sessions(token TEXT PRIMARY KEY,person TEXT NOT NULL REFERENCES people(id),created REAL NOT NULL,seen REAL NOT NULL);
CREATE TABLE source_files(id TEXT PRIMARY KEY,source TEXT NOT NULL,name TEXT NOT NULL,digest TEXT NOT NULL,at TEXT NOT NULL,person TEXT NOT NULL,left_out INTEGER NOT NULL,warnings TEXT NOT NULL,UNIQUE(source,digest));
CREATE TABLE source_records(file TEXT NOT NULL REFERENCES source_files(id) ON DELETE CASCADE,position INTEGER NOT NULL,data TEXT NOT NULL,PRIMARY KEY(file,position));
CREATE TABLE checks(id TEXT PRIMARY KEY,kind TEXT NOT NULL,value TEXT NOT NULL,state TEXT NOT NULL,at TEXT NOT NULL,data TEXT NOT NULL);
CREATE INDEX checks_clue ON checks(kind,value,at);
CREATE TABLE settled(batch TEXT NOT NULL REFERENCES batches(id),id TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(batch,id));
CREATE TABLE papers(ref TEXT PRIMARY KEY,kind TEXT NOT NULL,state TEXT NOT NULL,version INTEGER NOT NULL,batch TEXT NOT NULL,subject TEXT NOT NULL,at TEXT NOT NULL,code TEXT NOT NULL,file_sha TEXT NOT NULL,data TEXT NOT NULL);
INSERT INTO papers SELECT ref,'notice','old',1,COALESCE(json_extract(data,'$.batchId'),''),COALESCE(json_extract(data,'$.id'),''),at,code,'',data FROM notices;
DROP TABLE notices;
"""
# Version 3: what an officer says about each clue, timed trials, and the picture reader's answer.
MARKS="""
CREATE TABLE marks(batch TEXT NOT NULL,record TEXT NOT NULL,key TEXT NOT NULL,data TEXT NOT NULL,PRIMARY KEY(batch,record,key),FOREIGN KEY(batch,record) REFERENCES records(batch,id));
CREATE TABLE trials(id TEXT PRIMARY KEY,at TEXT NOT NULL,data TEXT NOT NULL);
"""
# Version 4: what was seen at each check of a website, the officer's answer about it, sites that are watched, and what changed.
SITES="""
CREATE TABLE facts(capture TEXT PRIMARY KEY REFERENCES captures(id),host TEXT NOT NULL,at TEXT NOT NULL,data TEXT NOT NULL);
CREATE INDEX facts_host ON facts(host,at);
CREATE TABLE reviews(host TEXT PRIMARY KEY,version INTEGER NOT NULL,data TEXT NOT NULL);
CREATE TABLE watches(host TEXT PRIMARY KEY,state TEXT NOT NULL,next REAL NOT NULL,data TEXT NOT NULL);
CREATE TABLE alerts(id TEXT PRIMARY KEY,host TEXT NOT NULL,at TEXT NOT NULL,seen TEXT NOT NULL,data TEXT NOT NULL);
"""
# Version 5: patrols of long lists, and what an officer said about a target. A target keeps its answer in later patrols.
PATROLS="""
CREATE TABLE patrols(id TEXT PRIMARY KEY,at TEXT NOT NULL,category TEXT NOT NULL,name TEXT NOT NULL,person TEXT NOT NULL,counts TEXT NOT NULL,data TEXT NOT NULL);
CREATE TABLE finds(id TEXT PRIMARY KEY,version INTEGER NOT NULL,state TEXT NOT NULL,data TEXT NOT NULL);
"""
# Version 6: per-batch, per-case isolated agent conversation history (FR-2.4, FR-11.1-11.3).
AGENT="""
CREATE TABLE agent_messages(id INTEGER PRIMARY KEY AUTOINCREMENT,batch TEXT NOT NULL,scope TEXT NOT NULL,person TEXT NOT NULL,role TEXT NOT NULL,content TEXT NOT NULL,meta TEXT NOT NULL,at TEXT NOT NULL);
CREATE INDEX agent_scope ON agent_messages(batch,scope,id);
"""
class Conflict(Exception):
    def __init__(self,current): self.current=current
def now(): return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
def _hash(previous,at,kind,data): return hashlib.sha256('\n'.join([previous,at,kind,data]).encode()).hexdigest()
class Store:
    def __init__(self,path):
        self.db=sqlite3.connect(path,check_same_thread=False,isolation_level=None);self.db.row_factory=sqlite3.Row;self.lock=threading.RLock()
        self.db.execute('PRAGMA foreign_keys=ON');self.db.execute('PRAGMA journal_mode=WAL')
        v=self.db.execute('PRAGMA user_version').fetchone()[0]
        if v==0: self.db.executescript('BEGIN;'+TABLES+UPGRADE+MARKS+SITES+PATROLS+AGENT+f'PRAGMA user_version={SCHEMA};COMMIT;')
        elif v in (1,2,3,4,5):
            # Keep a full copy of the older file first, so nothing can be lost.
            copy=sqlite3.connect(f'{path}.before-v{v+1}');self.db.backup(copy);copy.close()
            try: self.db.executescript('BEGIN;'+(UPGRADE if v==1 else '')+(MARKS if v<3 else '')+(SITES if v<4 else '')+(PATROLS if v<5 else '')+AGENT+f'PRAGMA user_version={SCHEMA};COMMIT;')
            except sqlite3.Error:
                if self.db.in_transaction: self.db.execute('ROLLBACK')
                raise
        elif v!=SCHEMA: raise RuntimeError(f'This data file is version {v} and this app needs {SCHEMA}.')
    def close(self): self.db.close()
    @contextmanager
    def change(self):
        with self.lock:
            self.db.execute('BEGIN IMMEDIATE')
            try: yield self.db; self.db.execute('COMMIT')
            except BaseException: self.db.execute('ROLLBACK'); raise
    def _event(self,kind,data,by=None,at=None):
        """by is the signed-in person. Their name becomes part of the chained record."""
        if by: data={**data,'by':by['name'],'byId':by['id']}
        at=at or now();text=json.dumps(data,ensure_ascii=False,sort_keys=True)
        last=self.db.execute('SELECT hash FROM events ORDER BY n DESC LIMIT 1').fetchone();previous=last['hash'] if last else '0'*64
        self.db.execute('INSERT INTO events(at,kind,data,previous,hash) VALUES(?,?,?,?,?)',(at,kind,text,previous,_hash(previous,at,kind,text)));return at
    def log(self,kind,data,by=None):
        with self.change(): return self._event(kind,data,by)
    def version(self):
        with self.lock: return self.db.execute('SELECT COALESCE(MAX(n),0) FROM events').fetchone()[0]
    def add_batch(self,name,sheet,digest,rows,warnings,by=None):
        with self.change() as db:
            old=db.execute('SELECT id FROM batches WHERE digest=?',(digest,)).fetchone()
            if old: return old['id'],False
            id='B-'+digest[:12];at=self._event('import',{'batch':id,'file':name,'sheet':sheet,'digest':digest,'records':len(rows)},by)
            db.execute('INSERT INTO batches VALUES(?,?,?,?,?,?)',(id,name,sheet,digest,at,json.dumps(warnings,ensure_ascii=False)))
            db.executemany('INSERT INTO records VALUES(?,?,?,?)',[(id,r['id'],i,json.dumps(r,ensure_ascii=False)) for i,r in enumerate(rows)])
            return id,True
    def batches(self):
        with self.lock: return [dict(r) for r in self.db.execute('SELECT b.id,b.name,b.sheet,b.created,(SELECT COUNT(*) FROM records r WHERE r.batch=b.id) records,(SELECT COUNT(*) FROM decisions d WHERE d.batch=b.id AND d.state!=\'Reopened\') decided FROM batches b ORDER BY b.created DESC')]
    def batch(self,id):
        with self.lock:
            b=self.db.execute('SELECT * FROM batches WHERE id=?',(id,)).fetchone()
            if not b: return None
            rows=[json.loads(r['data']) for r in self.db.execute('SELECT data FROM records WHERE batch=? ORDER BY position',(id,))]
            d={r['id']:{'state':r['state'],'reason':r['reason'],'at':r['at'],'version':r['version'],'by':r['person']} for r in self.db.execute('SELECT * FROM decisions WHERE batch=?',(id,))}
            return {'batchId':b['id'],'name':b['name'],'sheet':b['sheet'],'created':b['created'],'digest':b['digest'],'rows':rows,'decisions':d,'warnings':json.loads(b['warnings'])}
    def decide(self,batch,id,state,reason,expected,by=None):
        with self.change() as db:
            if not db.execute('SELECT 1 FROM records WHERE batch=? AND id=?',(batch,id)).fetchone(): raise KeyError(id)
            old=db.execute('SELECT * FROM decisions WHERE batch=? AND id=?',(batch,id)).fetchone();version=old['version'] if old else 0
            if version!=expected: raise Conflict(dict(old) if old else {'version':0})
            at=self._event('decision',{'batch':batch,'id':id,'state':state,'reason':reason,'version':version+1},by);who=by['name'] if by else ''
            db.execute('INSERT INTO decisions VALUES(?,?,?,?,?,?,?) ON CONFLICT(batch,id) DO UPDATE SET state=excluded.state,reason=excluded.reason,at=excluded.at,version=excluded.version,person=excluded.person',(batch,id,state,reason,at,version+1,who))
            return {'state':state,'reason':reason,'at':at,'version':version+1,'by':who}
    def add_capture(self,c,by=None,facts=None):
        with self.change() as db:
            self._event('site check',{'capture':c['id'],'url':c['url'],'result':c['result']['status'],**({'real':True,'verdict':c['judged']['verdict']} if c.get('real') else {}),**({'timed':True} if c.get('timed') else {}),'files':[v['sha256'] for v in c['views'].values() if v.get('sha256')]},by,c['at'])
            db.execute('INSERT INTO captures VALUES(?,?,?,?,?)',(c['id'],c['url'],c['host'],c['at'],json.dumps(c,ensure_ascii=False)))
            if facts: db.execute('INSERT OR REPLACE INTO facts VALUES(?,?,?,?)',(facts['id'],facts['host'],facts['at'],json.dumps(facts,ensure_ascii=False)))
    def add_picture(self,c,by=None):
        """The local AI read a name on the picture. The rules then judged again."""
        with self.change() as db:
            self._event('picture read',{'capture':c['id'],'url':c['url'],'name':c['picture'].get('name',''),'verdict':c['judged']['verdict']},by);db.execute('UPDATE captures SET data=? WHERE id=?',(json.dumps(c,ensure_ascii=False),c['id']));db.execute('DELETE FROM facts WHERE capture=?',(c['id'],)) # worked out again when it is next needed
    # ---- What officers say about single clues ----
    def marks(self,batch):
        out={}
        with self.lock:
            for r in self.db.execute('SELECT record,key,data FROM marks WHERE batch=?',(batch,)): out.setdefault(r['record'],{})[r['key']]=json.loads(r['data'])
        return out
    def mark(self,batch,record,key,m,by):
        """m None takes the mark away. The history keeps both steps."""
        with self.change() as db:
            old=db.execute('SELECT data FROM marks WHERE batch=? AND record=? AND key=?',(batch,record,key)).fetchone();old=json.loads(old['data']) if old else {}
            at=self._event('clue '+(m['state'] if m else 'mark removed'),{'batch':batch,'id':record,'kind':(m or old).get('kind',''),'value':(m or old).get('value',''),**({'was':m['was']} if m and m.get('was') else {}),'reason':(m or {}).get('reason','')},by)
            if m: db.execute('INSERT INTO marks VALUES(?,?,?,?) ON CONFLICT(batch,record,key) DO UPDATE SET data=excluded.data',(batch,record,key,json.dumps({**m,'by':by['name'],'at':at},ensure_ascii=False)))
            else: db.execute('DELETE FROM marks WHERE batch=? AND record=? AND key=?',(batch,record,key))
    # ---- Timed trials: how long a person really took ----
    def add_trial(self,t,by):
        with self.change() as db: id='T-'+uuid.uuid4().hex[:8];at=self._event('timed trial',{'trial':id,**t},by);db.execute('INSERT INTO trials VALUES(?,?,?)',(id,at,json.dumps({**t,'by':by['name'],'at':at},ensure_ascii=False)))
    def trials(self):
        with self.lock: return [json.loads(r['data']) for r in self.db.execute('SELECT data FROM trials ORDER BY at DESC')]
    def remember(self,key,value,kind,about,by=None):
        with self.change() as db: db.execute('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,value));self._event(kind,about,by)
    def note(self,key,value):
        """KAVAL's own bookmark, such as how far it has read. Not a step of an officer, so it is not in the history."""
        with self.change() as db: db.execute('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,value))
    def recall(self,key):
        with self.lock: r=self.db.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone()
        return r[0] if r else None
    def delivered(self,ref,expected,to,by):
        """An officer handed the approved paper over. From then on the three-hour clock can run."""
        with self.change() as db:
            r=db.execute('SELECT * FROM papers WHERE ref=?',(ref,)).fetchone()
            if not r: raise KeyError(ref)
            if r['version']!=expected or r['state']!='approved': raise Conflict({'version':r['version']})
            at=self._event(r['kind']+' delivered',{'ref':ref,'batch':r['batch'],'id':r['subject'],'to':to},by)
            d={**json.loads(r['data']),'delivered':{'at':at,'to':to,'by':by['name']}};db.execute('UPDATE papers SET version=version+1,data=? WHERE ref=?',(json.dumps(d,ensure_ascii=False),ref));return self.paper(ref)
    # ---- Websites: every check in short, the officer's answer, and sites that are looked at again ----
    def add_facts(self,f):
        with self.change() as db: db.execute('INSERT OR REPLACE INTO facts VALUES(?,?,?,?)',(f['id'],f['host'],f['at'],json.dumps(f,ensure_ascii=False)))
    def facts(self):
        """{host: [oldest check, ..., newest check]}, at most the last 40 for each site."""
        out={}
        with self.lock:
            for r in self.db.execute('SELECT host,data FROM facts ORDER BY at'): out.setdefault(r['host'],[]).append(json.loads(r['data']))
        return {h:v[-40:] for h,v in out.items()}
    def looked(self,host):
        with self.lock: return self.db.execute('SELECT COUNT(*) FROM captures WHERE host=?',(host,)).fetchone()[0]
    def latest_captures(self,most=300):
        """The newest check of every site."""
        with self.lock: rows=self.db.execute('SELECT c.data FROM captures c JOIN (SELECT host,MAX(at) at FROM captures GROUP BY host) l ON l.host=c.host AND l.at=c.at ORDER BY c.at DESC LIMIT ?',(most,)).fetchall()
        return [json.loads(r['data']) for r in rows]
    def without_facts(self):
        with self.lock: return [json.loads(r['data']) for r in self.db.execute('SELECT data FROM captures WHERE id NOT IN (SELECT capture FROM facts) ORDER BY at')]
    # ---- Patrols ----
    def add_patrol(self,x,by):
        with self.change() as db:
            id='R-'+uuid.uuid4().hex[:10];c=x['counts'];at=self._event('patrol',{'patrol':id,'category':x['label'],'file':x['name'],'read':c['read'],'fits':c['fits'],'targets':c['targets'],'seconds':x['seconds'],'digest':x['digest'],**({'practice':True} if x['practice'] else {}),**({k:x['record'][k] for k in('host','certs','of','from','to')} if x.get('record') else {})},by)
            db.execute('INSERT INTO patrols VALUES(?,?,?,?,?,?,?)',(id,at,x['category'],x['name'],by['name'],json.dumps(c),json.dumps(x,ensure_ascii=False)));return id
    def patrol(self,id):
        with self.lock: r=self.db.execute('SELECT id,at,data FROM patrols WHERE id=?',(id,)).fetchone()
        return {**json.loads(r['data']),'id':r['id'],'at':r['at']} if r else None
    def patrols(self,most=20):
        with self.lock: return [{**{k:r[k] for k in('id','at','category','name')},'by':r['person'],'counts':json.loads(r['counts']),'source':r['source'] or ''} for r in self.db.execute('SELECT id,at,category,name,person,counts,json_extract(data,"$.source") source FROM patrols ORDER BY at DESC,rowid DESC LIMIT ?',(most,))]
    def record_targets(self,most=60):
        """Every target that a search of the public record has found before."""
        with self.lock: rows=self.db.execute('SELECT data FROM patrols WHERE json_extract(data,"$.source")="record" ORDER BY at DESC LIMIT ?',(most,)).fetchall()
        return {t['id'] for r in rows for t in json.loads(r['data'])['targets']}
    def finds(self,ids):
        out={}
        with self.lock:
            for i in range(0,len(ids),400):
                part=ids[i:i+400]
                for r in self.db.execute(f'SELECT id,version,state,data FROM finds WHERE id IN ({",".join("?"*len(part))})',part): out[r['id']]={**json.loads(r['data']),'version':r['version'],'state':r['state']}
        return out
    def say_find(self,id,d,expected,by):
        with self.change() as db:
            old=db.execute('SELECT version FROM finds WHERE id=?',(id,)).fetchone();version=old['version'] if old else 0
            if version!=expected: raise Conflict({'version':version})
            at=self._event('target '+d['state'],{'target':id,'value':d['lead']['value'],'category':d['category'],'patrol':d['patrol'],'reason':d['reason']},by)
            db.execute('INSERT INTO finds VALUES(?,?,?,?) ON CONFLICT(id) DO UPDATE SET version=excluded.version,state=excluded.state,data=excluded.data',(id,version+1,d['state'],json.dumps({**d,'by':by['name'],'at':at},ensure_ascii=False)))
    def mentions(self,values,sites=False):
        """Which complaints, in every set, write one of these values. sites: also when it is part of a longer address."""
        out={v:[] for v in values}
        if not values: return out
        tests={v:re.compile(r'(?<![\w-])'+re.escape(v)+r'(?![\w-])' if sites else r'(?<![\w.-])'+re.escape(v)+r'(?![\w])',re.I) for v in values}
        with self.lock: rows=self.db.execute('SELECT batch,id,data FROM records').fetchall()
        seen=set()
        for r in rows:
            low=r['data'].lower()
            for v,t in tests.items():
                if v.lower() in low and t.search(r['data']) and (v,r['id'],r['data']) not in seen: seen.add((v,r['id'],r['data']));d=json.loads(r['data']);out[v].append({'batch':r['batch'],'id':r['id'],'district':d.get('district',''),'story':d.get('story','')})
        return out
    def reviews(self):
        with self.lock: return {r['host']:{**json.loads(r['data']),'version':r['version']} for r in self.db.execute('SELECT * FROM reviews')}
    def review(self,host,d,expected,about,by):
        with self.change() as db:
            old=db.execute('SELECT version FROM reviews WHERE host=?',(host,)).fetchone();v=old['version'] if old else 0
            if v!=expected: raise Conflict({'version':v})
            at=self._event('website reviewed',{'site':host,**about},by);db.execute('INSERT INTO reviews VALUES(?,?,?) ON CONFLICT(host) DO UPDATE SET version=excluded.version,data=excluded.data',(host,v+1,json.dumps({**d,'by':by['name'],'byId':by['id'],'at':at},ensure_ascii=False)))
    def watches(self):
        with self.lock: return {r['host']:{**json.loads(r['data']),'state':r['state'],'next':r['next']} for r in self.db.execute('SELECT * FROM watches')}
    def watch(self,host,d,next_,by):
        with self.change() as db:
            at=self._event('watch started',{'site':host,'url':d['url'],'every':f'{d["every"]} minute'+('' if d['every']==1 else 's'),'until':d['until']},by);db.execute('INSERT INTO watches VALUES(?,?,?,?) ON CONFLICT(host) DO UPDATE SET state=excluded.state,next=excluded.next,data=excluded.data',(host,'on',next_,json.dumps({**d,'by':by['name'],'byId':by['id'],'at':at,'looks':0,'last':''},ensure_ascii=False)))
    def unwatch(self,host,why,by=None):
        with self.change() as db:
            r=db.execute("SELECT data FROM watches WHERE host=? AND state='on'",(host,)).fetchone()
            if not r: raise KeyError(host)
            self._event('watch stopped',{'site':host,'reason':why},by);db.execute("UPDATE watches SET state='off',data=? WHERE host=?",(json.dumps({**json.loads(r['data']),'why':why},ensure_ascii=False),host))
    def watched(self,host,next_,more):
        with self.change() as db:
            r=db.execute('SELECT data FROM watches WHERE host=?',(host,)).fetchone();d=json.loads(r['data']);db.execute('UPDATE watches SET next=?,data=? WHERE host=?',(next_,json.dumps({**d,'looks':d['looks']+1,'last':now(),**more},ensure_ascii=False),host))
    def add_alert(self,host,changes,capture,before,by=None):
        with self.change() as db:
            id='A-'+uuid.uuid4().hex[:10];at=self._event('website changed',{'alert':id,'site':host,'changes':[c['label']+': '+c['from']+' to '+c['to'] for c in changes][:12],'capture':capture},by)
            db.execute('INSERT INTO alerts VALUES(?,?,?,?,?)',(id,host,at,'',json.dumps({'changes':changes,'capture':capture,'before':before},ensure_ascii=False)));return id
    def alerts(self):
        with self.lock: return [{'id':r['id'],'host':r['host'],'at':r['at'],'seen':r['seen'],**json.loads(r['data'])} for r in self.db.execute('SELECT * FROM alerts ORDER BY at DESC LIMIT 200')]
    def saw_alert(self,id,by):
        with self.change() as db:
            r=db.execute('SELECT host,seen FROM alerts WHERE id=?',(id,)).fetchone()
            if not r: raise KeyError(id)
            if not r['seen']: self._event('alert read',{'alert':id,'site':r['host']},by);db.execute('UPDATE alerts SET seen=? WHERE id=?',(by['name'],id))
    # ---- Agentic investigation chat history, strictly isolated by (batch, scope) ----
    def add_agent_message(self,batch,scope,role,content,meta=None,by=None):
        with self.change() as db:
            at=now()
            cur=db.execute('INSERT INTO agent_messages(batch,scope,person,role,content,meta,at) VALUES(?,?,?,?,?,?,?)',(batch,scope,by['name'] if by else '',role,content,json.dumps(meta or {},ensure_ascii=False),at))
            return {'id':cur.lastrowid,'batch':batch,'scope':scope,'person':by['name'] if by else '','role':role,'content':content,'meta':meta or {},'at':at}
    def agent_messages(self,batch,scope,limit=40):
        with self.lock:
            rows=self.db.execute('SELECT * FROM agent_messages WHERE batch=? AND scope=? ORDER BY id DESC LIMIT ?',(batch,scope,max(1,min(limit,200)))).fetchall()
        return [{**dict(r),'meta':json.loads(r['meta'])} for r in reversed(rows)]
    def clear_agent_messages(self,batch,scope,by):
        with self.change() as db:
            n=db.execute('DELETE FROM agent_messages WHERE batch=? AND scope=?',(batch,scope)).rowcount
            self._event('agent history cleared',{'batch':batch,'scope':scope,'removed':n},by)
            return n
    def captures(self,host=None):
        q,a=('SELECT data FROM captures WHERE host=? ORDER BY at DESC',(host,)) if host else ('SELECT data FROM captures ORDER BY at DESC LIMIT 50',())
        with self.lock: return [json.loads(r['data']) for r in self.db.execute(q,a)]
    # ---- Other sources ----
    def add_source(self,source,name,digest,records,left,warnings,by):
        with self.change() as db:
            old=db.execute('SELECT id FROM source_files WHERE source=? AND digest=?',(source,digest)).fetchone()
            if old: return old['id'],False
            id='S-'+hashlib.sha256((source+digest).encode()).hexdigest()[:10];at=self._event('source file',{'file':name,'source':source,'digest':digest,'records':len(records),'leftOut':left},by)
            db.execute('INSERT INTO source_files VALUES(?,?,?,?,?,?,?,?)',(id,source,name,digest,at,by['name'],left,json.dumps(warnings,ensure_ascii=False)))
            db.executemany('INSERT INTO source_records VALUES(?,?,?)',[(id,i,json.dumps(r,ensure_ascii=False)) for i,r in enumerate(records)]);return id,True
    def source_files(self):
        with self.lock: return [{**dict(r),'warnings':json.loads(r['warnings'])} for r in self.db.execute('SELECT f.*,(SELECT COUNT(*) FROM source_records r WHERE r.file=f.id) records FROM source_files f ORDER BY at DESC')]
    def remove_source(self,id,by):
        with self.change() as db:
            f=db.execute('SELECT * FROM source_files WHERE id=?',(id,)).fetchone()
            if not f: raise KeyError(id)
            self._event('source file removed',{'file':f['name'],'source':f['source'],'digest':f['digest']},by);db.execute('DELETE FROM source_files WHERE id=?',(id,))
    def source_records(self,without=()):
        with self.lock: return [{**json.loads(r['data']),'file':r['file']} for r in self.db.execute('SELECT r.file,r.data,f.source FROM source_records r JOIN source_files f ON f.id=r.file ORDER BY f.at,r.position') if r['source'] not in without]
    # ---- I4C look-ups ----
    def checks(self):
        with self.lock: return [json.loads(r['data']) for r in self.db.execute('SELECT data FROM checks ORDER BY at')]
    def answer_check(self,kind,value,outcome,ref,note,by):
        """First answer: saved and kept back. Second answer, from someone else: compared with the first."""
        with self.change() as db:
            r=db.execute("SELECT data FROM checks WHERE kind=? AND value=? AND state='waiting' ORDER BY at DESC LIMIT 1",(kind,value)).fetchone();c=json.loads(r['data']) if r else None
            if c and c['byId']==by['id']: raise Conflict(c)
            if not c:
                id='I-'+uuid.uuid4().hex[:8].upper();at=self._event('i4c look-up',{'check':id,'kind':kind,'value':value,'answer':'kept back until a second person has looked'},by)
                c={'id':id,'kind':kind,'value':value,'state':'waiting','outcome':outcome,'ref':ref,'note':note,'at':at,'by':by['name'],'byId':by['id']};db.execute('INSERT INTO checks VALUES(?,?,?,?,?,?)',(id,kind,value,'waiting',at,json.dumps(c,ensure_ascii=False)));return c
            state='confirmed' if outcome==c['outcome'] else 'differs'
            at=self._event('i4c second look-up',{'check':c['id'],'kind':kind,'value':value,'first':c['outcome'],'second':outcome,'result':state},by)
            c={**c,'state':state,'second':{'outcome':outcome,'ref':ref,'note':note,'by':by['name'],'byId':by['id'],'at':at}};db.execute('UPDATE checks SET state=?,data=? WHERE id=?',(state,json.dumps(c,ensure_ascii=False),c['id']));return c
    # ---- Settled disagreements ----
    def settled(self,batch):
        with self.lock: return {r['id']:json.loads(r['data']) for r in self.db.execute('SELECT id,data FROM settled WHERE batch=?',(batch,))}
    def settle(self,batch,id,basis,trust,reason,about,by):
        with self.change() as db:
            at=self._event('disagreement settled' if trust else 'disagreement reopened',{'batch':batch,'about':about,'rule':id,'trust':trust,'reason':reason},by)
            if trust: db.execute('INSERT INTO settled VALUES(?,?,?) ON CONFLICT(batch,id) DO UPDATE SET data=excluded.data',(batch,id,json.dumps({'basis':basis,'trust':trust,'reason':reason,'by':by['name'],'at':at},ensure_ascii=False)))
            else: db.execute('DELETE FROM settled WHERE batch=? AND id=?',(batch,id))
    # ---- Papers: notices and packages ----
    def _paper(self,r): return {**dict(r),'data':json.loads(r['data'])}
    def add_paper(self,ref,kind,batch,subject,data,by):
        with self.change() as db:
            at=self._event(kind+' sent for approval',{'ref':ref,'batch':batch,'id':subject,'state':'waiting for approval','approver':data['approver']},by)
            db.execute('INSERT INTO papers VALUES(?,?,?,?,?,?,?,?,?,?)',(ref,kind,'waiting',1,batch,subject,at,'','',json.dumps(data,ensure_ascii=False)));return self.paper(ref)
    def paper(self,ref):
        with self.lock: r=self.db.execute('SELECT * FROM papers WHERE ref=?',(ref,)).fetchone()
        return r and self._paper(r)
    def paper_by_file(self,sha):
        with self.lock: r=self.db.execute("SELECT * FROM papers WHERE file_sha=? AND file_sha!=''",(sha,)).fetchone()
        return r and self._paper(r)
    def papers(self):
        with self.lock: return [self._paper(r) for r in self.db.execute('SELECT * FROM papers ORDER BY at DESC LIMIT 200')]
    def decide_paper(self,ref,expected,state,data,by,code='',sha='',note=''):
        with self.change() as db:
            r=db.execute('SELECT * FROM papers WHERE ref=?',(ref,)).fetchone()
            if not r: raise KeyError(ref)
            if r['version']!=expected or r['state']!='waiting': raise Conflict({'version':r['version']})
            self._event(f'{r["kind"]} {state}',{'ref':ref,'batch':r['batch'],'id':r['subject'],'state':state,'reason':note,**({'code':code,'fingerprint':data['fingerprint'],'file':sha} if code else {})},by)
            db.execute('UPDATE papers SET state=?,version=version+1,code=?,file_sha=?,data=? WHERE ref=?',(state,code,sha,json.dumps(data,ensure_ascii=False),ref));return self.paper(ref)
    def setting(self,key,value=None,by=None,about=None):
        if value is not None:
            with self.change() as db: db.execute('INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value',(key,value));self._event('connection switched',about or {},by)
        with self.lock: r=self.db.execute('SELECT value FROM settings WHERE key=?',(key,)).fetchone()
        return r[0] if r else None
    def secret(self,make):
        with self.change() as db:
            db.execute('INSERT OR IGNORE INTO settings VALUES(?,?)',('notice-key',make()));return db.execute("SELECT value FROM settings WHERE key='notice-key'").fetchone()[0]
    def last_hash(self):
        with self.lock: r=self.db.execute('SELECT hash FROM events ORDER BY n DESC LIMIT 1').fetchone()
        return r['hash'] if r else '0'*64
    def events(self,batch=None,id=None,limit=200):
        with self.lock: rows=[dict(r) for r in self.db.execute('SELECT * FROM events ORDER BY n DESC')]
        out=[{**r,'data':json.loads(r['data'])} for r in rows]
        if id: out=[e for e in out if e['data'].get('batch')==batch and e['data'].get('id')==id]
        return out[:limit]
    def check_history(self):
        previous='0'*64;n=0
        with self.lock: rows=list(self.db.execute('SELECT * FROM events ORDER BY n'))
        for r in rows:
            if r['previous']!=previous or _hash(previous,r['at'],r['kind'],r['data'])!=r['hash']: return {'ok':False,'checked':n,'brokenAt':r['n']}
            previous=r['hash'];n+=1
        return {'ok':True,'checked':n,'last':previous}
