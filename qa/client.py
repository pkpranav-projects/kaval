"""Starts the real app on a spare port with an empty data folder, and talks to it the way a browser does."""
import json,os,random,shutil,socket,subprocess,sys,tempfile,time,urllib.error,urllib.request,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from core.service.__main__ import busy
PRACTICE=json.loads((ROOT/'core/practice-people.json').read_text(encoding='utf8'))['password']
def go_to(pg,n):
    """Goes to a page the way a person does: the word at the top, then the page's own name."""
    link=f'#rail a[href="#{n}"]'
    if not (pg.locator(link).count() and pg.is_visible(link)): pg.click(f'#rail .set[data-set="{n}"] .head' if not pg.locator(link).count() else f'#rail .set:has(a[href="#{n}"]) .head')
    if pg.locator(link).count(): pg.click(link)
class Reply:
    def __init__(self,status,body,headers): self.status,self.body,self.headers=status,body,headers
    def json(self): return json.loads(self.body)
def spare():
    """A free port below the ones Windows hands out for outgoing calls. Several test groups run at once, and one of them could take such a port first."""
    while True:
        port=random.SystemRandom().randrange(20000,45000)
        with socket.socket() as s:
            try: s.bind(('127.0.0.1',port));return port
            except OSError: pass
class App:
    def __init__(self,data=None,people=True,run=('-m','core.service')):
        self.run=run
        self.data=Path(data or tempfile.mkdtemp(prefix='kaval-test-'))
        self.port=spare()
        self.url=f'http://127.0.0.1:{self.port}';self.cookies={};self.now='';self.start()
        if people: self.request('POST','/api/v1/setup',b'{"mode":"practice"}',{'Content-Type':'application/json'});self.use('officer')
    def use(self,name,password=PRACTICE):
        """Signs in once and then acts as that person. use('') acts as a stranger."""
        self.now=name
        if name and name not in self.cookies:
            r=self.request('POST','/api/v1/session',json.dumps({'username':name,'password':password}).encode(),{'Content-Type':'application/json','Cookie':''});assert r.status==200,r.body
            self.cookies[name]=r.headers['Set-Cookie'].split(';')[0]
        return self
    def id(self,name):
        before=self.now;self.use(name);i=self.get('/api/v1/session').json()['user']['id'];self.use(before);return i
    def start(self):
        self.log=open(self.data/'server.log','ab')
        self.p=subprocess.Popen([sys.executable,*self.run,'--no-browser'],cwd=ROOT,env={**os.environ,'KAVAL_PORT':str(self.port),'KAVAL_DATA':str(self.data),'PYTHONIOENCODING':'utf8',**({} if '--ai' in sys.argv else {'KAVAL_AI':'off'})},stdout=self.log,stderr=self.log)
        for _ in range(400):
            try:
                with socket.create_connection(('127.0.0.1',self.port),timeout=.2): pass
                self.get('/api/v1/health');return
            except OSError:
                if self.p.poll() is not None: break
                time.sleep(.05)
        raise RuntimeError('The app did not start:\n'+(self.data/'server.log').read_text(encoding='utf8')[-2000:])
    def stop(self):
        # python.exe in a virtual environment starts a second process. Wait until that one has let go of the data too.
        self.p.terminate()
        try: self.p.wait(5)
        except subprocess.TimeoutExpired: self.p.kill();self.p.wait(5)
        self.log.close();f=self.data/'kaval.db'
        if os.name!='nt': return  # On Linux, TIME_WAIT makes bind() look busy briefly after the process has already exited.
        for _ in range(100):
            up=busy(self.port)
            try:
                if not up and f.exists(): f.rename(f.with_suffix('.moved'));f.with_suffix('.moved').rename(f)
                if not up: return
            except PermissionError: pass
            time.sleep(.1)
        raise RuntimeError('The app did not stop.')
    def __enter__(self): return self
    def __exit__(self,*_): self.stop()
    def request(self,method,path,body=None,headers=None):
        r=urllib.request.Request(self.url+path,body,{'Cookie':self.cookies.get(self.now,''),**(headers or {})},method=method)
        try:
            with urllib.request.urlopen(r,timeout=90) as f: return Reply(f.status,f.read(),f.headers)
        except urllib.error.HTTPError as x: return Reply(x.code,x.read(),x.headers)
    def get(self,path,**h): return self.request('GET',path,headers=h)
    def post(self,path,data=None,**h): return self.request('POST',path,json.dumps(data or {}).encode(),{'Content-Type':'application/json',**h})
    def upload(self,path,name,data,**fields):
        b=uuid.uuid4().hex;out=b''
        for k,v in fields.items(): out+=f'--{b}\r\nContent-Disposition: form-data; name="{k}"\r\n\r\n{v}\r\n'.encode()
        out+=f'--{b}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\nContent-Type: application/octet-stream\r\n\r\n'.encode()+data+f'\r\n--{b}--\r\n'.encode()
        return self.request('POST',path,out,{'Content-Type':'multipart/form-data; boundary='+b})
