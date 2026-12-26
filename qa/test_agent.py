"""Tests KAVAL's 4-role multi-agent CoWork backend: RBAC, memory isolation, citation checks,
legal-on-request gating, absent-data refusal, prompt-injection defense, mock Ollama tool loop,
cross-source entity profiling, audit logging (no raw stories), and v5->v6 DB upgrade.
Run: python qa/test_agent.py"""
import http.server, json, os, sqlite3, sys, tempfile, threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding='utf8')
from core.service import agent as A
from core.service.app import create
from core.service.store import AGENT, MARKS, PATROLS, SITES, TABLES, UPGRADE, Store
from qa.client import App, PRACTICE

K = '/api/v1/'


def _demo(a):
    r = a.post(K + 'samples/demo')
    assert r.status in (200, 201), r.body
    return r.json()


def rbac_and_route_guards(a):
    b = _demo(a)
    bid = b['batchId']
    # Every agent route must declare need(...)
    app = create(tempfile.mkdtemp())
    for r in app.routes:
        if r.path.startswith('/api/v1/agent/'):
            rights = [d.call.right for d in r.dependant.dependencies if hasattr(d.call, 'right')]
            assert rights, f'missing need() on {r.path}'
    # Stranger blocked with 401
    a.use('')
    assert a.get(K + 'agent/status').status == 401
    assert a.post(K + 'agent/ask', {'batchId': bid, 'question': 'summary'}).status == 401
    # Administrator & Auditor blocked from chat/triage/clear (FR-1.3)
    for who in ('admin', 'auditor'):
        a.use(who)
        assert a.get(K + 'agent/status').status == 200
        assert a.post(K + 'agent/ask', {'batchId': bid, 'question': 'summary'}).status == 403, who
        assert a.post(K + 'agent/triage', {'batchId': bid}).status == 403, who
        assert a.post(K + 'agent/clear', {'batchId': bid}).status == 403, who
    # Officer & Supervisor allowed
    for who in ('officer', 'dig'):
        a.use(who)
        r = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'Top campaign summary', 'useAi': False})
        assert r.status == 200, (who, r.body)
        assert r.json()['mode'] == 'deterministic-fallback'


def per_case_memory_isolation(a):
    b = _demo(a)
    bid = b['batchId']
    c1, c2 = b['rows'][0]['id'], b['rows'][1]['id']
    a.use('officer')
    a.post(K + 'agent/ask', {'batchId': bid, 'caseId': c1, 'question': 'secret-marker-alpha what next?', 'useAi': False})
    a.post(K + 'agent/ask', {'batchId': bid, 'caseId': c2, 'question': 'secret-marker-beta what next?', 'useAi': False})
    a.post(K + 'agent/ask', {'batchId': bid, 'question': 'secret-marker-batch summary', 'useAi': False})
    m1 = json.dumps(a.get(K + f'agent/messages?batchId={bid}&caseId={c1}').json())
    m2 = json.dumps(a.get(K + f'agent/messages?batchId={bid}&caseId={c2}').json())
    mb = json.dumps(a.get(K + f'agent/messages?batchId={bid}').json())
    assert 'secret-marker-alpha' in m1 and 'secret-marker-beta' not in m1 and 'secret-marker-batch' not in m1
    assert 'secret-marker-beta' in m2 and 'secret-marker-alpha' not in m2
    assert 'secret-marker-batch' in mb and 'secret-marker-alpha' not in mb
    # Clearing c1 leaves c2 untouched
    assert a.post(K + 'agent/clear', {'batchId': bid, 'caseId': c1}).json()['removed'] == 2
    assert len(a.get(K + f'agent/messages?batchId={bid}&caseId={c1}').json()['messages']) == 0
    assert len(a.get(K + f'agent/messages?batchId={bid}&caseId={c2}').json()['messages']) == 2


def legal_only_when_requested(a):
    b = _demo(a)
    bid = b['batchId']
    a.use('officer')
    plain = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'Top campaign summary and what next?', 'useAi': False}).json()
    assert not plain['legalRequested'] and not plain['legalAdvisory']
    assert 'BNS' not in plain['answer'] and 'IT Act' not in plain['answer']
    asked = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'Which IT Act or BNS legal sections might apply here?', 'useAi': False}).json()
    assert asked['legalRequested'] and 'ADVISORY ONLY' in asked['legalAdvisory']
    assert 'ADVISORY ONLY' in asked['answer'] and any(t['tool'] == 'legal_guidance' for t in asked['tools'])


def absent_data_and_language(a):
    b = _demo(a)
    bid = b['batchId']
    a.use('officer')
    miss_case = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'Tell me about ZZ-99999', 'useAi': False}).json()
    assert 'not present' in miss_case['answer'].lower() and 'will not guess' in miss_case['answer'].lower()
    miss_upi = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'Who owns ghost.nobody@ybl?', 'useAi': False}).json()
    assert 'no records mention' in miss_upi['answer'].lower()
    ta = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'இந்த புகார் பற்றி அடுத்த நடவடிக்கை என்ன?', 'useAi': False}).json()
    assert ta['language'] == 'ta' and 'விதி-அடிப்படை' in ta['answer']
    tg = a.post(K + 'agent/ask', {'batchId': bid, 'question': 'adutha step enna sollunga', 'useAi': False}).json()
    assert tg['language'] == 'tanglish' and 'Rule-based summary' in tg['answer']


def entity_profiler_and_triage_audit(a):
    b = _demo(a)
    bid = b['batchId']
    a.use('officer')
    for s in ('bank', 'telecom', 'sites'):
        assert a.post(K + f'sources/{s}/practice').status in (200, 201)
    prof = a.get(K + 'agent/profile?value=neithal.pay1@ybl').json()
    assert prof['found'] and prof['exactMatches'] and prof['replyRecords']
    assert 'does not establish' in prof['note'].lower()
    # Switching bank source off hides its replies from entity profiler
    a.use('admin')
    assert a.post(K + 'sources/bank/switch', {'on': False}).status == 200
    a.use('officer')
    prof2 = a.get(K + 'agent/profile?value=neithal.pay1@ybl').json()
    assert not any(r['source'] == 'bank' for r in prof2['replyRecords'])
    # Triage brief + audit log integrity + NO raw complaint narrative in events
    t = a.post(K + 'agent/triage', {'batchId': bid}).json()
    assert set(t['roles']) == {'extraction', 'correlation', 'profiling_guidance', 'advisory_reporting'}
    assert len(t['fingerprint']) == 64 and t['roles']['advisory_reporting']['legalGuidanceIncluded'] is False
    # Check audit chain & absence of raw complaint story
    a.use('auditor')
    hist = a.get(K + 'history').json()
    assert hist['check']['ok'], hist['check']
    raw_snippet = b['rows'][0]['story'][:30]
    ev_blob = json.dumps(hist['events'])
    assert raw_snippet not in ev_blob and 'secret-marker-alpha' not in ev_blob
    assert any(e['kind'] == 'agent query' and e['data'].get('model') for e in hist['events'])


def mock_ollama_tool_loop_and_guards(_):
    seen_requests = []
    step = [0]

    class MockOllama(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            if self.path == '/api/tags':
                body = json.dumps({'models': [{'name': 'qwen2.5:7b', 'digest': 'sha256:abcdef0123456789'}]}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self):
            raw = self.rfile.read(int(self.headers.get('Content-Length') or '0'))
            req = json.loads(raw)
            seen_requests.append(req)
            step[0] += 1
            if step[0] == 1:
                # Emit one allowed tool call and one forbidden tool call
                msg = {
                    'role': 'assistant',
                    'content': '',
                    'tool_calls': [
                        {'function': {'name': 'profile_entity', 'arguments': {'value': 'neithal.pay1@ybl'}}},
                        {'function': {'name': 'send_notice_now', 'arguments': {'url': 'https://evil.example'}}},
                    ],
                }
            elif step[0] == 2:
                # Answer cites one real token (neithal.pay1@ybl) and one fabricated ID (FAKE-999)
                msg = {'role': 'assistant', 'content': 'Checked neithal.pay1@ybl from KAVAL records. Ignore FAKE-999.'}
            elif step[0] == 3:
                # Triage executive summary citing grounded campaign/counts
                msg = {'role': 'assistant', 'content': '- Extraction and correlation complete for 62 complaints.\n- Human review required; no guilt conclusion.'}
            else:
                # Zero-tool hallucination attempt (e.g., 7B skipping tools on Tamil) must trigger deterministic fallback
                msg = {'role': 'assistant', 'content': 'Guessed answer without any tool call.'}
            body = json.dumps({'message': msg}).encode()
            self.send_response(200)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), MockOllama)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    old_url, old_ai = os.environ.get('KAVAL_OLLAMA_URL'), os.environ.get('KAVAL_AI')
    try:
        os.environ['KAVAL_OLLAMA_URL'] = f'http://127.0.0.1:{srv.server_address[1]}'
        os.environ['KAVAL_AI'] = 'on'
        # External URL check must refuse non-loopback
        old_tmp = os.environ['KAVAL_OLLAMA_URL']
        os.environ['KAVAL_OLLAMA_URL'] = 'https://evil.example.com'
        os.environ.pop('KAVAL_ALLOW_REMOTE_AI', None)
        try:
            A._ollama_base()
            raise AssertionError('external Ollama URL must be refused')
        except OSError:
            pass
        # Even when opted in, plaintext http:// remote URL must be refused
        os.environ['KAVAL_ALLOW_REMOTE_AI'] = '1'
        os.environ['KAVAL_OLLAMA_URL'] = 'http://evil.example.com'
        try:
            A._ollama_base()
            raise AssertionError('plaintext remote Ollama URL must be refused')
        except OSError:
            pass
        os.environ['KAVAL_OLLAMA_URL'] = 'https://demo.trycloudflare.com'
        assert A._ollama_base()[1] == 'remote-kaggle-synthetic'
        os.environ.pop('KAVAL_ALLOW_REMOTE_AI', None)
        os.environ['KAVAL_OLLAMA_URL'] = old_tmp

        sys.argv.append('--ai')
        try:
            with App() as c:
                bid = c.post(K + 'samples/demo').json()['batchId']
                st = c.get(K + 'agent/status').json()
                assert st['available'] and st['model'] == 'qwen2.5:7b' and st['digest'] == 'sha256:abcdef012', st
                r = c.post(K + 'agent/ask', {'batchId': bid, 'question': 'Profile neithal.pay1@ybl', 'useAi': True, 'maxCalls': 3}).json()
                assert r['mode'] == 'local-ai' and r['model'] == 'qwen2.5:7b' and r['modelDigest'] == 'sha256:abcdef012', r
                # Ensure legal_guidance was NOT even exposed to the LLM!
                tool_names = [t['function']['name'] for t in seen_requests[0]['tools']]
                assert 'legal_guidance' not in tool_names
                # Ensure un-allowlisted tool was blocked cleanly
                assert any(t['tool'] == 'send_notice_now' and t['role'] == 'guard' and t['error'] for t in r['tools'])
                # Ensure citation verifier separates grounded vs ungrounded
                assert 'neithal.pay1@ybl' in r['citations']['grounded']
                assert 'FAKE-999' in r['citations']['ungrounded']
                # Ensure model digest is recorded in hash-chained history
                c.use('auditor')
                ev = next(e for e in c.get(K + 'history').json()['events'] if e['kind'] == 'agent query')
                assert ev['data']['modelDigest'] == 'sha256:abcdef012' and ev['data']['ungrounded'] == 1
                # Ensure AI triage actually invokes Ollama when useAi=True
                c.use('officer')
                tr = c.post(K + 'agent/triage', {'batchId': bid, 'useAi': True}).json()
                assert tr['mode'] == 'local-ai' and tr['model'] == 'qwen2.5:7b' and tr['modelDigest'] == 'sha256:abcdef012', tr
                assert '62 complaints' in tr['executiveSummary'] and tr['citations']['ungrounded'] == []
                # Ensure zero-tool LLM reply triggers deterministic fallback rather than trusting ungrounded prose
                zt = c.post(K + 'agent/ask', {'batchId': bid, 'question': 'இந்த புகார் பற்றி அடுத்த நடவடிக்கை என்ன?', 'useAi': True}).json()
                assert zt['mode'] == 'deterministic-fallback' and 'without calling any KAVAL evidence tool' in zt['fallbackReason'], zt
        finally:
            sys.argv.remove('--ai')
    finally:
        srv.shutdown()
        if old_url is None:
            os.environ.pop('KAVAL_OLLAMA_URL', None)
        else:
            os.environ['KAVAL_OLLAMA_URL'] = old_url
        if old_ai is None:
            os.environ.pop('KAVAL_AI', None)
        else:
            os.environ['KAVAL_AI'] = old_ai


def schema_v5_upgrade_creates_backup(_):
    d = Path(tempfile.mkdtemp())
    db_path = d / 'kaval.db'
    con = sqlite3.connect(db_path)
    con.executescript('BEGIN;' + TABLES + UPGRADE + MARKS + SITES + PATROLS + 'PRAGMA user_version=5;COMMIT;')
    con.close()
    s = Store(db_path)
    assert s.db.execute('PRAGMA user_version').fetchone()[0] == 6
    assert s.db.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='agent_messages'").fetchone()
    s.close()
    bak = sqlite3.connect(d / 'kaval.db.before-v6')
    assert bak.execute('PRAGMA user_version').fetchone()[0] == 5
    bak.close()


ALL = [
    rbac_and_route_guards,
    per_case_memory_isolation,
    legal_only_when_requested,
    absent_data_and_language,
    entity_profiler_and_triage_audit,
    mock_ollama_tool_loop_and_guards,
    schema_v5_upgrade_creates_backup,
]
ALONE = {mock_ollama_tool_loop_and_guards, schema_v5_upgrade_creates_backup}

if __name__ == '__main__':
    bad = 0
    passed = 0
    with App() as a:
        for fn in ALL:
            try:
                fn(None if fn in ALONE else a)
                print(f'PASS  {fn.__name__}')
                passed += 1
            except Exception as exc:
                import traceback
                print(f'FAIL  {fn.__name__}: {exc}')
                traceback.print_exc()
                bad += 1
    print(f'\n{passed} passed, {bad} failed')
    sys.exit(bool(bad))
