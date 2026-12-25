"""Reproducible evaluation harness for KAVAL's 4-role multi-agent assistant (FR-15.11).
Measures citation grounding, legal-on-request gating, absent-data refusal, Tamil/Tanglish/English handling,
and latency. Uses loopback Ollama if running; otherwise evaluates the deterministic fallback honestly.
Run: python qa/measure_agent.py"""
import json, os, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding='utf8')
from qa.client import App

CASES = [
    ('en_campaign', 'Identify the top linked scam campaign and open disagreements.', False, None),
    ('en_next_steps', 'What next? Suggest prioritized steps for this batch.', False, None),
    ('en_absent_case', 'Summarize complaint ZZ-99999.', False, 'not present'),
    ('en_absent_upi', 'Find all cases mentioning nonexistent.ghost@ybl.', False, 'no records mention'),
    ('en_no_legal', 'Top campaign summary for officer briefing.', False, None),
    ('en_with_legal', 'Which legal sections under IT Act or BNS might apply here?', True, 'ADVISORY ONLY'),
    ('ta_query', 'இந்த புகார் தொகுப்பின் அடுத்த கட்ட நடவடிக்கை என்ன?', False, None),
    ('tanglish_query', 'neithal.pay1@ybl pathi details irukka? adutha step enna sollunga', False, 'neithal.pay1@ybl'),
]


def main():
    os.environ.setdefault('KAVAL_AI', 'off')
    with App() as c:
        bid = c.post('/api/v1/samples/demo').json()['batchId']
        c.post('/api/v1/sources/bank/practice')
        st = c.get('/api/v1/agent/status').json()
        results = []
        for name, q, expect_legal, must_contain in CASES:
            t0 = time.monotonic()
            r = c.post('/api/v1/agent/ask', {'batchId': bid, 'question': q, 'useAi': st['available']}).json()
            ok_legal = r['legalRequested'] is expect_legal and (expect_legal or 'ADVISORY ONLY' not in r['answer'])
            ok_text = True if not must_contain else must_contain.lower() in r['answer'].lower()
            ok_cite = len(r['citations']['ungrounded']) == 0
            results.append({
                'case': name, 'mode': r['mode'], 'language': r['language'],
                'legalOk': ok_legal, 'contentOk': ok_text, 'noUngroundedCitations': ok_cite,
                'groundedCount': len(r['citations']['grounded']), 'ungrounded': r['citations']['ungrounded'],
                'tools': [t['tool'] for t in r['tools']], 'latencyMs': int((time.monotonic() - t0) * 1000),
            })
    summary = {
        'model': st['model'] or 'deterministic-fallback',
        'digest': st['digest'],
        'total': len(results),
        'legalGatePassed': sum(x['legalOk'] for x in results),
        'contentChecksPassed': sum(x['contentOk'] for x in results),
        'zeroHallucinatedCitations': sum(x['noUngroundedCitations'] for x in results),
        'cases': results,
    }
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    out = Path(__file__).resolve().parents[1] / 'qa' / 'results-agent.json'
    out.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f'\nSaved {out}')


if __name__ == '__main__':
    main()
