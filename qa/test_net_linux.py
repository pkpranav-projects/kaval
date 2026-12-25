"""Tests cross-platform POSIX DNS helpers and RDAP SSRF guard in core/service/net.py.
Run: python qa/test_net_linux.py"""
import socket, struct, sys, threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.stdout.reconfigure(encoding='utf8')
from core.service import net


def _build_dns_reply(query, rcode, answers):
    txid = struct.unpack('!H', query[:2])[0]
    q_end = query.index(b'\x00', 12) + 5
    question = query[12:q_end]
    flags = 0x8180 | rcode
    header = struct.pack('!HHHHHH', txid, flags, 1, len(answers), 0, 0)
    return header + question + b''.join(answers)


def _rr(qname_ptr, rtype, rdata):
    return qname_ptr + struct.pack('!HHIH', rtype, 1, 60, len(rdata)) + rdata


def test_encode_decode_and_loop_guard():
    enc = net._dns_encode_name('example.com')
    assert enc == b'\x07example\x03com\x00'
    name, end = net._dns_decode_name(enc, 0)
    assert name == 'example.com' and end == len(enc)
    # Self-referencing compression pointer must terminate cleanly (no infinite loop)
    evil = b'\xc0\x00'
    assert net._dns_decode_name(evil, 0)[0] == ''


def test_posix_dns_ns_mx_txt_nxdomain():
    state = {'mode': 'NS'}

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('127.0.0.1', 0))
    port = sock.getsockname()[1]

    # Wait: _dns_posix uses port 53, so test _dns_parse_response directly with realistic RFC 1035 packets
    # plus compression pointers!
    sock.close()
    qname = net._dns_encode_name('demo.example')
    q = struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + qname + struct.pack('!HH', net.KIND['NS'], 1)

    # NS with compression pointer to offset 12
    ns1 = net._dns_encode_name('ns2.demo.example')
    ns2 = b'\x03ns1\xc0\x0c'  # ns1.demo.example
    pkt_ns = _build_dns_reply(q, 0, [_rr(b'\xc0\x0c', 2, ns1), _rr(b'\xc0\x0c', 2, ns2)])
    assert net._dns_parse_response(pkt_ns, 0x1234, 'NS') == ['ns1.demo.example', 'ns2.demo.example']

    # MX sorted by preference
    mx1 = struct.pack('!H', 20) + net._dns_encode_name('backup.demo.example')
    mx2 = struct.pack('!H', 10) + net._dns_encode_name('primary.demo.example')
    pkt_mx = _build_dns_reply(q, 0, [_rr(b'\xc0\x0c', 15, mx1), _rr(b'\xc0\x0c', 15, mx2)])
    assert net._dns_parse_response(pkt_mx, 0x1234, 'MX') == ['primary.demo.example', 'backup.demo.example']

    # TXT multi-chunk
    txt_rdata = b'\x05v=spf' + b'\x02 1'
    pkt_txt = _build_dns_reply(q, 0, [_rr(b'\xc0\x0c', 16, txt_rdata)])
    assert net._dns_parse_response(pkt_txt, 0x1234, 'TXT') == ['v=spf 1']

    # NXDOMAIN -> empty list (not None)
    pkt_nx = _build_dns_reply(q, 3, [])
    assert net._dns_parse_response(pkt_nx, 0x1234, 'NS') == []

    # Mismatched txid -> None
    assert net._dns_parse_response(pkt_ns, 0x9999, 'NS') is None


def test_rdap_bootstrap_rejects_http_and_private():
    net._book.update(at=9e12, map={
        'httpbad': 'http://rdap.example/v1/',
        'privbad': 'https://127.0.0.1/rdap/',
    })
    try:
        assert net._registry('httpbad') == ''
        assert net._registry('privbad') == ''
    finally:
        net._book.update(at=0, map={})


if __name__ == '__main__':
    for fn in (test_encode_decode_and_loop_guard, test_posix_dns_ns_mx_txt_nxdomain, test_rdap_bootstrap_rejects_http_and_private):
        fn()
        print(f'PASS  {fn.__name__}')
    print('\n3 passed, 0 failed')
