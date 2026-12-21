#!/usr/bin/env python3
"""Packet probes inside the isolated Egress acceptance namespaces."""
import json
import socket
import struct
import sys
import time

OUTSIDE = '203.0.113.11'
PUBLIC = '198.18.0.1'
GUEST = '10.7.0.2'
GRE = bytes.fromhex('0000655801020304')


def checksum(data):
    if len(data) % 2:
        data = data + b'\0'
    n = sum(struct.unpack('!%dH' % (len(data)//2), data))
    while n > 65535:
        n = (n & 65535) + (n >> 16)
    return n ^ 65535


def ipv4(src, dst, proto, size, frag=0, ident=42):
    header = bytearray(struct.pack('!BBHHHBBH4s4s', 0x45, 0, size+20, ident, frag, 64,
                                   proto, 0, socket.inet_aton(src), socket.inet_aton(dst)))
    struct.pack_into('!H', header, 10, checksum(header))
    return header


def error(kind, quote):
    data = bytearray(struct.pack('!BBHI', kind, 4 if kind == 3 else 0, 0,
                                 1200 if kind == 3 else 0)) + quote
    struct.pack_into('!H', data, 2, checksum(data))
    return data


def long_echo(identifier):
    # Non-zero data on both sides of the VPP buffer boundaries, odd tail.
    data = bytearray(struct.pack('!BBHHH', 8, 0, 0, identifier, 2))
    data += bytes(range(251)) * 17
    struct.pack_into('!H', data, 2, checksum(data))
    return data


def quote_echo():
    # Quote only the first 28 bytes of the actual translated IPv4 request.
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((OUTSIDE, 0))
    s.settimeout(2)
    print('ready', flush=True)
    b = s.recv(2048)
    assert len(b) == 1400 and b[20:22] == bytes([8, 0])
    assert b[12:20] == socket.inet_aton(PUBLIC) + socket.inet_aton(OUTSIDE)
    assert checksum(b[20:]) == 0
    for kind in (11, 3):
        s.sendto(error(kind, b[:28]), (PUBLIC, 0))
    external = int.from_bytes(b[24:26], 'big')
    # Quote a longer Echo on the same translated flow. The backend's
    # 1500-byte link fragments this error before shared reassembly.
    body = long_echo(external)
    s.setsockopt(socket.IPPROTO_IP, 10, 0)  # IP_PMTUDISC_DONT
    s.sendto(error(11, ipv4(PUBLIC, OUTSIDE, 1, len(body)) + body), (PUBLIC, 0))
    print(external)


def request_echo(identifier):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(2)
    s.setsockopt(socket.IPPROTO_IP, 10, 3)
    echo = bytearray(struct.pack('!BBHHH', 8, 0, 0, int(identifier), 1)) + bytes(1372)
    struct.pack_into('!H', echo, 2, checksum(echo))
    s.sendto(echo, (OUTSIDE, 0))
    long_body = long_echo(int(identifier))
    pending = {(3, 56), (11, 56), (11, 48 + len(long_body))}
    while pending:
        b = s.recv(65535)
        key = (b[20], len(b))
        if key not in pending:
            continue
        pending.remove(key)
        assert b[21] == (4 if b[20] == 3 else 0)
        assert int.from_bytes(b[24:28], 'big') == (1200 if b[20] == 3 else 0)
        assert b[12:20] == socket.inet_aton(OUTSIDE) + socket.inet_aton(GUEST)
        assert b[40:48] == socket.inet_aton(GUEST) + socket.inet_aton(OUTSIDE)
        expected = echo if len(b) == 56 else long_body
        assert b[37] == 1 and int.from_bytes(b[30:32], 'big') == 20 + len(expected)
        assert checksum(b[:20]) == checksum(b[28:48]) == checksum(b[20:]) == 0
        assert b[48:] == expected[:len(b)-48] and checksum(expected) == 0
    print('ok')


def quote_gre(kind):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.bind((OUTSIDE, 0))
    s.sendto(error(int(kind), ipv4(PUBLIC, OUTSIDE, 47, 68, 0x4000) + GRE), (PUBLIC, 0))


def receive_gre(kind):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    s.settimeout(1.5)
    print('ready', flush=True)
    b = s.recv(2048)
    assert b[20] == int(kind) and b[37] == 47 and b[48:56] == GRE, b.hex()
    assert b[12:20] == socket.inet_aton(OUTSIDE) + socket.inet_aton(GUEST)
    assert b[40:48] == socket.inet_aton(GUEST) + socket.inet_aton(OUTSIDE)
    assert checksum(b[:20]) == checksum(b[20:]) == checksum(b[28:48]) == 0
    print('ok')


def capture_mac(dev, src, dst):
    # The isolated router veth receives the actual forwarded Ethernet frame.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x800))
    s.bind((dev, 0))
    s.settimeout(2)
    print('ready', flush=True)
    while True:
        b = s.recv(65535)
        if b[23] == 17 and b[26:34] == socket.inet_aton(src) + socket.inet_aton(dst):
            print(b[:6].hex(':'))
            return


def capture(dev):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    s.bind((dev, 0))
    s.settimeout(1.5)
    print('ready', flush=True)
    while True:
        ip = s.recv(65535)
        if ip[9] == 17 and ip[12:20] == socket.inet_aton(PUBLIC)+socket.inet_aton('198.18.1.2'):
            print(ip.hex())
            return


def replay(packet, target):
    ip = bytearray.fromhex(packet)
    ip[16:20] = socket.inet_aton(target)
    struct.pack_into('!H', ip, 26, 0)  # optional outer IPv4 UDP checksum
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(ip, (target, 0))  # Linux recomputes the IPv4 checksum


def delivered():
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_UDP)
    print('ready', flush=True)
    end = time.monotonic()+0.6
    while time.monotonic() < end:
        s.settimeout(end-time.monotonic())
        try:
            ip = s.recv(65535)
        except TimeoutError:
            break
        if ip[12:16] == socket.inet_aton(OUTSIDE) and b'address-probe' in ip:
            print('yes')
            return
    print('no')


ROUTER = '198.18.0.2'


def split(port, ident, direction):
    src, dst = (PUBLIC, ROUTER) if direction == 'out' else (ROUTER, PUBLIC)
    ports = (int(port), 19000) if direction == 'out' else (19000, int(port))
    udp = struct.pack('!HHHH', *ports, 48, 0) + b'f'*40
    return [ipv4(src, dst, 17, len(data), frag, int(ident)) + data
            for frag, data in [(0x2000, udp[:24]), (3, udp[24:])]]


def inject(dev, mac, port, ident, mode):
    # Use only the private Pool veth of the current isolated fixture.
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((dev, 0))
    eth = bytes.fromhex(mac.replace(':', '')) + s.getsockname()[4] + bytes.fromhex('0800')
    if mode in ('first', 'tail', 'both'):
        first, tail = split(port, ident, 'out')
        for ip in {'first': [first], 'tail': [tail], 'both': [first, tail]}[mode]:
            s.send(eth + ip)
        return
    # Change one field at a time in an otherwise valid ICMP error.
    local = '198.18.0.4' if mode == 'address' else PUBLIC
    remote = OUTSIDE if mode == 'remote' else ROUTER
    proto = 50 if mode == 'protocol' else 17
    udp = struct.pack('!HHHH', 19000, int(port), 1460, 0)
    icmp = error(3, ipv4(remote, local, proto, 1460, 0x4000) + udp)
    s.send(eth + ipv4(PUBLIC, ROUTER, 1, len(icmp), ident=int(ident)) + icmp)


def observe_ids(dev, first, last):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    s.bind((dev, 0))
    print('ready', flush=True)
    seen = []
    for line in sys.stdin:
        if line.strip() == 'end':
            break
    s.settimeout(.1)
    while True:
        try:
            b = s.recv(65535)
        except TimeoutError:
            break
        ident = int.from_bytes(b[4:6], 'big')
        if int(first) <= ident <= int(last) and b[12:20] == socket.inet_aton(PUBLIC)+socket.inet_aton(ROUTER):
            seen.append([ident, int.from_bytes(b[6:8], 'big')])
    print(json.dumps(seen))


def send_fragment(port, ident, part, tos=0):
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.bind((ROUTER, 0))
    frame = split(port, ident, 'in')[int(part)]
    frame[1] = int(tos)
    struct.pack_into('!H', frame, 10, 0)
    struct.pack_into('!H', frame, 10, checksum(frame[:20]))
    s.sendto(frame, (PUBLIC, 0))


def receive_fragment(dev, port, timeout=1.2, tos=False):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, dev.encode())
    if tos:
        s.setsockopt(socket.IPPROTO_IP, getattr(socket, 'IP_RECVTOS', 13), 1)
    s.bind((PUBLIC, int(port)))
    print('ready', flush=True)
    s.settimeout(float(timeout))
    try:
        data, records, _, peer = s.recvmsg(2048, 64)
    except TimeoutError:
        print('no')
        return
    assert data == b'f'*40 and peer == (ROUTER, 19000)
    if tos:
        value, = [v[0] for level, kind, v in records if level == socket.IPPROTO_IP and kind == socket.IP_TOS]
        print(value)
    else:
        print('yes')


if __name__ == '__main__':
    actions = {'receive-gre': receive_gre, 'quote-gre': quote_gre, 'capture': capture, 'capture-mac': capture_mac,
               'quote-echo': quote_echo, 'request-echo': request_echo,
               'replay': replay, 'delivered': delivered, 'inject': inject,
               'observe-ids': observe_ids, 'send-fragment': send_fragment,
               'receive-fragment': receive_fragment}
    actions[sys.argv[1]](*sys.argv[2:])
