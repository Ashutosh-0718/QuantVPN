#!/usr/bin/env python3
"""Tiny network helpers for the end-to-end routing tests (standard library only). Test tooling, not part of the VPN."""
import hashlib, os, socket, struct, sys, threading, time


def log_line(path, text):
    with open(path, "a") as f:
        f.write(text + "\n")


def udp_echo(ip, port, log):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, int(port)))
    while True:
        data, (sip, sport) = s.recvfrom(65535)
        log_line(log, "%s %d" % (sip, len(data)))
        try:
            s.sendto(b"echo from " + sip.encode(), (sip, sport))
        except OSError:
            pass  # e.g. no route back to a source that is not NATed: the log line is what the tests look at


def tcp_echo(ip, port, log):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((ip, int(port)))
    srv.listen(8)

    def handle(c, sip):
        log_line(log, "%s tcp" % sip)
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        finally:
            c.close()

    while True:
        c, (sip, _) = srv.accept()
        threading.Thread(target=handle, args=(c, sip), daemon=True).start()


def udp_probe(ip, port, timeout=2.0):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(float(timeout))
    try:
        s.sendto(b"probe", (ip, int(port)))
        data, _ = s.recvfrom(2048)
        print(data.decode(errors="replace"))
        return 0
    except (socket.timeout, OSError) as e:
        print("TIMEOUT" if isinstance(e, socket.timeout) else "ERROR %s" % e)
        return 1


def tcp_probe(ip, port, nbytes):
    nbytes = int(nbytes)
    payload = os.urandom(nbytes)
    want = hashlib.sha256(payload).hexdigest()
    s = socket.create_connection((ip, int(port)), timeout=5)
    s.settimeout(20)
    t = threading.Thread(target=lambda: (s.sendall(payload), s.shutdown(socket.SHUT_WR)), daemon=True)
    t.start()
    h, n = hashlib.sha256(), 0
    try:
        while True:
            d = s.recv(65536)
            if not d:
                break
            h.update(d)
            n += len(d)
    except (socket.timeout, OSError) as e:
        print("FAIL %s" % e)
        return 1
    ok = n == nbytes and h.hexdigest() == want
    print(("OK %d" if ok else "FAIL %d") % n)
    return 0 if ok else 1


def checksum(b):
    if len(b) % 2:
        b += b"\0"
    s = sum(struct.unpack("!%dH" % (len(b) // 2), b))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def spoof(src, dst, dport):
    """Send ONE hand-built IPv4/UDP packet with an arbitrary source address (raw socket, IP_HDRINCL)."""
    payload = b"spoofed"
    udp = struct.pack("!HHHH", 40000, int(dport), 8 + len(payload), 0) + payload
    hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0x1234, 0, 64, 17, 0, socket.inet_aton(src), socket.inet_aton(dst))
    hdr = hdr[:10] + struct.pack("!H", checksum(hdr)) + hdr[12:]
    s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    s.sendto(hdr + udp, (dst, 0))
    print("sent")
    return 0


def synack_mss(iface, seconds):
    """Sniff `iface` for a TCP SYN-ACK and print the MSS option it carries (0 if none seen)."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(3))
    s.bind((iface, 0))
    s.settimeout(0.2)
    end = time.time() + float(seconds)
    while time.time() < end:
        try:
            d, _ = s.recvfrom(4000)
        except socket.timeout:
            continue
        if len(d) < 54 or d[12:14] != b"\x08\x00" or d[23] != 6:
            continue
        ihl = (d[14] & 0x0F) * 4
        t = 14 + ihl
        if d[t + 13] & 0x12 != 0x12:
            continue
        off, opts = (d[t + 12] >> 4) * 4, d[t + 20:t + (d[t + 12] >> 4) * 4]
        i = 0
        while i < len(opts):
            kind = opts[i]
            if kind == 0:
                break
            if kind == 1:
                i += 1
                continue
            ln = opts[i + 1] if i + 1 < len(opts) else 0
            if ln < 2:
                break
            if kind == 2 and ln == 4:
                print(struct.unpack("!H", opts[i + 2:i + 4])[0])
                return 0
            i += ln
    print(0)
    return 1


if __name__ == "__main__":
    cmd, args = sys.argv[1], sys.argv[2:]
    fn = {"udp-echo": udp_echo, "tcp-echo": tcp_echo, "udp-probe": udp_probe, "tcp-probe": tcp_probe, "spoof": spoof, "synack-mss": synack_mss}[cmd]
    sys.exit(fn(*args) or 0)
