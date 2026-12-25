#!/usr/bin/env python3
"""UDP flood generator for the e2e flood test. Sends for --seconds: random garbage, plausible-header garbage and
cookie-less ClientHello-shaped packets (>=256 B). Prints bytes sent and bytes received (amplification measurement)."""
import argparse, os, random, select, socket, time
ap = argparse.ArgumentParser(); ap.add_argument("--host"); ap.add_argument("--port", type=int); ap.add_argument("--seconds", type=float, default=4); ap.add_argument("--pps", type=int, default=5000)
a = ap.parse_args()
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setblocking(False)
sent = rcvd = pkts = 0; end = time.time() + a.seconds
t0 = time.time()
while time.time() < end:
    if pkts > (time.time() - t0) * a.pps: time.sleep(0.0005); continue   # paced: a saturating flood only measures this box's CPU
    k = random.randrange(3)
    if k == 0: d = os.urandom(random.randrange(1, 1400))
    elif k == 1: d = bytes([3, random.randrange(1, 10)]) + os.urandom(random.randrange(9, 1300))
    else: d = bytes([3, 1]) + os.urandom(8) + os.urandom(random.randrange(250, 1300))   # ClientHello-shaped, 256+ B
    try: s.sendto(d, (a.host, a.port)); sent += len(d); pkts += 1
    except BlockingIOError: pass
    while select.select([s], [], [], 0)[0]:
        try: rcvd += len(s.recv(65535))
        except BlockingIOError: break
time.sleep(0.3)
while select.select([s], [], [], 0)[0]: rcvd += len(s.recv(65535))
print(f"FLOOD packets={pkts} sent={sent} received={rcvd}")
