# Benchmarking (Phase 15)

Everything in this file was **measured** by `qvpn-bench` (in-process) and `benchmarks/bench_e2e.py` (real binaries in a network
namespace) on the machine described below. Raw outputs are in `benchmarks/results/`. Nothing is estimated, extrapolated or copied
from papers. **These are numbers for one noisy 2-vCPU sandbox VM, not performance claims about this software in general** - do not
use them to size a deployment; rerun the suite on your hardware (section 6).

## 1. Test conditions

| Item | Value |
|---|---|
| CPU | Intel Xeon @ 2.30 GHz (cloud VM, 2 vCPUs; AVX2, AVX-512, AES-NI, SHA-NI present), shared with other tenants |
| RAM | 8 GB |
| OS / kernel | Ubuntu 24.04.5 LTS, Linux 6.18.44 |
| Compiler | g++ 13.3.0, `-O3 -DNDEBUG` (CMake Release) |
| OpenSSL | 3.0.13 (X25519, AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-2) |
| liboqs | 0.15.0, pinned commit, minimal build (ML-KEM, ML-DSA only), `OQS_DIST_BUILD=ON` (runtime CPU-feature dispatch) |
| iperf3 | Ubuntu 24.04 package |
| Network | one `veth` pair between two network namespaces on the same VM: no loss, no delay, no shaping; tunnel RTT measured below |
| Load | the VM was otherwise idle but is a shared cloud host; iperf3, the VPN server and the VPN client all compete for the same 2 vCPUs |
| Pinning | in-process benchmarks pinned to CPU 0 (`--pin 0`); e2e not pinned |
| Repeats | in-process: 3 complete runs (table shows min / median / max of the three per-run medians); e2e: 30 establishments and 3 repetitions per throughput test |

## 2. What "Classical", "PQC" and "Hybrid" mean here

* **PQC** = protocol mode `pqc` (ML-KEM-768 only). **Hybrid** = mode `hybrid` (X25519 + ML-KEM-768, the default). Both are real
  protocol modes, measured through the real handshake state machines and the real binaries.
* **Classical is NOT a protocol mode**: this project refuses an X25519-only key exchange by design (wire id 1 is never
  accepted). So there is no classical handshake or classical tunnel to time. The "Classical" column therefore shows only the
  **X25519 primitive** (what each peer would compute, no authentication, no negotiation, no transport) and `n/a` for everything
  else. Comparing it with the full-handshake numbers of the other columns would be misleading; the like-for-like comparison is in
  section 3.1 (KEM primitives).
* The key exchange only affects the handshake. After it, **all modes use the same data channel** (AES-256-GCM or ChaCha20-Poly1305),
  so throughput, per-packet overhead and steady-state memory are properties of the data plane, not of the KEM. They are measured in
  the hybrid and PQC runs to confirm this, and are not available for "classical".

## 3. Results

### 3.1 Primitives (median of one call, microseconds; min / median / max over 3 runs of 1000 calls)

| Operation | min | median | max | Size |
|---|---:|---:|---:|---|
| X25519 keygen | 32.4 | 33.9 | 34.1 | public key 32 B |
| X25519 DH | 66.0 | 66.2 | 70.5 | |
| **X25519 one peer (keygen + DH)** | 99.9 | 100.3 | 127.1 | |
| ML-KEM-512 keygen / encaps / decaps | 4.1 / 4.5 / 5.8 | | | pk 800 B, ct 768 B |
| **ML-KEM-768 keygen** | 6.9 | 6.9 | 6.9 | pk 1184 B |
| **ML-KEM-768 encapsulate** | 6.8 | 7.0 | 7.0 | ct 1088 B |
| **ML-KEM-768 decapsulate** | 8.7 | 8.9 | 8.9 | |
| ML-KEM-1024 keygen / encaps / decaps | 8.9 / 9.3 / 11.9 | | | pk 1568 B, ct 1568 B |
| ML-DSA-44 keygen / sign / verify | 12.9 / 34.6-37.3 / 13.5 | | | pk 1312 B, sig 2420 B |
| ML-DSA-65 keygen | 21.1 | 21.2 | 22.6 | pk 1952 B |
| ML-DSA-65 sign | 55.7 | 58.1 | 61.0 | sig 3309 B (sign time varies per call: rejection sampling) |
| ML-DSA-65 verify | 21.1 | 21.2 | 21.3 | |
| ML-DSA-87 keygen / sign / verify | 33.2 / 68.5-76.6 / 32.0-33.0 | | | pk 2592 B, sig 4627 B |
| HKDF-SHA-384 / SHA-512 (48 B out) | 3.3 / 3.3 | | | |
| Full key schedule (8 HKDF expansions) | 24.1 | 24.1 | 24.2 | |

In this build **X25519 is the slowest key-exchange primitive by a wide margin** (about 100 us per peer against about 7-9 us for ML-KEM-768 operations);
the usual intuition that "post-quantum is the expensive part" does not hold here. I did not investigate why OpenSSL's X25519 is this slow on this VM.

### 3.2 Handshake (real `ClientHandshake` / `ServerHandshake`, in process, no network; microseconds, min / median / max of per-run medians)

CPU time is `CLOCK_THREAD_CPUTIME_ID` for each party's own calls. The cookie round trip (Retry) is not included here; it is in 3.4.

| Configuration | total (wall) | client CPU | server CPU | handshake bytes (ClientHello + ServerHello + ClientFinish + ServerConfirm) |
|---|---:|---:|---:|---|
| **PQC**: ML-KEM-768 / ML-DSA-65 | 206.7 / 209.6 / 212.6 | 79.7 / 79.8 / 80.0 | 124.2 / 125.0 / 130.4 | 256+4545+1146+58 = **6005 B** |
| **Hybrid** (default): X25519+ML-KEM-768 / ML-DSA-65 | 419.4 / 423.4 / 660.7 | 183.3 / 183.7 / 290.2 | 230.6 / 233.8 / 350.8 | 256+4577+1146+58 = **6037 B** |
| PQC ML-KEM-512 / ML-DSA-65 | 197.6 / 198.4 / 201.6 | 74.3 / 74.5 / 74.9 | 119.0 / 120.1 / 122.7 | 5301 B |
| PQC ML-KEM-1024 / ML-DSA-65 | 223.5 / 225.9 / 226.8 | 84.8 / 85.1 / 85.2 | 134.4 / 135.5 / 135.6 | 6869 B |
| Hybrid ML-KEM-1024 / ML-DSA-65 | 434.4 / 436.8 / 441.5 | 189.6 / 190.0 / 190.1 | 239.5 / 241.4 / 242.9 | 6901 B |
| Hybrid-768 / ML-DSA-44 | 383.3 / 385.4 / 385.5 | 173.0 / 173.1 / 173.2 | 204.5 / 206.0 / 207.9 | 5148 B |
| Hybrid-768 / ML-DSA-87 | 449.3 / 449.9 / 456.6 | 198.6 / 199.1 / 199.3 | 243.3 / 244.9 / 249.9 | 7355 B |
| Hybrid-768 / ML-DSA-65, ChaCha20-Poly1305, HKDF-SHA-512 | 417.3 / 419.7 / 432.1 | 183.4 / 184.5 / 187.0 | 229.4 / 231.7 / 241.5 | 6037 B |

The one noisy run (hybrid maximum 660.7 us) shows the VM's timing jitter; the other two runs of that row were within 1 %.
The handshake is about 6 KB in both directions and, with ML-DSA-65's 3309-byte signature plus the 1184/1088-byte ML-KEM objects, the ServerHello
(4.5 KB) is the largest message and must fit one UDP datagram (8 KiB limit enforced by the parsers).

### 3.3 Data channel (in process; `SecureChannel` Protect + Open, one thread; min / median / max over 3 runs)

| Cipher / payload | packets per second (one seal + one open) | payload MB/s | wire bytes per packet | protocol overhead |
|---|---:|---:|---:|---:|
| AES-256-GCM / 64 B | 627 238 / 652 780 / 669 340 | 40.1 / 41.8 / 42.8 | 100 | 36 B |
| AES-256-GCM / 512 B | 588 093 / 610 784 / 625 782 | 301 / 313 / 320 | 548 | 36 B |
| AES-256-GCM / 1400 B | 541 213 / 548 186 / 559 143 | 758 / 768 / 783 | 1436 | 36 B |
| ChaCha20-Poly1305 / 64 B | 323 292 / 333 525 / 338 161 | 20.7 / 21.3 / 21.6 | 100 | 36 B |
| ChaCha20-Poly1305 / 512 B | 254 853 / 274 484 / 282 945 | 131 / 141 / 145 | 548 | 36 B |
| ChaCha20-Poly1305 / 1400 B | 203 754 / 216 571 / 229 100 | 285 / 303 / 321 | 1436 | 36 B |

**Packet overhead** is measured as `wire size - payload` and is 36 bytes for both ciphers (version 1 B + type 1 B + session id 8 B + epoch 2 B + sequence number 8 B + 16-byte tag). On IPv4 the outer IP (20 B) and UDP (8 B) headers add 28 B: **64 B per packet in total**, about 4.6 % of a 1400-byte payload and 64 % of a 100-byte one.
AES-NI makes AES-256-GCM about 2-3x faster than ChaCha20-Poly1305 on this CPU; on CPUs without AES instructions the ranking can reverse (not measured here).

### 3.4 End-to-end: real binaries, veth between namespaces (`bench_e2e.py`, 30 establishments, 3 repetitions x 8 s)

| Metric | Classical | PQC (`pqc`, AES-GCM) | Hybrid (`hybrid`, AES-GCM) | Hybrid (ChaCha20-Poly1305) |
|---|---|---|---|---|
| Handshake as seen by the client (UDP, incl. cookie round trip, "Connecting to" to "Session established") | n/a | median 3.3 ms (min 2.2, max 11.8) | median 2.4 ms (min 2.3, max 4.7) | median 3.3 ms (min 2.2, max 3.7) |
| Process start to TUN up | n/a | 8.6 ms median | 8.7 ms median | 7.5 ms median |
| TCP through tunnel, client to server (Mbit/s, 3 runs) | n/a | 1152 / 1181 / 1298 | 1210 / 1231 / 1244 | 885 / 892 / 1092 |
| TCP through tunnel, server to client (Mbit/s, 3 runs) | n/a | 1024 / 1132 / 1277 | 1151 / 1303 / 1365 | 796 / 934 / 940 |
| CPU during TCP upload (median % of one core; server / client) | n/a | 77 / 90 | 77 / 90 | 78 / 87 |
| Resident memory after the tests (server / client, VmRSS) | n/a | 8.9 MB / 8.9 MB | 9.0 MB / 8.9 MB | 8.8 MB / 8.8 MB |
| Per-packet overhead (section 3.3) | n/a | 36 B + 28 B IP/UDP | 36 B + 28 B IP/UDP | 36 B + 28 B IP/UDP |

Other measured context: tunnel RTT (20 pings, no load) about 0.48-0.52 ms average against 0.05-0.06 ms on the bare veth; TCP over the bare veth without the VPN reached about 16.9 Gbit/s
(iperf3 and both processes on the same 2 vCPUs). UDP at a 200 Mbit/s offer lost between 1.8 % and 21.5 % of datagrams and at 600 Mbit/s between 40 % and 61 %,
varying run to run, and TCP showed tens of thousands of retransmits per 8-second run: **on this VM the tunnel drops packets under load**. I did not investigate where
(TUN queue, UDP socket buffer, scheduling on the shared vCPUs); it is a limitation of the measurement and possibly of the implementation.

**How to read this honestly**

* PQC and hybrid throughput are not distinguishable: run-to-run spread (about 1.0-1.37 Gbit/s) is larger than any difference between the columns, as expected since the data plane is identical.
  The ChaCha20-Poly1305 runs were lower (796-1092 Mbit/s), consistent in direction with section 3.3, but 3 runs on a noisy shared VM do not establish the size of the gap.
* The in-process crypto rate (about 550 000 packets/s, 770 MB/s for AES-GCM at 1400 B on one thread) is far above the 1.2 Gbit/s (about 150 MB/s) seen through the tunnel, so the
  tunnel's throughput here is limited by something other than the AEAD (TUN reads/writes, syscalls, a single-threaded loop, and 2 shared vCPUs). That is an inference from these two numbers, not a profiled result.
* The end-to-end handshake times (2-3 ms) are 5-10x larger than the in-process crypto time (0.2-0.4 ms) because they include UDP round trips on a busy VM, log-file polling
  (1 ms resolution), scheduling and the 2-step cookie exchange. The PQC-slower-than-hybrid medians (3.3 vs 2.4 ms) contradict the in-process result and are noise: the two
  runs are not distinguishable with this method. Use the in-process table for crypto cost and the end-to-end table only to see that a connection is established in single-digit milliseconds on a local link.
* Memory is process RSS read from `/proc/PID/status` after the run (about 9 MB for each process, almost entirely the binary, liboqs and libc mappings). It was not sampled during the handshake peak, so the
  handshake's transient memory is not measured, and nothing here says how memory grows with many sessions (the server serves one client at a time).

## 4. Summary table (spec section 33)

| Metric | Classical | PQC | Hybrid |
|---|---:|---:|---:|
| Handshake time, in process, full protocol (median us) | n/a (not a protocol mode) | 209.6 | 423.4 |
| Key exchange only, one peer, median us | 100.3 (X25519 keygen + DH) | 7.0 + 8.9 = 15.9 (ML-KEM-768 encaps / decaps; initiator keygen 6.9) | PQC + classical |
| Handshake CPU, client / server (median us) | n/a | 79.8 / 125.0 | 183.7 / 233.8 |
| Handshake wire bytes | n/a (X25519 shares alone are 32 B each) | 6005 B | 6037 B |
| Throughput through tunnel, TCP (Mbit/s, median of 6) | n/a | 1166 | 1238 (same data plane; difference is within noise) |
| CPU during TCP upload (% of one core, server / client) | n/a | 77 / 90 | 77 / 90 |
| Memory (RSS per process) | n/a | about 8.9 MB | about 9.0 MB |
| Packet overhead | n/a | 36 B + 28 B IP/UDP | 36 B + 28 B IP/UDP |

## 5. Limitations of these measurements

* One VM, one CPU model, one compiler, three in-process runs: no confidence intervals beyond the min/median/max shown, no other architectures (ARM, no-AES CPUs not tested).
* The sandbox is a shared cloud host; CPU frequency, steal time and neighbours are unknown. The 2 vCPUs are shared by the load generator and both VPN processes.
* No comparison with WireGuard, OpenVPN or any other VPN was run; no claim is made about relative speed.
* No profiling, so causes (why X25519 is slow here, where tunnel packets are dropped, what limits throughput) are not established.
* Only IPv4, one client at a time, no packet loss or delay emulation, no real Internet path, no multi-session scaling, no battery/power measurement.
* Handshake timing excludes DNS, user-space process start and the identity-key passphrase KDF (scrypt) when the key is encrypted.

## 6. Reproducing

```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
build/qvpn-bench all --iters 1000 --hs-iters 300 --ch-ms 1500 --pin 0 --json results.json   # in-process (needs no root)
sudo apt-get install -y iproute2 iperf3
sudo python3 benchmarks/bench_e2e.py build --reps 3 --seconds 8 --establish 30 --out e2e.json   # real binaries, needs root
```
`qvpn-bench` options: `primitives|handshake|channel|all`, `--iters`, `--hs-iters`, `--ch-ms`, `--pin CPU`, `--json FILE`. Raw results from the runs above: `benchmarks/results/`.
