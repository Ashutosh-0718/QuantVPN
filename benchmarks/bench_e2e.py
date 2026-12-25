#!/usr/bin/env python3
"""Phase 15 end-to-end benchmark: the REAL quantum-vpn-server / quantum-vpn-client binaries in a network namespace.

Measures (all by observation, nothing assumed):
  * connection establishment time (process start -> "Session established" -> "TUN interface is up"), N repetitions per mode
  * TCP / UDP throughput through the tunnel with iperf3, forward and reverse, repeated
  * CPU time consumed by server and client processes during the TCP runs (/proc/PID/stat utime+stime)
  * resident memory of server and client (VmRSS / VmHWM from /proc/PID/status)
  * bytes on the veth pair vs bytes iperf3 delivered (wire overhead of the whole stack, incl. IP/UDP/protocol headers)
Needs root, iproute2, iperf3, /dev/net/tun.  Network conditions: a veth pair inside one machine - no loss, no delay, no shaping.
usage: bench_e2e.py <bin dir> [--out FILE.json] [--reps N] [--seconds S] [--establish N]
"""
import argparse, json, os, shutil, signal, statistics, subprocess, sys, tempfile, time

ap = argparse.ArgumentParser()
ap.add_argument("bin"); ap.add_argument("--out"); ap.add_argument("--reps", type=int, default=3)
ap.add_argument("--seconds", type=int, default=8); ap.add_argument("--establish", type=int, default=20)
ap.add_argument("--configs", default="hybrid:aes-256-gcm,pqc:aes-256-gcm,hybrid:chacha20-poly1305")
args = ap.parse_args()
if os.geteuid() != 0 or not shutil.which("ip") or not shutil.which("iperf3") or not os.path.exists("/dev/net/tun"):
    print("SKIP: needs root, ip, iperf3 and /dev/net/tun"); sys.exit(77)
BIN = args.bin; NS = "qvpn_bench_c"; W = tempfile.mkdtemp(prefix="qvpn_bench_")
TICK = os.sysconf("SC_CLK_TCK")

def sh(cmd, check=True):
    return subprocess.run(cmd, shell=True, check=check, capture_output=True, text=True)
def cleanup():
    sh(f"ip netns del {NS}", False); sh("ip link del qvb0", False); shutil.rmtree(W, ignore_errors=True)
def cpu_ticks(pid):
    f = open(f"/proc/{pid}/stat").read().rsplit(")", 1)[1].split(); return int(f[11]) + int(f[12])
def mem(pid):
    d = {}
    for l in open(f"/proc/{pid}/status"):
        if l.startswith(("VmRSS", "VmHWM")): k, v = l.split(":"); d[k] = int(v.split()[0])   # kB
    return d
def veth_bytes():
    r = {}
    for k in ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets"): r[k] = int(open(f"/sys/class/net/qvb0/statistics/{k}").read())
    return r
def wait_for(path, text, timeout=15, proc=None):
    t0 = time.perf_counter()
    while time.perf_counter() - t0 < timeout:
        try:
            if text in open(path).read(): return time.perf_counter()
        except FileNotFoundError: pass
        time.sleep(0.001)
    raise RuntimeError(f"timeout waiting for '{text}' in {path}")
def stats(v):
    v = sorted(v); n = len(v)
    return {"n": n, "median": v[n // 2], "mean": statistics.mean(v), "min": v[0], "max": v[-1], "p95": v[int((n - 1) * 0.95)], "stdev": statistics.pstdev(v)}

cleanup(); os.makedirs(W, exist_ok=True)
sh(f"ip netns add {NS}"); sh(f"ip link add qvb0 type veth peer name qvb1"); sh(f"ip link set qvb1 netns {NS}")
sh("ip addr add 192.168.78.1/24 dev qvb0"); sh("ip link set qvb0 up")
sh(f"ip netns exec {NS} ip addr add 192.168.78.2/24 dev qvb1"); sh(f"ip netns exec {NS} ip link set qvb1 up"); sh(f"ip netns exec {NS} ip link set lo up")
env = {"hw": {}, "configs": {}}

def start_server(mode, cipher, key):
    conf = f"{W}/s.conf"; log = f"{W}/server.log"
    open(conf, "w").write(f"listen_port = 51821\nlog_level = info\ntun_name = qvbs0\ntun_address = 10.9.0.1\ntun_prefix = 24\nidentity_key_path = {key}\nallowed_modes = {mode}\nciphers = {cipher}\n")
    open(log, "w").close()
    p = subprocess.Popen([f"{BIN}/quantum-vpn-server", "--config", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    wait_for(log, "Listening on UDP")
    hexkey = [l for l in open(log).read().splitlines() if "server_public_key_hex" in l][0].split(": ")[-1].strip()
    return p, hexkey, log
def client_conf(mode, cipher, hexkey):
    conf = f"{W}/c.conf"
    open(conf, "w").write(f"server = 192.168.78.1\nport = 51821\nlog_level = info\ntun_name = qvbc0\ntun_address = 10.9.0.2\ntun_prefix = 24\nserver_public_key_hex = {hexkey}\nmodes = {mode}\nciphers = {cipher}\n")
    return conf
def start_client(conf):
    log = f"{W}/client.log"; open(log, "w").close()
    t0 = time.perf_counter()
    p = subprocess.Popen(["ip", "netns", "exec", NS, f"{BIN}/quantum-vpn-client", "--config", conf], stdout=open(log, "w"), stderr=subprocess.STDOUT)
    return p, log, t0
def stop(p):
    if p.poll() is None:
        p.send_signal(signal.SIGTERM)
        try: p.wait(5)
        except subprocess.TimeoutExpired: p.kill(); p.wait()

results = {"configs": {}}
try:
    for cfg in args.configs.split(","):
        mode, cipher = cfg.split(":")
        print(f"\n=== mode={mode} cipher={cipher} ===", flush=True)
        key = f"{W}/id.key"
        if os.path.exists(key): os.remove(key)
        srv, hexkey, slog = start_server(mode, cipher, key)
        time.sleep(0.3)
        res = {"mode": mode, "cipher": cipher}
        res["server_idle_mem_kB"] = mem(srv.pid)
        conf = client_conf(mode, cipher, hexkey)
        # ---- connection establishment
        t_start_to_conn, t_hs, t_up = [], [], []
        for i in range(args.establish):
            cli, clog, t0 = start_client(conf)
            t_conn = wait_for(clog, "Connecting to"); t_est = wait_for(clog, "Session established"); t_tun = wait_for(clog, "TUN interface")
            t_start_to_conn.append((t_conn - t0) * 1e3); t_hs.append((t_est - t_conn) * 1e3); t_up.append((t_tun - t0) * 1e3)
            stop(cli); time.sleep(0.35)
        res["process_start_to_connecting_ms"] = stats(t_start_to_conn)
        res["handshake_ms_client_view"] = stats(t_hs)       # "Connecting to" -> "Session established" (includes the cookie round trip and both sides' crypto)
        res["process_start_to_tun_up_ms"] = stats(t_up)
        print(f"  establishment ({args.establish}x): handshake median {res['handshake_ms_client_view']['median']:.1f} ms (p95 {res['handshake_ms_client_view']['p95']:.1f}), "
              f"start->TUN up median {res['process_start_to_tun_up_ms']['median']:.1f} ms", flush=True)
        # ---- throughput with one long-lived session
        cli, clog, _ = start_client(conf); wait_for(clog, "TUN interface"); time.sleep(0.5)
        ping = subprocess.run(f"ip netns exec {NS} ping -c 20 -i 0.05 -W 1 10.9.0.1", shell=True, capture_output=True, text=True).stdout
        res["rtt_ms_tunnel"] = ping.strip().splitlines()[-1] if ping else ""
        base = subprocess.run(f"ip netns exec {NS} ping -c 20 -i 0.05 -W 1 192.168.78.1", shell=True, capture_output=True, text=True).stdout
        res["rtt_ms_veth_baseline"] = base.strip().splitlines()[-1] if base else ""
        runs = {"tcp_up": [], "tcp_down": [], "udp_200M": [], "udp_600M": []}; cpu = {"server_cpu_pct": [], "client_cpu_pct": []}; wire = []
        for rep in range(args.reps):
            for name, extra in (("tcp_up", ""), ("tcp_down", "-R"), ("udp_200M", "-u -b 200M -l 1200"), ("udp_600M", "-u -b 600M -l 1200")):
                isrv = subprocess.Popen(["iperf3", "-s", "-B", "10.9.0.1", "-1", "-J"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
                time.sleep(0.3)
                c0, s0, w0, t0 = cpu_ticks(cli.pid), cpu_ticks(srv.pid), veth_bytes(), time.perf_counter()
                out = subprocess.run(f"ip netns exec {NS} iperf3 -c 10.9.0.1 -t {args.seconds} {extra} -J", shell=True, capture_output=True, text=True).stdout
                dt = time.perf_counter() - t0; c1, s1, w1 = cpu_ticks(cli.pid), cpu_ticks(srv.pid), veth_bytes()
                isrv.wait(10)
                try: j = json.loads(out)
                except Exception: print("  iperf3 failed:", out[:200]); continue
                end = j["end"]
                if name.startswith("tcp"):
                    bps = end["sum_received"]["bits_per_second"]; nbytes = end["sum_received"]["bytes"]; extra_info = {"retransmits": end["sum_sent"].get("retransmits")}
                else:
                    s = end["sum"]; bps = s["bits_per_second"]; nbytes = s["bytes"]; extra_info = {"lost_percent": s.get("lost_percent"), "jitter_ms": s.get("jitter_ms")}
                runs[name].append({"mbit_s": bps / 1e6, **extra_info})
                if name == "tcp_up":
                    cpu["client_cpu_pct"].append((c1 - c0) / TICK / dt * 100); cpu["server_cpu_pct"].append((s1 - s0) / TICK / dt * 100)
                    tx = (w1["tx_bytes"] - w0["tx_bytes"]) + (w1["rx_bytes"] - w0["rx_bytes"]); pk = (w1["tx_packets"] - w0["tx_packets"]) + (w1["rx_packets"] - w0["rx_packets"])
                    wire.append({"veth_bytes_both_directions": tx, "veth_packets_both_directions": pk, "iperf_payload_bytes": nbytes, "wire_bytes_per_payload_byte": tx / nbytes})
                print(f"  rep {rep+1} {name:9s} {bps/1e6:8.1f} Mbit/s {extra_info}", flush=True)
                time.sleep(0.3)
        res["throughput"] = {k: {"mbit_s": stats([r["mbit_s"] for r in v]) if v else None, "runs": v} for k, v in runs.items()}
        res["cpu_during_tcp_up"] = {k: stats(v) for k, v in cpu.items() if v}
        res["wire_overhead_tcp_up"] = wire
        res["server_mem_kB"] = mem(srv.pid); res["client_mem_kB"] = mem(cli.pid)
        print(f"  memory after tests: server {res['server_mem_kB']}, client {res['client_mem_kB']}", flush=True)
        stop(cli); stop(srv)
        results["configs"][cfg] = res
    # raw veth baseline (no VPN) for context
    isrv = subprocess.Popen(["iperf3", "-s", "-B", "192.168.78.1", "-1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL); time.sleep(0.3)
    out = subprocess.run(f"ip netns exec {NS} iperf3 -c 192.168.78.1 -t {args.seconds} -J", shell=True, capture_output=True, text=True).stdout
    results["baseline_veth_tcp_mbit_s"] = json.loads(out)["end"]["sum_received"]["bits_per_second"] / 1e6; isrv.wait(10)
    print(f"\nbaseline TCP over the bare veth (no VPN): {results['baseline_veth_tcp_mbit_s']:.0f} Mbit/s")
finally:
    cleanup()
if args.out: json.dump(results, open(args.out, "w"), indent=1)
