# Routing, NAT, firewall and DNS (Phase 11)

The VPN binaries only create the tunnel. **They never change your routes, sysctls, firewall or DNS.**
Everything that does is in two opt-in scripts that print exactly what they will do first:

| Script | Runs on | Purpose |
|---|---|---|
| `scripts/qvpn-server-nat.sh` | server | lets tunnel clients reach the Internet through the server (forwarding + NAT + firewall rules) |
| `scripts/qvpn-client-route.sh` | client | sends all of the client's IPv4 traffic through the tunnel ("full tunnel") |

Both take `plan` (print, change nothing), `apply` (asks for confirmation unless `--yes`), `down` (undo exactly what
`apply` did) and `status`. IPv4 only. Nothing survives a reboot.

## 1. Addressing plan

```
 client machine                                   server machine
 qvpn0 10.8.0.2/24  <== encrypted UDP 51820 ==>   qvpn0 10.8.0.1/24 ---(NAT)---> WAN interface ---> Internet
```
`tun_address`/`tun_prefix` in the two configs define the VPN subnet (default `10.8.0.0/24`). There is exactly one client
at a time and its address is the static `tun_address` of `client.conf`; there is no address assignment protocol yet.
The server's NAT script must be given the same subnet (`--subnet`, default `10.8.0.0/24`) and the server's TUN name (`--tun`).

## 2. Server: what `qvpn-server-nat.sh apply` changes (and nothing else)

1. `sysctl -w net.ipv4.ip_forward=1`. Runtime only. The previous value is stored in `/run/qvpn/ip_forward.prev`
   and put back by `down`.
2. One new nftables table `ip qvpn_vpn`. Existing tables and rules are never read, modified or flushed. `down` deletes
   exactly this table.

```
table ip qvpn_vpn {
  chain forward {                      # priority 0, policy ACCEPT: it never drops traffic that is not VPN traffic
    iifname "qvpn0" ip saddr != 10.8.0.0/24 drop                 # anti-spoofing (or != the --client-ip)
    iifname "qvpn0" oifname != "<wan>" drop                      # tunnel clients may only go to the WAN, not to other local networks
    oifname "qvpn0" iifname != "<wan>" drop                      # only WAN traffic (replies) may enter the tunnel
    oifname "qvpn0" tcp flags syn tcp option maxseg size set rt mtu   # clamp TCP MSS to the tunnel MTU
  }
  chain postrouting {                  # nat hook
    ip saddr 10.8.0.0/24 oifname "<wan>" masquerade
  }
  # only with --block-host-access:
  chain input { iifname "qvpn0" ct state established,related accept
                iifname "qvpn0" icmp type echo-request accept
                iifname "qvpn0" drop }                            # tunnel clients cannot reach services ON the server
}
```

Usage:
```bash
ip route show default                        # find the WAN interface name, e.g. enp3s0
sudo ./quantum-vpn-server --config server.conf &      # creates the TUN device qvpn0
sudo scripts/qvpn-server-nat.sh plan  --wan enp3s0 --tun qvpn0     # read it
sudo scripts/qvpn-server-nat.sh apply --wan enp3s0 --tun qvpn0     # confirm with "yes"
sudo scripts/qvpn-server-nat.sh status --tun qvpn0                 # shows the table with packet counters
sudo scripts/qvpn-server-nat.sh down  --tun qvpn0                  # undo
```
Options: `--subnet CIDR`, `--client-ip IP` (only that address may send), `--block-host-access`, `--state-dir DIR`, `--yes`.

**Other firewalls.** A forwarded packet must be accepted by *every* firewall hook. Docker, ufw and firewalld often set
a DROP policy on the forward hook. The script warns when `iptables` reports `FORWARD DROP`, but it will not edit those
firewalls. If VPN traffic is dropped, add the allow rule there yourself. Also keep UDP 51820 open on the WAN interface.

**Persistence.** Neither the sysctl nor the nftables rules persist across reboot, by design. To make them permanent,
put the printed rules and `net.ipv4.ip_forward=1` into your distribution's own configuration after reviewing them.

## 3. Client: what `qvpn-client-route.sh apply` changes (and nothing else)

Start `quantum-vpn-client` first (it creates the TUN device), then:

1. `ip route add <server-ip>/32 via <your current gateway> dev <your interface>`: the encrypted packets to the VPN
   server must keep using your real connection.
2. `ip route add 0.0.0.0/1 dev qvpn0` and `ip route add 128.0.0.0/1 dev qvpn0`: the two halves of the IPv4 space are
   more specific than your default route, so all IPv4 traffic uses the tunnel while your real default route stays
   untouched (that is why `down` is a clean removal).
3. with `--block-ipv6`: `ip -6 route add blackhole ::/1` and `8000::/1`.

```bash
sudo scripts/qvpn-client-route.sh plan  --server-ip <server public IPv4> --tun qvpn0
sudo scripts/qvpn-client-route.sh apply --server-ip <server public IPv4> --tun qvpn0 [--block-ipv6]
curl https://ifconfig.me                      # should now print the SERVER's address
sudo scripts/qvpn-client-route.sh down  --tun qvpn0
```
`--server-ip` must be an IPv4 address (not a hostname); it is the address you put in `client.conf`.

**Do not run `apply` over an SSH session that uses the same machine's normal connection**: all traffic, including the
return path of that SSH session, moves into the tunnel and you can lock yourself out.

## 4. DNS

The VPN does not provide, push or change DNS. What full-tunnel mode gives you, and what it does not:

* **Tested:** with the routes applied, a DNS query (UDP/53) to a resolver on the Internet leaves through the tunnel and
  the resolver sees the server's NAT address, not the client's (`scripts/e2e_routing_test.sh`, case 7).
* **Tested:** a resolver on the client's own LAN is reached *outside* the tunnel, which leaks every lookup. `apply` and
  `status` print `WARNING (DNS LEAK)` for each such nameserver in `/etc/resolv.conf` (or `--resolv FILE`).
* A local stub resolver (127.0.0.53, systemd-resolved) is reported as "cannot be checked": where *its* upstream queries
  go depends on its own configuration, which this script does not inspect or change.
* The script never edits `/etc/resolv.conf` or resolver settings. Point your resolver at a server that is reachable
  through the tunnel (for example a public resolver) yourself.
* Not claimed: protection against applications that bypass the system resolver by other means, DNS over IPv6, or any
  leak that is not covered by the tests above.

## 5. IPv6

The tunnel carries IPv4 only. Without `--block-ipv6` your IPv6 traffic bypasses the VPN completely. `--block-ipv6`
adds blackhole routes so IPv6 cannot leave. **That option is untested**: the development sandbox has no IPv6, so the
test case for it is skipped there (it runs automatically on a host with IPv6). Treat it as unverified until you have
checked it yourself.

## 6. Inner-packet validation inside the binaries

Independently of the scripts, every decrypted packet is checked before it enters the TUN:
* **server:** must be a well-formed IPv4 packet (version 4, header length, total length equal to the packet size) whose
  source lies inside the VPN subnet and is not the server's own, network or broadcast address;
* **client:** must be a well-formed IPv4 packet addressed to the client's own tunnel address.

Dropped packets are counted and logged (throttled). The firewall's anti-spoof rule is a second layer.

## 7. What is not provided

* **No kill switch.** If the client process dies, its TUN device disappears and with it the routes that pointed at it,
  so your traffic silently returns to your normal connection. While the client is running but reconnecting, packets
  routed into the TUN are simply not delivered. The scripts do not install any "block everything else" rule.
* No IPv6 through the tunnel, no split tunnelling by domain, no pushed routes or DNS, no per-client addressing.
* Rules are not persistent and are not integrated with ufw/firewalld/Docker.
* The client script does not watch for changes of your default route (for example moving from Wi-Fi to Ethernet):
  run `down` then `apply` again.
* Only masquerade NAT. No port forwarding into the tunnel.

## 8. How this was tested

`ctest` runs two script tests, both in private network namespaces so your host is untouched:

* `e2e_firewall` tests the nftables rules alone, with traffic injected from the tunnel side: a baseline proving that
  bare `ip_forward=1` forwards spoofed sources and LAN traffic; then the rules dropping spoofed sources, tunnel→LAN,
  LAN→tunnel; masquerade; the TCP MSS clamp (SYN-ACK MSS observed on the wire: 1260 for an MTU of 1300); `--block-host-access`;
  and `down` leaving no table behind and restoring `ip_forward`. Each rule was removed in turn and the test failed.
* `e2e_routing` runs the real VPN binaries and both scripts across client / server / "Internet" namespaces: nothing is
  forwarded before opt-in; `plan` changes nothing; apply is refused without confirmation and twice; before the client
  script the Internet host sees the client's real LAN address (the baseline leak); after it the Internet host only ever
  sees the server's NAT address for UDP, ICMP and a 1.5 MB TCP transfer; DNS behaviour (section 4); spoofed inner sources are
  dropped; `down` on both sides restores routes, nftables and `ip_forward`. The server is deliberately *not* on the
  client's LAN, so a missing host route to it breaks the test.
