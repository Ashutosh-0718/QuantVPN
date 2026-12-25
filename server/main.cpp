// quantum-vpn-server (Phase 13: + crypto agility): authenticated, negotiated, transcript-bound hybrid handshake,
// then an encrypted tunnel with session id + replay protection. Accepts one client at a time;
// when that client closes the session the server goes back to listening (reconnect).
#include <signal.h>
#include <unistd.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include <map>
#include <optional>
#include <thread>
#include "common/error.hpp"
#include "config/config.hpp"
#include "crypto/signatures/identity_key_store.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "logging/logger.hpp"
#include "security/file_security.hpp"
#include "security/process_hardening.hpp"
#include "network/tun/tun_interface.hpp"
#include "network/tun_udp_bridge.hpp"
#include "network/udp/udp_socket.hpp"
#include "protocol/handshake/handshake.hpp"
#include "protocol/handshake/server_frontend.hpp"
#include "session/session.hpp"
using namespace qvpn;
namespace {
std::atomic<bool> g_stop{false}, g_rekey{false};
extern "C" void OnSignal(int) { g_stop.store(true); }
extern "C" void OnRekeySignal(int) { g_rekey.store(true); }
uint64_t NowMs() { return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); }
std::string Hex64(uint64_t v) { char b[17]; std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(v)); return b; }
void Usage() { std::cout << "usage: quantum-vpn-server --config <server.conf> [--encrypt-key]\n  --encrypt-key  encrypt the existing identity key file with identity_passphrase_file, then exit\n"; }
}  // namespace
int main(int argc, char** argv) {
    std::string config_path;
    bool encrypt_key = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) config_path = argv[++i];
        else if (a == "--encrypt-key") encrypt_key = true;
        else if (a == "--help" || a == "-h") { Usage(); return EXIT_SUCCESS; }
        else { std::cerr << "unknown argument: " << a << "\n"; Usage(); return EXIT_FAILURE; }
    }
    if (config_path.empty()) { Usage(); return EXIT_FAILURE; }
    try { security::HardenProcess(); } catch (const VpnException& e) { std::cerr << e.what() << "\n"; return EXIT_FAILURE; }
    auto& log = logging::Logger::Instance();
    try {
        auto cfg = config::Config::LoadFromFile(config_path);
        if (auto lvl = logging::ParseLevel(cfg.GetStringOr("log_level", "info"))) log.SetLevel(*lvl);
        security::RequireSafeConfigFile(config_path);
        if (cfg.GetStringOr("log_file", "") != "") log.SetLogFile(cfg.GetString("log_file"));
        log.SetRedactEndpoints(cfg.GetStringOr("redact_addresses", "no") == "yes");
        const bool lock_memory = cfg.GetStringOr("lock_memory", "no") == "yes";
        const std::string run_as_user = cfg.GetStringOr("run_as_user", "");
        if (lock_memory) { security::LockMemory(); log.Info("memory locked (mlockall): key material will not be swapped out"); }
        const auto port = static_cast<uint16_t>(cfg.GetInt("listen_port"));
        const auto modes = protocol::ParseKexModeList(cfg.GetStringOr("allowed_modes", "hybrid"));
        const auto ciphers = crypto::ParseCipherList(cfg.GetStringOr("ciphers", "aes-256-gcm"));
        const auto kdfs = crypto::ParseKdfList(cfg.GetStringOr("kdfs", "hkdf-sha384"));
        // Only used when a NEW identity key has to be created; an existing key keeps its own algorithm.
        const auto new_sig = crypto::FindSigByName(cfg.GetStringOr("signature_algorithm", "ml-dsa-65"));
        if (!new_sig) throw ConfigError("signature_algorithm must be ml-dsa-44, ml-dsa-65 or ml-dsa-87");

        struct sigaction sa{};
        sa.sa_handler = OnSignal; sigemptyset(&sa.sa_mask); sa.sa_flags = 0;  // no SA_RESTART: poll() must return
        sigaction(SIGINT, &sa, nullptr); sigaction(SIGTERM, &sa, nullptr);
        struct sigaction su{};
        su.sa_handler = OnRekeySignal; sigemptyset(&su.sa_mask); su.sa_flags = 0;
        sigaction(SIGUSR1, &su, nullptr);  // kill -USR1 <pid>: manual re-key of the current session

        session::SessionConfig scfg;
        scfg.is_client = false;
        const int64_t interval_s = cfg.GetIntOr("rekey_interval", 3600), lifetime_s = cfg.GetIntOr("session_lifetime", 86400);
        const int64_t after_pkts = cfg.GetIntOr("rekey_after_packets", 1073741824);
        if (interval_s < 1 || lifetime_s < 1 || after_pkts < 16) throw ConfigError("rekey_interval and session_lifetime must be >= 1 and rekey_after_packets >= 16");
        scfg.rekey_interval_ms = static_cast<uint64_t>(interval_s) * 1000;
        scfg.session_lifetime_ms = static_cast<uint64_t>(lifetime_s) * 1000;
        const int64_t ka_s = cfg.GetIntOr("keepalive_interval", 25), idle_s = cfg.GetIntOr("idle_timeout", 120);
        if (ka_s < 0 || ka_s > 3600 || idle_s < 0 || idle_s > 86400) throw ConfigError("keepalive_interval must be 0..3600 and idle_timeout 0..86400 seconds (0 = off)");
        if (ka_s != 0 && idle_s != 0 && idle_s < 3 * ka_s) throw ConfigError("idle_timeout must be at least 3 times keepalive_interval (or one of them 0)");
        scfg.keepalive_interval_ms = static_cast<uint64_t>(ka_s) * 1000;
        scfg.idle_timeout_ms = static_cast<uint64_t>(idle_s) * 1000;
        scfg.rekey_after_packets = static_cast<uint64_t>(after_pkts);

        log.Info("VPN server starting (cookie front door, negotiated suites, transcript-bound handshake; ML-DSA auth; replay-protected channel; key rotation)");
        const std::string key_path = cfg.GetStringOr("identity_key_path", "server_identity.key");
        std::string passphrase;
        if (cfg.GetStringOr("identity_passphrase_file", "") != "") passphrase = security::ReadPassphraseFile(cfg.GetString("identity_passphrase_file"));
        if (encrypt_key) {
            if (passphrase.empty()) throw ConfigError("--encrypt-key needs identity_passphrase_file in the config");
            crypto::EncryptIdentityFile(key_path, passphrase);
            security::WipeString(passphrase);
            log.Info("identity key " + key_path + " is now encrypted (scrypt + AES-256-GCM). Back up the passphrase: without it the identity is lost.");
            return EXIT_SUCCESS;
        }
        auto identity = crypto::LoadOrGenerateServerIdentity(key_path, passphrase, new_sig->level);
        const auto id_sig = crypto::FindSigByPublicKeySize(identity.public_key.size());
        security::WipeString(passphrase);
        log.Info("Identity public key (copy into clients' server_public_key_hex): " + crypto::BytesToHex(identity.public_key));
        std::string mode_names;
        for (auto m : modes) mode_names += (mode_names.empty() ? "" : ", ") + protocol::KexModeName(static_cast<uint16_t>(m));
        log.Info("Allowed key-exchange modes (preference order): " + mode_names);
        { std::string cn, kn; for (auto c : ciphers) cn += (cn.empty() ? "" : ", ") + std::string(crypto::FindCipher(c)->name);
          for (auto k : kdfs) kn += (kn.empty() ? "" : ", ") + std::string(crypto::FindKdf(k)->name);
          log.Info("Allowed ciphers: " + cn + "; allowed KDFs: " + kn + "; identity algorithm: " + (id_sig ? id_sig->name : "?")); }

        auto udp = network::UdpSocket::CreateBound(port);
        log.Info("Listening on UDP port " + std::to_string(udp.LocalPort()));
        network::BridgeOptions bridge_opts;
        {   // only packets whose source address belongs to the VPN subnet may enter the server's network stack
            const std::string tun_addr = cfg.GetStringOr("tun_address", "10.8.0.1");
            const int prefix = static_cast<int>(cfg.GetIntOr("tun_prefix", 24));
            bridge_opts.inbound_filter = network::MakeServerIngressFilter(tun_addr, prefix);
            log.Info("Inner-packet validation: source must be inside " + tun_addr + "/" + std::to_string(prefix) + " (not the server itself)");
        }
        auto tun = network::TunInterface::Create(cfg.GetStringOr("tun_name", "qvpn0"));
        tun.SetIPv4Address(cfg.GetStringOr("tun_address", "10.8.0.1"), static_cast<int>(cfg.GetIntOr("tun_prefix", 24)));
        tun.SetMtu(static_cast<int>(cfg.GetIntOr("mtu", network::kDefaultTunMtu)));
        tun.SetUp();
        log.Info("TUN interface " + tun.Name() + " is up");

        if (!run_as_user.empty()) { security::DropPrivileges(run_as_user); log.Info("dropped privileges to user '" + run_as_user + "' (no_new_privs set)"); }
        else if (::geteuid() == 0) log.Warn("running as root without run_as_user; the daemon keeps full privileges");

        protocol::FrontendConfig fc;
        fc.identity = identity; fc.allowed_modes = modes; fc.ciphers = ciphers; fc.kdfs = kdfs;
        fc.require_cookie = cfg.GetStringOr("require_cookie", "yes") == "yes";
        {
            const int64_t half_open = cfg.GetIntOr("max_half_open", 8), hs_timeout = cfg.GetIntOr("handshake_timeout", 10);
            const int64_t per_src = cfg.GetIntOr("handshake_rate_per_source", 1), per_all = cfg.GetIntOr("handshake_rate_global", 20);
            if (half_open < 1 || half_open > 1024 || hs_timeout < 1 || hs_timeout > 120 || per_src < 1 || per_src > 1000 || per_all < 1 || per_all > 100000)
                throw ConfigError("max_half_open must be 1..1024, handshake_timeout 1..120, handshake_rate_per_source 1..1000, handshake_rate_global 1..100000");
            fc.max_half_open = static_cast<size_t>(half_open);
            fc.handshake_timeout_ms = static_cast<uint64_t>(hs_timeout) * 1000;
            fc.per_source_rate = static_cast<double>(per_src); fc.per_source_burst = 3.0 * static_cast<double>(per_src);
            fc.global_rate = static_cast<double>(per_all); fc.global_burst = 2.0 * static_cast<double>(per_all);
        }
        protocol::ServerFrontend frontend(fc, NowMs);
        log.Info(std::string("Handshake front door: address-validation cookie ") + (fc.require_cookie ? "REQUIRED" : "DISABLED (amplification protection off!)") +
                 ", max " + std::to_string(fc.max_half_open) + " handshakes in progress, " + std::to_string(cfg.GetIntOr("handshake_timeout", 10)) + " s timeout");
        // Throttled logging for hostile traffic: the 1st, 2nd, 4th, 8th ... event of each kind.
        std::map<std::string, uint64_t> seen;
        auto should_log = [&](const std::string& kind) { uint64_t n = ++seen[kind]; return (n & (n - 1)) == 0; };

        while (!g_stop.load()) {
            frontend.DiscardAllHandshakes();
            std::optional<protocol::EstablishedSession> est;
            std::vector<uint8_t> confirm;
            network::SocketAddress peer{};
            // ---- front door: accept datagrams until one handshake completes ----
            while (!g_stop.load() && !est) {
                auto dg = udp.ReceiveFrom(500);
                frontend.Poll();
                if (!dg) continue;
                auto r = frontend.OnDatagram(dg->sender.ToString(), dg->data);
                for (const auto& rep : r.replies) udp.SendTo(dg->sender, rep);
                switch (r.event) {
                    case protocol::FrontendEvent::kHelloAccepted: log.Info("ClientHello accepted from " + dg->sender.ToString()); break;
                    case protocol::FrontendEvent::kRetrySent: log.Debug("sent address-validation Retry to " + dg->sender.ToString()); break;
                    case protocol::FrontendEvent::kRejected:
                        if (should_log("rejected")) log.Warn("rejecting " + dg->sender.ToString() + ": " + r.detail);
                        break;
                    case protocol::FrontendEvent::kRateLimited: case protocol::FrontendEvent::kBusy:
                        if (should_log(r.detail)) log.Warn("dropping handshake from " + dg->sender.ToString() + ": " + r.detail + " (" + std::to_string(seen[r.detail]) + " so far)");
                        break;
                    case protocol::FrontendEvent::kDropped:
                        if (should_log("dropped")) log.Debug("ignoring datagram from " + dg->sender.ToString() + ": " + r.detail);
                        break;
                    case protocol::FrontendEvent::kEstablished: break;
                }
                if (r.established) { peer = dg->sender; est = std::move(r.established); confirm = r.replies.at(0); }
            }
            if (g_stop.load()) break;
            for (int i = 0; i < 2; ++i) {  // UDP is lossy: repeat the confirmation (client ignores duplicates)
                udp.SendTo(peer, confirm);
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
            }
            const uint64_t sid = est->session_id;
            const uint16_t est_mode = est->kex_mode;
            scfg.kex_mode = est->kex_mode;
            session::Session session(std::move(est->keys), scfg, NowMs);
            log.Info("Session established with " + peer.ToString() + " (session id " + Hex64(sid) + ", " + protocol::KexModeName(est_mode) + ", cipher " + crypto::FindCipher(est->cipher)->name + ", kdf " + crypto::FindKdf(est->kdf)->name + ")");
            log.Info("Re-key policy: every " + std::to_string(interval_s) + " s or " + std::to_string(after_pkts) + " packets; session lifetime " + std::to_string(lifetime_s) + " s");
            auto why = network::RunTunUdpBridge(tun, udp, peer, session, g_stop, g_rekey, log, bridge_opts);
            if (why != network::BridgeExit::kStopRequested) log.Info(std::string("session ") + Hex64(sid) + " ended (" + (why == network::BridgeExit::kPeerClosed ? "peer closed" : session.end_reason()) + "); listening for a new client");
        }
        log.Info("VPN server stopped");
        return EXIT_SUCCESS;
    } catch (const VpnException& e) {
        log.Error(e.what());
        return EXIT_FAILURE;
    }
}
