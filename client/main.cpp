// quantum-vpn-client (Phase 13: + crypto agility).
#include <signal.h>
#include <unistd.h>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <iostream>
#include "common/error.hpp"
#include "config/config.hpp"
#include "crypto/symmetric/key_utils.hpp"
#include "logging/logger.hpp"
#include "security/file_security.hpp"
#include "security/process_hardening.hpp"
#include "network/tun/tun_interface.hpp"
#include "network/tun_udp_bridge.hpp"
#include "network/udp/udp_socket.hpp"
#include "protocol/handshake/handshake.hpp"
#include "session/session.hpp"
#include <memory>
#include <optional>
#include <thread>
using namespace qvpn;
namespace {
std::atomic<bool> g_stop{false}, g_rekey{false};
extern "C" void OnSignal(int) { g_stop.store(true); }
extern "C" void OnRekeySignal(int) { g_rekey.store(true); }
uint64_t NowMs() { return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); }
std::string Hex64(uint64_t v) { char b[17]; std::snprintf(b, sizeof b, "%016llx", static_cast<unsigned long long>(v)); return b; }
void Usage() { std::cout << "usage: quantum-vpn-client --config <client.conf>\n"; }
constexpr const char* kPlaceholder = "REPLACE_WITH_YOUR_SERVERS_ML_DSA_65_PUBLIC_KEY_HEX";
using Clock = std::chrono::steady_clock;
}  // namespace
int main(int argc, char** argv) {
    std::string config_path;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--config" && i + 1 < argc) config_path = argv[++i];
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

        std::string key_hex = cfg.GetStringOr("server_public_key_hex", "");
        if (key_hex.empty() || key_hex == kPlaceholder) {
            log.Error("server_public_key_hex is not set. Copy the server's ML-DSA public key from the server's startup log; refusing to connect to an unauthenticated server.");
            return EXIT_FAILURE;
        }
        auto pinned = crypto::HexToBytes(key_hex);
        const auto pinned_sig = crypto::FindSigByPublicKeySize(pinned.size());
        if (!pinned_sig) {
            log.Error("server_public_key_hex has the wrong length (expected 2624, 3904 or 5184 hex characters: an ML-DSA-44, -65 or -87 public key)");
            return EXIT_FAILURE;
        }
        log.Info(std::string("Pinned server key: ") + pinned_sig->name + " (the server must sign with this algorithm)");
        const auto modes = protocol::ParseKexModeList(cfg.GetStringOr("modes", "hybrid"));
        const auto ciphers = crypto::ParseCipherList(cfg.GetStringOr("ciphers", "aes-256-gcm"));
        const auto kdfs = crypto::ParseKdfList(cfg.GetStringOr("kdfs", "hkdf-sha384"));
        const auto server = network::SocketAddress::Resolve(cfg.GetString("server"), static_cast<uint16_t>(cfg.GetInt("port")));

        struct sigaction sa{};
        sa.sa_handler = OnSignal; sigemptyset(&sa.sa_mask); sa.sa_flags = 0;
        sigaction(SIGINT, &sa, nullptr); sigaction(SIGTERM, &sa, nullptr);

        session::SessionConfig scfg;
        scfg.is_client = true;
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
        const bool reconnect = cfg.GetStringOr("reconnect", "no") == "yes";
        struct sigaction su{};
        su.sa_handler = OnRekeySignal; sigemptyset(&su.sa_mask); su.sa_flags = 0;
        sigaction(SIGUSR1, &su, nullptr);  // kill -USR1 <pid>: manual re-key of the current session

        auto udp = network::UdpSocket::CreateEphemeral();
        // One complete handshake attempt; returns the established Session or nullptr (reason already logged).
        auto connect_once = [&]() -> std::unique_ptr<session::Session> {
            protocol::ClientHandshake hs({pinned, modes, ciphers, kdfs});
            log.Info("Connecting to " + server.ToString());
            auto hello = hs.BuildClientHello();

            // Waits up to `ms` for datagrams from the server, calling handler(bytes) until it returns true.
            auto wait_for = [&](int ms, auto&& handler) {
                const auto end = Clock::now() + std::chrono::milliseconds(ms);
                while (!g_stop.load()) {
                    auto left = std::chrono::duration_cast<std::chrono::milliseconds>(end - Clock::now()).count();
                    if (left <= 0) return false;
                    auto dg = udp.ReceiveFrom(static_cast<int>(left));
                    if (dg && dg->sender == server && handler(dg->data)) return true;
                }
                return false;
            };

            // ---- phase A: ClientHello -> ServerHello (retransmit on loss) ----
            std::vector<uint8_t> finish;
            bool saw_bad_signature = false, saw_bad_selection = false;
            bool got_server_hello = false;
            for (int attempt = 0; attempt < 5 && !got_server_hello && !g_stop.load(); ++attempt) {
                udp.SendTo(server, hello);
                got_server_hello = wait_for(1000, [&](const std::vector<uint8_t>& b) {
                    // The server may ask us to prove our address first (Retry, 74 B): repeat the hello with its cookie.
                    if (b.size() == protocol::kRetrySize) {
                        std::vector<uint8_t> new_hello;
                        if (hs.ProcessRetry(b, &new_hello) == protocol::HsError::kNone) { hello = new_hello; udp.SendTo(server, hello); log.Debug("server asked for address validation (Retry); resent the hello with its cookie"); }
                        return false;
                    }
                    auto e = hs.ProcessServerHello(b, &finish);
                    if (e == protocol::HsError::kNone) return true;
                    if (e == protocol::HsError::kSignatureInvalid) saw_bad_signature = true;
                    if (e == protocol::HsError::kSelectionNotOffered) saw_bad_selection = true;
                    log.Debug(std::string("ignoring datagram from server: ") + protocol::HsErrorName(e));
                    return false;  // a forged/garbage packet must not abort the real handshake
                });
            }
            if (g_stop.load()) return nullptr;
            if (!got_server_hello) {
                if (saw_bad_signature) log.Error("SERVER AUTHENTICATION FAILED: signature does not verify against the pinned server key. No keys derived; aborting.");
                else if (saw_bad_selection) log.Error("HANDSHAKE REFUSED: the server selected an algorithm this client did not offer or accept (possible downgrade attempt). No keys derived; aborting.");
                else log.Error("No valid ServerHello received. Is the server reachable, and do client 'modes' and server 'allowed_modes' share a mode?");
                return nullptr;
            }
            log.Info("ML-DSA server authentication successful");

            // ---- phase B: ClientFinish -> ServerConfirm (key confirmation) ----
            bool confirmed = false;
            for (int attempt = 0; attempt < 5 && !confirmed && !g_stop.load(); ++attempt) {
                udp.SendTo(server, finish);
                confirmed = wait_for(1000, [&](const std::vector<uint8_t>& b) {
                    std::vector<uint8_t> again;
                    if (hs.ProcessServerHello(b, &again) == protocol::HsError::kNone) return false;  // duplicate ServerHello
                    return hs.ProcessServerConfirm(b) == protocol::HsError::kNone;
                });
            }
            if (!confirmed) { if (!g_stop.load()) log.Error("Handshake confirmation failed: the server did not prove it derived the same keys. Aborting."); return nullptr; }
            const uint64_t sid = hs.SessionId();
            log.Info("Session established (session id " + Hex64(sid) + ", " + protocol::KexModeName(hs.SelectedKexMode()) + ", cipher " + crypto::FindCipher(hs.SelectedCipher())->name + ", kdf " + crypto::FindKdf(hs.SelectedKdf())->name + ", handshake confirmed by both sides)");
            scfg.kex_mode = static_cast<uint16_t>(hs.SelectedKexMode());
            return std::make_unique<session::Session>(hs.TakeChannelKeys(), scfg, NowMs);

        };

        network::BridgeOptions bridge_opts;
        bridge_opts.inbound_filter = network::MakeClientIngressFilter(cfg.GetStringOr("tun_address", "10.8.0.2"));
        std::optional<network::TunInterface> tun;
        for (;;) {
            auto session = connect_once();
            if (!session) {
                if (g_stop.load() || !tun) return EXIT_FAILURE;  // first attempt failing is fatal; later ones are retried
                std::this_thread::sleep_for(std::chrono::seconds(2));
                continue;
            }
            if (!tun) {  // the TUN is created once and stays up across reconnects
                tun.emplace(network::TunInterface::Create(cfg.GetStringOr("tun_name", "qvpn1")));
                tun->SetIPv4Address(cfg.GetStringOr("tun_address", "10.8.0.2"), static_cast<int>(cfg.GetIntOr("tun_prefix", 24)));
                tun->SetMtu(static_cast<int>(cfg.GetIntOr("mtu", network::kDefaultTunMtu)));
                tun->SetUp();
                log.Info("TUN interface " + tun->Name() + " is up");
                if (!run_as_user.empty()) { security::DropPrivileges(run_as_user); log.Info("dropped privileges to user '" + run_as_user + "' (no_new_privs set)"); }
                else if (::geteuid() == 0) log.Warn("running as root without run_as_user; the daemon keeps full privileges");
            }
            log.Info("Re-key policy: every " + std::to_string(interval_s) + " s or " + std::to_string(after_pkts) + " packets; session lifetime " + std::to_string(lifetime_s) + " s");
            auto why = network::RunTunUdpBridge(*tun, udp, server, *session, g_stop, g_rekey, log, bridge_opts);
            if (why == network::BridgeExit::kPeerClosed) log.Info("server closed the session");
            else if (why == network::BridgeExit::kSessionEnded) log.Info("session ended: " + session->end_reason());
            if (why == network::BridgeExit::kStopRequested || !reconnect || g_stop.load()) break;
            log.Info("reconnecting (reconnect = yes)");
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
        log.Info("VPN client stopped");
        return EXIT_SUCCESS;
    } catch (const VpnException& e) {
        log.Error(e.what());
        return EXIT_FAILURE;
    }
}
