#include "network/tun_udp_bridge.hpp"
#include <poll.h>
#include <cerrno>
#include <cstring>
#include "common/error.hpp"
namespace qvpn::network {
using protocol::PacketType;
using session::OpenStatus;
namespace {
// Log the 1st, 2nd, 4th, 8th, ... occurrence: an attacker flooding bad packets cannot flood the log.
bool ShouldLog(uint64_t n) { return n != 0 && (n & (n - 1)) == 0; }
}  // namespace
BridgeExit RunTunUdpBridge(TunInterface& tun, UdpSocket& udp, const SocketAddress& peer, session::Session& session,
                           std::atomic<bool>& stop, std::atomic<bool>& rekey_request, logging::Logger& log, const BridgeOptions& options) {
    uint64_t foreign = 0, filtered = 0;
    BridgeExit exit_reason = BridgeExit::kStopRequested;
    auto flush_events = [&] { for (const auto& e : session.TakeEvents()) log.Info(e); };
    auto send_all = [&](const std::vector<std::vector<uint8_t>>& pkts) { for (const auto& p : pkts) udp.SendTo(peer, p); };
    while (!stop.load()) {
        if (rekey_request.exchange(false)) { session.RequestRekey(); log.Info("manual re-key requested"); }
        send_all(session.Poll());
        flush_events();
        if (session.status() != session::SessionStatus::kActive) { exit_reason = BridgeExit::kSessionEnded; break; }
        pollfd fds[2]{};
        fds[0].fd = tun.RawFd(); fds[0].events = POLLIN;
        fds[1].fd = udp.RawFd(); fds[1].events = POLLIN;
        int rc = ::poll(fds, 2, 100);
        if (rc < 0) {
            if (errno == EINTR) continue;
            throw qvpn::NetworkError(std::string("poll() failed: ") + std::strerror(errno));
        }
        if (rc == 0) continue;
        if (fds[0].revents & POLLIN) {
            auto pkt = tun.Read(0);
            if (pkt) udp.SendTo(peer, session.Protect(PacketType::kData, *pkt));
        }
        if (fds[1].revents & POLLIN) {
            auto dg = udp.ReceiveFrom(0);
            if (!dg) continue;
            if (dg->sender != peer) {
                if (ShouldLog(++foreign)) log.Warn("dropping datagram from unexpected source " + dg->sender.ToString() + " (" + std::to_string(foreign) + " so far)");
                continue;
            }
            auto res = session.Open(dg->data);
            send_all(res.replies);
            flush_events();
            if (res.status == OpenStatus::kOk) {
                if (res.type == PacketType::kData) {
                    if (options.inbound_filter) {
                        auto verdict = options.inbound_filter(res.payload);
                        if (verdict != PacketVerdict::kAccept) {
                            if (ShouldLog(++filtered)) log.Warn(std::string("dropping decrypted packet: ") + PacketVerdictName(verdict) + " (" + std::to_string(filtered) + " so far)");
                            continue;
                        }
                    }
                    tun.Write(res.payload);
                } else if (res.type == PacketType::kClose) {
                    log.Info("peer closed the session");
                    exit_reason = BridgeExit::kPeerClosed;
                    break;
                }  // keepalive / re-key messages: consumed by the Session
                continue;
            }
            if (res.status == OpenStatus::kSessionEnded) continue;
            const auto s = session.TotalStats();
            uint64_t n = res.status == OpenStatus::kReplay ? s.replayed : res.status == OpenStatus::kAuthFailed ? s.auth_failed
                       : res.status == OpenStatus::kWrongSession ? s.wrong_session : res.status == OpenStatus::kBadType ? s.bad_type
                       : res.status == OpenStatus::kBadVersion ? s.bad_version : res.status == OpenStatus::kBadEpoch ? s.bad_epoch : s.malformed;
            if (res.status == OpenStatus::kBadType) log.Debug("ignoring non-channel packet (late/duplicate handshake message?)");
            else if (ShouldLog(n)) log.Warn(std::string("dropping packet: ") + session::OpenStatusName(res.status) + " (" + std::to_string(n) + " so far)");
        }
    }
    if (exit_reason != BridgeExit::kPeerClosed) {
        for (int i = 0; i < 2; ++i) {  // best effort, sent twice in case one is lost
            try { udp.SendTo(peer, session.MakeClose()); } catch (const std::exception&) {}
        }
    }
    flush_events();
    const auto s = session.TotalStats();
    log.Info("bridge stopped: sent=" + std::to_string(s.sent) + " received=" + std::to_string(s.received) +
             " dropped=" + std::to_string(s.dropped() + foreign + filtered) + " filtered=" + std::to_string(filtered) +
             " (replayed=" + std::to_string(s.replayed) + " auth_failed=" + std::to_string(s.auth_failed) +
             " rekeys=" + std::to_string(session.completed_rekeys()) + ")");
    return exit_reason;
}
}  // namespace qvpn::network
