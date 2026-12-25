// network/tun_udp_bridge.hpp - poll-based TUN <-> UDP forwarder on top of a SecureChannel.
// Everything from the network passes through SecureChannel::Open (version, type, session id, replay
// window, AES-GCM tag). Anything that fails is dropped and counted; the loop never dies on bad input.
#pragma once
#include <atomic>
#include "logging/logger.hpp"
#include "network/ip_packet.hpp"
#include "network/tun/tun_interface.hpp"
#include "network/udp/socket_address.hpp"
#include "network/udp/udp_socket.hpp"
#include "session/session.hpp"
namespace qvpn::network {
enum class BridgeExit { kStopRequested, kPeerClosed, kSessionEnded };
// Runs until `stop` is set (sends an authenticated CLOSE to the peer on the way out), the peer sends a valid
// authenticated CLOSE, or the Session ends (lifetime / packet limit / failed re-key: a CLOSE is sent too).
// Re-keying runs inside this loop: `rekey_request` (set e.g. by a SIGUSR1 handler) triggers a manual re-key.
// Packets from any source other than `peer` are dropped.
// Optional: every decrypted DATA payload must pass `inbound_filter` (see ip_packet.hpp) before it reaches the TUN.
struct BridgeOptions {
    PacketFilter inbound_filter;
};
BridgeExit RunTunUdpBridge(TunInterface& tun, UdpSocket& udp, const SocketAddress& peer, session::Session& session,
                           std::atomic<bool>& stop, std::atomic<bool>& rekey_request, logging::Logger& log,
                           const BridgeOptions& options = {});
}  // namespace qvpn::network
