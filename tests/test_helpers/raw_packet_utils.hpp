// Builds minimal IPv4/UDP packets for TUN tests.
#pragma once
#include <arpa/inet.h>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>
namespace qvpn::testutil {
inline uint16_t InternetChecksum(const uint8_t* d, size_t n) {
    uint32_t sum = 0;
    for (size_t i = 0; i + 1 < n; i += 2) sum += (uint32_t(d[i]) << 8) | d[i + 1];
    if (n & 1) sum += uint32_t(d[n - 1]) << 8;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return static_cast<uint16_t>(~sum);
}
inline std::vector<uint8_t> BuildIpv4Udp(const std::string& src, const std::string& dst, uint16_t sport,
                                         uint16_t dport, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> p(28 + payload.size(), 0);
    uint16_t total = static_cast<uint16_t>(p.size());
    p[0] = 0x45; p[2] = total >> 8; p[3] = total & 0xff; p[8] = 64; p[9] = 17;
    in_addr s{}, d{};
    inet_pton(AF_INET, src.c_str(), &s); inet_pton(AF_INET, dst.c_str(), &d);
    std::memcpy(&p[12], &s, 4); std::memcpy(&p[16], &d, 4);
    uint16_t ck = InternetChecksum(p.data(), 20);
    p[10] = ck >> 8; p[11] = ck & 0xff;
    uint16_t ulen = static_cast<uint16_t>(8 + payload.size());
    p[20] = sport >> 8; p[21] = sport & 0xff; p[22] = dport >> 8; p[23] = dport & 0xff;
    p[24] = ulen >> 8; p[25] = ulen & 0xff;  // UDP checksum 0 = "none" (legal over IPv4)
    std::memcpy(&p[28], payload.data(), payload.size());
    return p;
}
}  // namespace qvpn::testutil
