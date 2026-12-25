#include "protocol/packet/packet.hpp"
#include "protocol/serialization/byte_io.hpp"
#include "test_helpers/check.hpp"
using namespace qvpn::protocol;
using Bytes = std::vector<uint8_t>;
int main() {
    ByteWriter w;
    w.U8(0xAB); w.U16(0x0102); w.U64(0x0102030405060708ULL);
    w.Bytes({9, 8, 7});
    std::array<uint8_t, 4> arr{1, 2, 3, 4}; w.Array(arr);
    Bytes buf = w.Take();
    CHECK((buf == Bytes{0xAB, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 8, 7, 1, 2, 3, 4}));  // big-endian on the wire
    ByteReader r(buf);
    CHECK(r.U8() == 0xAB && r.U16() == 0x0102 && r.U64() == 0x0102030405060708ULL);
    CHECK((r.Bytes(3) == Bytes{9, 8, 7}));
    CHECK((r.Array<4>() == arr));
    CHECK(r.Remaining() == 0);
    r.ExpectEnd();
    // every truncation point is detected, never read out of bounds
    for (size_t n = 0; n < buf.size(); ++n) {
        Bytes cut(buf.begin(), buf.begin() + static_cast<long>(n));
        bool threw = false;
        try { ByteReader rr(cut); rr.U8(); rr.U16(); rr.U64(); rr.Bytes(3); rr.Array<4>(); } catch (const ParseError&) { threw = true; }
        CHECK(threw);
    }
    // trailing data is detected
    { ByteReader rr(buf); rr.U8(); bool threw = false; try { rr.ExpectEnd(); } catch (const ParseError&) { threw = true; } CHECK(threw); }
    // absurd length request does not overflow
    { ByteReader rr(buf); bool threw = false; try { rr.Bytes(SIZE_MAX); } catch (const ParseError&) { threw = true; } CHECK(threw); }

    // ---- packet header ----
    ByteWriter h;
    WriteHeader(h, PacketType::kData, 0x1122334455667788ULL);
    CHECK(h.data().size() == kHeaderSize);
    CHECK(h.data()[0] == kProtocolVersion && h.data()[1] == 5);
    Bytes hb = h.Take();
    { ByteReader rr(hb); CHECK(ReadExpectedHeader(rr, PacketType::kData) == 0x1122334455667788ULL); }
    { ByteReader rr(hb); bool threw = false; try { ReadExpectedHeader(rr, PacketType::kClose); } catch (const ParseError&) { threw = true; } CHECK(threw); }
    { Bytes bad = hb; bad[0] = static_cast<uint8_t>(kProtocolVersion + 1); ByteReader rr(bad); bool threw = false; try { ReadExpectedHeader(rr, PacketType::kData); } catch (const ParseError&) { threw = true; } CHECK(threw); }
    CHECK(kChannelHeaderSize == kHeaderSize + 2 + 8 && kChannelHeaderSize == 20);
    for (int t = 0; t < 256; ++t) {
        CHECK(IsKnownPacketType(static_cast<uint8_t>(t)) == (t >= 1 && t <= 9));
        CHECK(IsChannelPacketType(static_cast<uint8_t>(t)) == (t >= 5 && t <= 8));
    }
    TEST_PASS("byte_io_packet");
}
