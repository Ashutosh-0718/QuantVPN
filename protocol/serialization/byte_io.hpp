// protocol/serialization/byte_io.hpp - bounds-checked big-endian reader/writer.
// ByteReader throws ParseError on ANY out-of-bounds read; parsers catch it and report "malformed".
#pragma once
#include <array>
#include <cstdint>
#include <stdexcept>
#include <utility>
#include <vector>
namespace qvpn::protocol {
struct ParseError : std::runtime_error {
    ParseError() : std::runtime_error("malformed message") {}
};
class ByteWriter {
public:
    void U8(uint8_t v) { buf_.push_back(v); }
    void U16(uint16_t v) { buf_.push_back(static_cast<uint8_t>(v >> 8)); buf_.push_back(static_cast<uint8_t>(v)); }
    void U64(uint64_t v) { for (int i = 7; i >= 0; --i) buf_.push_back(static_cast<uint8_t>(v >> (8 * i))); }
    void Bytes(const std::vector<uint8_t>& b) { buf_.insert(buf_.end(), b.begin(), b.end()); }
    template <size_t N> void Array(const std::array<uint8_t, N>& a) { buf_.insert(buf_.end(), a.begin(), a.end()); }
    const std::vector<uint8_t>& data() const { return buf_; }
    std::vector<uint8_t> Take() { return std::move(buf_); }
private:
    std::vector<uint8_t> buf_;
};
class ByteReader {
public:
    explicit ByteReader(const std::vector<uint8_t>& d) : d_(d) {}
    uint8_t U8() { Need(1); return d_[pos_++]; }
    uint16_t U16() { Need(2); uint16_t v = static_cast<uint16_t>((d_[pos_] << 8) | d_[pos_ + 1]); pos_ += 2; return v; }
    uint64_t U64() { Need(8); uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | d_[pos_++]; return v; }
    std::vector<uint8_t> Bytes(size_t n) { Need(n); std::vector<uint8_t> o(d_.begin() + pos_, d_.begin() + pos_ + n); pos_ += n; return o; }
    template <size_t N> std::array<uint8_t, N> Array() { Need(N); std::array<uint8_t, N> o{}; for (size_t i = 0; i < N; ++i) o[i] = d_[pos_++]; return o; }
    size_t Remaining() const { return d_.size() - pos_; }
    size_t Position() const { return pos_; }
    void ExpectEnd() const { if (pos_ != d_.size()) throw ParseError(); }
    bool AtEnd() const { return pos_ == d_.size(); }
private:
    void Need(size_t n) const { if (n > d_.size() - pos_) throw ParseError(); }
    const std::vector<uint8_t>& d_;
    size_t pos_ = 0;
};
}  // namespace qvpn::protocol
