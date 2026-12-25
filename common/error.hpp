// common/error.hpp - shared exception hierarchy. Messages must NEVER contain secrets.
#pragma once
#include <stdexcept>
#include <string>
namespace qvpn {
class VpnException : public std::runtime_error {
public: explicit VpnException(const std::string& m) : std::runtime_error(m) {} };
class ConfigError : public VpnException {
public: explicit ConfigError(const std::string& m) : VpnException("config error: " + m) {} };
class NetworkError : public VpnException {
public: explicit NetworkError(const std::string& m) : VpnException("network error: " + m) {} };
class CryptoError : public VpnException {
public: explicit CryptoError(const std::string& m) : VpnException("crypto error: " + m) {} };
class ProtocolError : public VpnException {
public: explicit ProtocolError(const std::string& m) : VpnException("protocol error: " + m) {} };
}  // namespace qvpn
