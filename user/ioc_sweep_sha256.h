/*
 * ioc_sweep_sha256.h - Small streaming wrapper over Windows CNG SHA-256.
 *
 * Cryptographic primitives are provided by BCrypt; this class only owns the
 * provider/hash handles and formats the resulting digest as lowercase hex.
 */
#ifndef EDR_IOC_SWEEP_SHA256_H
#define EDR_IOC_SWEEP_SHA256_H

#include <windows.h>
#include <bcrypt.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#pragma comment(lib, "bcrypt.lib")

namespace edr {
namespace iocsha256 {

class Sha256 {
public:
    Sha256() { Reset(); }
    ~Sha256() { Close(); }

    Sha256(const Sha256&) = delete;
    Sha256& operator=(const Sha256&) = delete;

    bool Reset() {
        Close();
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM,
                                        nullptr, 0) < 0) {
            return false;
        }
        DWORD objectBytes = 0;
        DWORD received = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_OBJECT_LENGTH,
                              reinterpret_cast<PUCHAR>(&objectBytes),
                              sizeof(objectBytes), &received, 0) < 0 ||
            objectBytes == 0) {
            Close();
            return false;
        }
        object_.resize(objectBytes);
        if (BCryptCreateHash(algorithm_, &hash_, object_.data(), objectBytes,
                             nullptr, 0, 0) < 0) {
            Close();
            return false;
        }
        valid_ = true;
        return true;
    }

    bool Update(const uint8_t* data, size_t length) {
        if (!valid_ || (length != 0 && data == nullptr)) return false;
        while (length != 0) {
            constexpr ULONG kMaxChunk = static_cast<ULONG>(0xffffffffu);
            const ULONG chunk = length > static_cast<size_t>(kMaxChunk)
                ? kMaxChunk : static_cast<ULONG>(length);
            if (BCryptHashData(hash_, const_cast<PUCHAR>(data), chunk, 0) < 0) {
                valid_ = false;
                return false;
            }
            data += chunk;
            length -= chunk;
        }
        return true;
    }

    bool Final(uint8_t digest[32]) {
        if (!valid_ || digest == nullptr) return false;
        DWORD hashBytes = 0;
        DWORD received = 0;
        if (BCryptGetProperty(algorithm_, BCRYPT_HASH_LENGTH,
                              reinterpret_cast<PUCHAR>(&hashBytes),
                              sizeof(hashBytes), &received, 0) < 0 ||
            hashBytes != 32 ||
            BCryptFinishHash(hash_, digest, hashBytes, 0) < 0) {
            valid_ = false;
            return false;
        }
        valid_ = false;
        return true;
    }

    bool valid() const { return valid_; }

    static std::string Hex(const uint8_t digest[32]) {
        static const char digits[] = "0123456789abcdef";
        std::string out(64, '0');
        for (size_t i = 0; i < 32; ++i) {
            out[i * 2] = digits[digest[i] >> 4];
            out[i * 2 + 1] = digits[digest[i] & 0x0f];
        }
        return out;
    }

private:
    void Close() {
        valid_ = false;
        if (hash_ != nullptr) {
            BCryptDestroyHash(hash_);
            hash_ = nullptr;
        }
        if (algorithm_ != nullptr) {
            BCryptCloseAlgorithmProvider(algorithm_, 0);
            algorithm_ = nullptr;
        }
        object_.clear();
    }

    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    std::vector<uint8_t> object_;
    bool valid_ = false;
};

} /* namespace iocsha256 */
} /* namespace edr */

#endif /* EDR_IOC_SWEEP_SHA256_H */
