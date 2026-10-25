/*
 * Read-only ABI probe for SystemExtendedHandleInformation. The native query
 * returns system-wide handle metadata; this test only verifies a handle it
 * opened in its own process. It never opens or reads LSASS memory.
 * Exit 77 means the native query is unavailable in this environment.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <Windows.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <limits>
#include <vector>

#include "lsass_handle_state.h"

namespace {

using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004U);
constexpr LONG kStatusBufferTooSmall = static_cast<LONG>(0xC0000023U);
constexpr size_t kInitialCapacity = 1024 * 1024;
constexpr size_t kMaxCapacity = 64 * 1024 * 1024;
constexpr unsigned kMaxAttempts = 8;

int Skip(const char* reason) {
    std::cout << "SKIP: " << reason << '\n';
    return 77;
}

} // namespace

int main() {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) return Skip("ntdll.dll unavailable");
    auto query = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(ntdll, "NtQuerySystemInformation"));
    if (query == nullptr)
        return Skip("NtQuerySystemInformation export unavailable");

    HANDLE selfHandle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                    GetCurrentProcessId());
    if (selfHandle == nullptr) {
        std::cout << "SKIP: OpenProcess(self) error=" << GetLastError() << '\n';
        return 77;
    }

    std::vector<unsigned char> buffer(kInitialCapacity);
    ULONG returnedLength = 0;
    LONG status = 0;
    bool completed = false;
    for (unsigned attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (buffer.size() > std::numeric_limits<ULONG>::max()) {
            CloseHandle(selfHandle);
            std::cerr << "FAIL: capacity exceeds ULONG\n";
            return 1;
        }
        returnedLength = 0;
        status = query(kSystemExtendedHandleInformation, buffer.data(),
                       static_cast<ULONG>(buffer.size()), &returnedLength);
        if (status >= 0) {
            completed = true;
            break;
        }
        if (status != kStatusInfoLengthMismatch &&
            status != kStatusBufferTooSmall) {
            const DWORD error = GetLastError();
            CloseHandle(selfHandle);
            std::cout << "SKIP: native query status=0x" << std::hex
                      << static_cast<uint32_t>(status) << std::dec
                      << " win32=" << error << '\n';
            return 77;
        }

        size_t next = std::max(buffer.size() * 2,
                               static_cast<size_t>(returnedLength));
        if (next <= buffer.size() || next > kMaxCapacity) {
            CloseHandle(selfHandle);
            std::cerr << "FAIL: snapshot exceeds bounded probe capacity\n";
            return 1;
        }
        buffer.resize(next);
    }

    if (!completed) {
        CloseHandle(selfHandle);
        std::cout << "SKIP: snapshot did not stabilize within bounded retries\n";
        return 77;
    }

    if (returnedLength > buffer.size()) {
        CloseHandle(selfHandle);
        std::cerr << "FAIL: successful query returned length beyond capacity\n";
        return 1;
    }

    std::vector<edr::ExtendedHandleRecord> records;
    const bool parsed = edr::ParseExtendedHandleSnapshot(
        buffer.data(), returnedLength, buffer.size(), buffer.size(), records);
    if (returnedLength >= sizeof(edr::NativeExtendedHandleHeader)) {
        edr::NativeExtendedHandleHeader header{};
        std::memcpy(&header, buffer.data(), sizeof(header));
        const size_t expected = sizeof(header) +
                                static_cast<size_t>(header.numberOfHandles) *
                                    sizeof(edr::NativeExtendedHandleEntry);
        std::cout << "ABI: status=0x" << std::hex
                  << static_cast<uint32_t>(status) << std::dec
                  << " returned=" << returnedLength
                  << " capacity=" << buffer.size()
                  << " count=" << header.numberOfHandles
                  << " computed=" << expected
                  << " trailing="
                  << (expected <= returnedLength ? returnedLength - expected
                                                 : 0)
                  << '\n';
    }
    if (!parsed) {
        CloseHandle(selfHandle);
        std::cerr << "FAIL: production parser rejected successful native snapshot\n";
        return 1;
    }

    const uintptr_t selfPid = static_cast<uintptr_t>(GetCurrentProcessId());
    const uintptr_t selfValue = reinterpret_cast<uintptr_t>(selfHandle);
    const auto found = std::find_if(records.begin(), records.end(),
                                    [=](const auto& record) {
        return record.processId == selfPid && record.handleValue == selfValue;
    });
    CloseHandle(selfHandle);
    if (found == records.end()) {
        std::cerr << "FAIL: opened self handle not found in parsed snapshot\n";
        return 1;
    }
    std::cout << "PASS: native extended-handle ABI parsed; self handle found\n";
    return 0;
}
