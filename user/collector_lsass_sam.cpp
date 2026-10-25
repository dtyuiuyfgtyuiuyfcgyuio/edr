/* Observe live process handles that currently grant PROCESS_VM_READ to LSASS.
 * A handle observation does not prove that process memory was read. */
#include "collector_lsass_sam.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <tlhelp32.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <limits>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_runtime_health.h"
#include "edr_event.h"
#include "event_bus.h"
#include "lsass_handle_state.h"
#include "process_access.h"

namespace edr {
namespace {

using NtQuerySystemInformationFn = LONG(NTAPI*)(ULONG, PVOID, ULONG, PULONG);
using NtQueryObjectFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);
using CompareObjectHandlesFn = BOOL(WINAPI*)(HANDLE, HANDLE);
constexpr ULONG kSystemExtendedHandleInformation = 64;
constexpr ULONG kObjectBasicInformation = 0;
constexpr LONG kStatusInfoLengthMismatch = static_cast<LONG>(0xC0000004U);
constexpr LONG kStatusBufferTooSmall = static_cast<LONG>(0xC0000023U);
constexpr size_t kInitialSnapshotBytes = 1024 * 1024;
constexpr size_t kMaxSnapshotBytes = 64 * 1024 * 1024;
constexpr unsigned kSnapshotAttempts = 8;
constexpr size_t kMaxSnapshotEntries =
    (kMaxSnapshotBytes - sizeof(NativeExtendedHandleHeader)) /
    sizeof(NativeExtendedHandleEntry);
constexpr size_t kDedupCapacity = 65536;
constexpr DWORD kLsassAccessStrict = PROCESS_VM_READ;

struct PublicObjectBasicInformation {
    ULONG attributes;
    ACCESS_MASK grantedAccess;
    ULONG handleCount;
    ULONG pointerCount;
    ULONG reserved[10];
};

using NativeHandle = std::uintptr_t;

class ScopedHandle {
public:
    ScopedHandle() = default;
    ScopedHandle(NativeHandle value, std::function<void(NativeHandle)> close)
        : value_(value), close_(std::move(close)) {}
    ~ScopedHandle() { reset(); }
    ScopedHandle(const ScopedHandle&) = delete;
    ScopedHandle& operator=(const ScopedHandle&) = delete;
    ScopedHandle(ScopedHandle&& other) noexcept
        : value_(other.value_), close_(std::move(other.close_)) {
        other.value_ = 0;
    }
    ScopedHandle& operator=(ScopedHandle&& other) noexcept {
        if (this != &other) {
            reset();
            value_ = other.value_;
            close_ = std::move(other.close_);
            other.value_ = 0;
        }
        return *this;
    }
    NativeHandle get() const noexcept { return value_; }
    explicit operator bool() const noexcept { return value_ != 0; }
    void reset() noexcept {
        if (value_ != 0 && close_) close_(value_);
        value_ = 0;
    }

private:
    NativeHandle value_ = 0;
    std::function<void(NativeHandle)> close_;
};

std::string WideToUtf8(const wchar_t* text, size_t length) {
    if (text == nullptr || length == 0 || length > INT_MAX) return {};
    const int needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text,
                                           static_cast<int>(length), nullptr, 0,
                                           nullptr, nullptr);
    if (needed <= 0) return {};
    std::string result(static_cast<size_t>(needed), '\0');
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text,
                            static_cast<int>(length), result.data(), needed,
                            nullptr, nullptr) != needed)
        return {};
    return result;
}

std::string QueryProcessImage(HANDLE process) {
    std::vector<wchar_t> path(32768);
    DWORD size = static_cast<DWORD>(path.size());
    if (!QueryFullProcessImageNameW(process, 0, path.data(), &size)) return {};
    return WideToUtf8(path.data(), size);
}

std::wstring BaseName(std::wstring path) {
    const size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) path.erase(0, slash + 1);
    std::transform(path.begin(), path.end(), path.begin(), towlower);
    return path;
}

std::string BaseNameUtf8(std::string path) {
    const size_t slash = path.find_last_of("\\/");
    if (slash != std::string::npos) path.erase(0, slash + 1);
    std::transform(path.begin(), path.end(), path.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return path;
}

bool IsExcludedSource(const std::wstring& name) {
    static const wchar_t* const names[] = {
        L"lsass.exe", L"csrss.exe", L"services.exe", L"smss.exe",
        L"wininit.exe", L"winlogon.exe", L"svchost.exe"};
    return std::find_if(std::begin(names), std::end(names),
                        [&name](const wchar_t* candidate) {
                            return name == candidate;
                        }) != std::end(names);
}

NtQuerySystemInformationFn GetNtQuerySystemInformation() {
    static const auto function = reinterpret_cast<NtQuerySystemInformationFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
                       "NtQuerySystemInformation"));
    return function;
}

NtQueryObjectFn GetNtQueryObject() {
    static const auto function = reinterpret_cast<NtQueryObjectFn>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryObject"));
    return function;
}

CompareObjectHandlesFn GetCompareObjectHandles() {
    static const auto function = reinterpret_cast<CompareObjectHandlesFn>(
        GetProcAddress(GetModuleHandleW(L"kernelbase.dll"),
                       "CompareObjectHandles"));
    return function;
}

bool CaptureExtendedHandleSnapshot(std::vector<unsigned char>& buffer,
                                   size_t& returnedLength,
                                   LONG& nativeStatus) {
    const auto query = GetNtQuerySystemInformation();
    if (query == nullptr) return false;

    buffer.assign(kInitialSnapshotBytes, 0);
    ULONG nativeLength = 0;
    for (unsigned attempt = 0; attempt < kSnapshotAttempts; ++attempt) {
        if (buffer.size() > std::numeric_limits<ULONG>::max()) return false;
        nativeLength = 0;
        nativeStatus = query(kSystemExtendedHandleInformation, buffer.data(),
                             static_cast<ULONG>(buffer.size()), &nativeLength);
        if (nativeStatus >= 0) {
            returnedLength = nativeLength;
            return returnedLength <= buffer.size();
        }
        if (nativeStatus != kStatusInfoLengthMismatch &&
            nativeStatus != kStatusBufferTooSmall)
            return false;

        const size_t reported = nativeLength;
        const size_t doubled = buffer.size() > kMaxSnapshotBytes / 2
                                   ? kMaxSnapshotBytes
                                   : buffer.size() * 2;
        const size_t next = (std::max)(reported, doubled);
        if (next <= buffer.size() || next > kMaxSnapshotBytes) return false;
        buffer.resize(next);
    }
    return false;
}

bool QueryGrantedAccess(HANDLE handle, uint32_t& access) {
    const auto query = GetNtQueryObject();
    if (query == nullptr) return false;
    PublicObjectBasicInformation info{};
    ULONG returned = 0;
    const LONG status = query(handle, kObjectBasicInformation, &info,
                              sizeof(info), &returned);
    if (status < 0 || returned < sizeof(info)) return false;
    access = info.grantedAccess;
    return true;
}

bool ReadNativeProcessList(std::vector<LsassHandleProcessRecord>& processes,
                           uint32_t& lsassPid) {
    processes.clear();
    lsassPid = 0;
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;

    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    if (!Process32FirstW(snapshot, &entry)) {
        CloseHandle(snapshot);
        return false;
    }
    BOOL next = TRUE;
    while (next) {
        LsassHandleProcessRecord record;
        record.pid = entry.th32ProcessID;
        record.imageName = entry.szExeFile;
        if (BaseName(record.imageName) == L"lsass.exe") lsassPid = record.pid;
        processes.push_back(std::move(record));
        entry.dwSize = sizeof(entry);
        SetLastError(ERROR_SUCCESS);
        next = Process32NextW(snapshot, &entry);
    }
    const DWORD lastError = GetLastError();
    CloseHandle(snapshot);
    return lastError == ERROR_NO_MORE_FILES && lsassPid != 0;
}

bool NativeQueryProcessStartTime(NativeHandle process, uint64_t& startTime100ns) {
    startTime100ns = 0;
    FILETIME creation = {}, exit = {}, kernel = {}, user = {};
    if (!GetProcessTimes(reinterpret_cast<HANDLE>(process), &creation, &exit,
                         &kernel, &user))
        return false;
    startTime100ns = (static_cast<uint64_t>(creation.dwHighDateTime) << 32) |
                     creation.dwLowDateTime;
    return startTime100ns != 0;
}

uint64_t NativeWallClock100ns() {
    FILETIME now{};
    GetSystemTimePreciseAsFileTime(&now);
    return (static_cast<uint64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;
}

LsassSamCollectorDependencies MakeNativeDependencies() {
    LsassSamCollectorDependencies dependencies;
    dependencies.readProcessList = ReadNativeProcessList;
    dependencies.captureHandleSnapshot =
        [](std::vector<unsigned char>& bytes, size_t& returned) {
            LONG status = 0;
            return CaptureExtendedHandleSnapshot(bytes, returned, status);
        };
    dependencies.openProcess = [](uint32_t pid, uint32_t access) {
        return reinterpret_cast<NativeHandle>(OpenProcess(access, FALSE, pid));
    };
    dependencies.closeHandle = [](NativeHandle handle) {
        CloseHandle(reinterpret_cast<HANDLE>(handle));
    };
    dependencies.duplicateSameAccess = [](NativeHandle source,
                                          NativeHandle sourceValue,
                                          NativeHandle& duplicate) {
        HANDLE copied = nullptr;
        if (!DuplicateHandle(reinterpret_cast<HANDLE>(source),
                             reinterpret_cast<HANDLE>(sourceValue),
                             GetCurrentProcess(), &copied, 0, FALSE,
                             DUPLICATE_SAME_ACCESS))
            return false;
        duplicate = reinterpret_cast<NativeHandle>(copied);
        return true;
    };
    dependencies.queryGrantedAccess = [](NativeHandle handle, uint32_t& access) {
        return QueryGrantedAccess(reinterpret_cast<HANDLE>(handle), access);
    };
    dependencies.queryProcessStartTime = NativeQueryProcessStartTime;
    dependencies.queryProcessImage = [](NativeHandle handle) {
        return QueryProcessImage(reinterpret_cast<HANDLE>(handle));
    };
    dependencies.compareObjectsAvailable = [] {
        return GetCompareObjectHandles() != nullptr;
    };
    dependencies.compareObjects = [](NativeHandle left, NativeHandle right) {
        const auto compare = GetCompareObjectHandles();
        if (compare == nullptr) return LsassObjectCompareResult::Unavailable;
        SetLastError(ERROR_SUCCESS);
        if (compare(reinterpret_cast<HANDLE>(left),
                    reinterpret_cast<HANDLE>(right)))
            return LsassObjectCompareResult::Same;
        return GetLastError() == ERROR_NOT_SAME_OBJECT
                   ? LsassObjectCompareResult::Different
                   : LsassObjectCompareResult::Unavailable;
    };
    dependencies.currentProcessId = GetCurrentProcessId;
    dependencies.wallClock100ns = NativeWallClock100ns;
    dependencies.steadyNow = [] { return std::chrono::steady_clock::now(); };
    return dependencies;
}

bool DependenciesComplete(const LsassSamCollectorDependencies& dependencies) {
    return dependencies.readProcessList && dependencies.captureHandleSnapshot &&
           dependencies.openProcess && dependencies.closeHandle &&
           dependencies.duplicateSameAccess && dependencies.queryGrantedAccess &&
           dependencies.queryProcessStartTime && dependencies.queryProcessImage &&
           dependencies.compareObjectsAvailable && dependencies.compareObjects &&
           dependencies.currentProcessId && dependencies.wallClock100ns &&
           dependencies.steadyNow;
}

} // namespace

class LsassSamCollector final : public ICollector {
public:
    LsassSamCollector(uint32_t pollMs, uint32_t dedupMs,
                      LsassSamCollectorDependencies dependencies)
        : pollMs_((std::max)(1u, pollMs)),
          dependencies_(std::move(dependencies)),
          observationState_(kDedupCapacity,
                            std::chrono::milliseconds(dedupMs)) {}
    ~LsassSamCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (worker_.joinable()) return bus_ == bus && bus != nullptr;
        if (bus == nullptr || !DependenciesComplete(dependencies_)) return false;
        bus_ = bus;
        stop_.store(false);
        try {
            worker_ = std::thread([this] { Loop(); });
        } catch (...) {
            bus_ = nullptr;
            health_.RecordSourceError();
            return false;
        }
        return true;
    }

    void Stop() override {
        // Synchronize with the wait predicate so notification cannot be lost
        // between checking the predicate and entering a long polling wait.
        {
            std::lock_guard<std::mutex> lock(wakeMutex_);
            stop_.store(true);
        }
        wake_.notify_all();
        if (worker_.joinable()) worker_.join();
        bus_ = nullptr;
    }

    CollectorHealthSnapshot GetHealthSnapshot() const override {
        auto sample = health_.Snapshot();
        sample.counters["extended_handle_snapshot_valid"] =
            snapshotSourceAvailable_.load() ? 1 : 0;
        sample.counters["protected_target_visibility_verified"] = 0;
        sample.counters["target_identity_available"] =
            targetIdentityAvailable_.load() ? 1 : 0;
        sample.counters["snapshot_source_available"] =
            snapshotSourceAvailable_.load() ? 1 : 0;
        sample.counters["snapshot_parse_failures"] = parseFailures_.load();
        sample.counters["snapshot_successes"] = snapshotSuccesses_.load();
        sample.counters["process_list_failures"] = processListFailures_.load();
        sample.counters["native_snapshot_failures"] = nativeSnapshotFailures_.load();
        sample.counters["snapshot_type_probe_failures"] = typeProbeFailures_.load();
        sample.counters["candidate_handles"] = candidateHandles_.load();
        sample.counters["target_compare_mismatch"] = targetCompareMismatch_.load();
        sample.counters["source_process_open_unavailable"] =
            sourceProcessOpenUnavailable_.load();
        sample.counters["duplicate_handle_unavailable"] =
            duplicateHandleUnavailable_.load();
        sample.counters["handle_access_query_unavailable"] =
            handleAccessQueryUnavailable_.load();
        sample.counters["target_query_unavailable"] = targetQueryUnavailable_.load();
        sample.counters["compare_object_unavailable"] = compareObjectUnavailable_.load();
        sample.counters["lsass_instance_identity_unavailable"] =
            lsassIdentityUnavailable_.load();
        sample.counters["unknown_identity_observations"] = unknownIdentity_.load();
        sample.counters["dedup_suppressed"] = dedupSuppressed_.load();
        {
            std::lock_guard<std::mutex> lock(observationStateMutex_);
            sample.counters["dedup_evicted"] = observationState_.EvictionCount();
            sample.counters["dedup_state_entries"] = observationState_.StateCount();
        }
        /* System handle enumeration does not prove visibility into PPL targets. */
        if (sample.running && snapshotSourceAvailable_.load())
            sample.state = "coverage_degraded";
        return sample;
    }

private:
    struct ProcessRecord {
        std::wstring imageName;
    };

    void Loop() {
        health_.WorkerStarted();
        while (!stop_.load()) {
            try {
                Poll();
            } catch (...) {
                snapshotSourceAvailable_.store(false);
                targetIdentityAvailable_.store(false);
                health_.RecordSourceError();
            }
            std::unique_lock<std::mutex> lock(wakeMutex_);
            wake_.wait_for(lock, std::chrono::milliseconds(pollMs_),
                           [this] { return stop_.load(); });
        }
        health_.WorkerStopped();
    }

    bool FindProbeObjectType(
        const std::vector<ExtendedHandleRecord>& records, uint32_t probePid,
        NativeHandle probeHandle, uint16_t& objectType) const {
        bool found = false;
        objectType = 0;
        for (const auto& record : records) {
            if (record.processId != probePid || record.handleValue != probeHandle)
                continue;
            if (found || record.objectTypeIndex == 0) return false;
            found = true;
            objectType = record.objectTypeIndex;
        }
        return found && objectType != 0;
    }

    void Poll() {
        std::vector<LsassHandleProcessRecord> processRows;
        uint32_t lsassPid = 0;
        if (!dependencies_.readProcessList(processRows, lsassPid)) {
            processListFailures_.fetch_add(1);
            health_.RecordSourceError();
            snapshotSourceAvailable_.store(false);
            targetIdentityAvailable_.store(false);
            return;
        }
        std::map<uint32_t, ProcessRecord> processes;
        for (const auto& row : processRows)
            processes.emplace(row.pid, ProcessRecord{BaseName(row.imageName)});

        ScopedHandle lsass(dependencies_.openProcess(
                               lsassPid, PROCESS_QUERY_LIMITED_INFORMATION),
                           dependencies_.closeHandle);
        uint64_t lsassStartTime = 0;
        std::string lsassImage;
        bool lsassIdentityKnown = static_cast<bool>(lsass) &&
            dependencies_.queryProcessStartTime(lsass.get(), lsassStartTime);
        if (lsassIdentityKnown) {
            lsassImage = dependencies_.queryProcessImage(lsass.get());
            lsassIdentityKnown = !lsassImage.empty() &&
                                 BaseNameUtf8(lsassImage) == "lsass.exe";
        }
        if (!lsassIdentityKnown) lsassIdentityUnavailable_.fetch_add(1);

        const uint32_t currentPid = dependencies_.currentProcessId();
        ScopedHandle selfProbe;
        NativeHandle probeHandle = lsass.get();
        // The LSASS handle is opened into this process, so its owner in the
        // system handle table is currentPid, not lsassPid.
        uint32_t probePid = currentPid;
        if (!probeHandle) {
            selfProbe = ScopedHandle(dependencies_.openProcess(
                                        currentPid,
                                        PROCESS_QUERY_LIMITED_INFORMATION),
                                    dependencies_.closeHandle);
            probeHandle = selfProbe.get();
        }
        if (!probeHandle) {
            typeProbeFailures_.fetch_add(1);
            health_.RecordParseError();
            health_.RecordSourceError();
            snapshotSourceAvailable_.store(false);
            targetIdentityAvailable_.store(false);
            return;
        }

        std::vector<unsigned char> bytes;
        size_t returnedLength = 0;
        if (!dependencies_.captureHandleSnapshot(bytes, returnedLength)) {
            nativeSnapshotFailures_.fetch_add(1);
            health_.RecordSourceError();
            snapshotSourceAvailable_.store(false);
            targetIdentityAvailable_.store(false);
            return; // A failed query never reuses a previous snapshot.
        }

        std::vector<ExtendedHandleRecord> handles;
        if (!ParseExtendedHandleSnapshot(bytes.data(), returnedLength,
                                         bytes.size(), kMaxSnapshotEntries,
                                         handles)) {
            health_.RecordParseError();
            health_.RecordSourceError();
            parseFailures_.fetch_add(1);
            snapshotSourceAvailable_.store(false);
            targetIdentityAvailable_.store(false);
            return;
        }

        uint16_t processObjectType = 0;
        if (!FindProbeObjectType(handles, probePid, probeHandle,
                                 processObjectType)) {
            typeProbeFailures_.fetch_add(1);
            health_.RecordParseError();
            health_.RecordSourceError();
            snapshotSourceAvailable_.store(false);
            targetIdentityAvailable_.store(false);
            return;
        }

        health_.RecordSnapshotSuccess();
        snapshotSuccesses_.fetch_add(1);
        snapshotSourceAvailable_.store(true);
        const bool compareAvailable = dependencies_.compareObjectsAvailable();
        targetIdentityAvailable_.store(lsassIdentityKnown && compareAvailable);
        if (!compareAvailable)
            compareObjectUnavailable_.fetch_add(1);

        std::map<uint32_t, ScopedHandle> sourceHandles;
        for (const auto& handle : handles) {
            if (handle.objectTypeIndex != processObjectType) continue;
            if (handle.processId == 0 || handle.processId == 4 ||
                handle.processId > MAXDWORD)
                continue;
            const uint32_t sourcePid = static_cast<uint32_t>(handle.processId);
            if (sourcePid == lsassPid || sourcePid == currentPid) continue;
            const auto process = processes.find(sourcePid);
            if (process == processes.end() ||
                IsExcludedSource(process->second.imageName))
                continue;
            if ((handle.grantedAccess & kLsassAccessStrict) != kLsassAccessStrict)
                continue;

            auto source = sourceHandles.find(sourcePid);
            if (source == sourceHandles.end()) {
                ScopedHandle opened(dependencies_.openProcess(
                                        sourcePid,
                                        PROCESS_DUP_HANDLE |
                                            PROCESS_QUERY_LIMITED_INFORMATION),
                                    dependencies_.closeHandle);
                source = sourceHandles.emplace(sourcePid, std::move(opened)).first;
                if (!source->second)
                    sourceProcessOpenUnavailable_.fetch_add(1);
            }
            if (!source->second) continue;

            NativeHandle duplicateValue = 0;
            if (!dependencies_.duplicateSameAccess(
                    source->second.get(), handle.handleValue, duplicateValue)) {
                duplicateHandleUnavailable_.fetch_add(1);
                continue;
            }
            ScopedHandle duplicate(duplicateValue, dependencies_.closeHandle);

            uint32_t currentAccess = 0;
            if (!dependencies_.queryGrantedAccess(duplicate.get(), currentAccess)) {
                handleAccessQueryUnavailable_.fetch_add(1);
                continue;
            }
            if ((currentAccess & kLsassAccessStrict) != kLsassAccessStrict)
                continue;

            if (!lsassIdentityKnown) {
                targetQueryUnavailable_.fetch_add(1);
                targetIdentityAvailable_.store(false);
                continue;
            }
            if (!compareAvailable) {
                compareObjectUnavailable_.fetch_add(1);
                targetIdentityAvailable_.store(false);
                continue;
            }
            const auto comparison =
                dependencies_.compareObjects(duplicate.get(), lsass.get());
            if (comparison == LsassObjectCompareResult::Unavailable) {
                compareObjectUnavailable_.fetch_add(1);
                targetIdentityAvailable_.store(false);
                continue;
            }
            if (comparison != LsassObjectCompareResult::Same) {
                targetCompareMismatch_.fetch_add(1);
                continue;
            }

            candidateHandles_.fetch_add(1);
            uint64_t sourceStartTime = 0;
            const bool sourceIdentityKnown =
                dependencies_.queryProcessStartTime(source->second.get(),
                                                    sourceStartTime);
            const std::string sourceImage =
                dependencies_.queryProcessImage(source->second.get());
            LsassHandleObservationKey key{
                sourcePid, sourceIdentityKnown ? sourceStartTime : 0,
                lsassPid, lsassStartTime,
                static_cast<uint64_t>(handle.handleValue), currentAccess};
            if (!sourceIdentityKnown) unknownIdentity_.fetch_add(1);
            bool publish = false;
            {
                std::lock_guard<std::mutex> lock(observationStateMutex_);
                publish = observationState_.Observe(key, dependencies_.steadyNow());
            }
            if (!publish) {
                dedupSuppressed_.fetch_add(1);
                continue;
            }
            EmitObservation(sourcePid, sourceIdentityKnown ? sourceStartTime : 0,
                            sourceImage, lsassPid, lsassStartTime, lsassImage,
                            handle.handleValue, currentAccess);
        }
    }

    void EmitObservation(uint32_t sourcePid, uint64_t sourceStartTime,
                         const std::string& sourceImage, uint32_t targetPid,
                         uint64_t targetStartTime,
                         const std::string& targetImage, NativeHandle handleValue,
                         uint32_t access) {
        if (bus_ == nullptr) return;
        Event event;
        event.type = EDR_EVT_PROCESS_ACCESS;
        event.pid = sourcePid;
        event.processStartTime100ns = sourceStartTime;
        event.source = "credential_monitor";
        event.fields[field::kSource] = event.source;
        event.fields[field::kType] = "PROCESS_ACCESS";
        event.fields[field::kPid] = std::to_string(sourcePid);
        event.fields[field::kSourcePid] = std::to_string(sourcePid);
        event.fields[field::kOperationType] = "LSASS_HANDLE_OBSERVED";
        if (!sourceImage.empty()) event.fields[field::kImage] = sourceImage;
        event.fields[field::kTargetPid] = std::to_string(targetPid);
        event.fields[field::kTargetProcessStartTime] =
            std::to_string(targetStartTime);
        if (!targetImage.empty())
            event.fields[field::kTargetImage] = targetImage;
        event.fields[field::kCrossProcess] = "true";
        ApplyProcessAccessFields(event, access);
        event.fields[field::kAccessMask] = event.fields[field::kGrantedAccess];
        event.fields[field::kHandleId] = std::to_string(handleValue);
        event.ts100ns = dependencies_.wallClock100ns();
        const bool overflow = !bus_->Push(event);
        health_.RecordEventSubmitted(overflow);
    }

    EventBus* bus_ = nullptr;
    const uint32_t pollMs_;
    LsassSamCollectorDependencies dependencies_;
    std::atomic<bool> stop_{false};
    std::thread worker_;
    std::mutex wakeMutex_;
    std::condition_variable wake_;
    CollectorRuntimeHealth health_;
    std::atomic<bool> snapshotSourceAvailable_{false};
    std::atomic<bool> targetIdentityAvailable_{false};
    std::atomic<uint64_t> parseFailures_{0};
    std::atomic<uint64_t> snapshotSuccesses_{0};
    std::atomic<uint64_t> processListFailures_{0};
    std::atomic<uint64_t> nativeSnapshotFailures_{0};
    std::atomic<uint64_t> typeProbeFailures_{0};
    std::atomic<uint64_t> candidateHandles_{0};
    std::atomic<uint64_t> targetCompareMismatch_{0};
    std::atomic<uint64_t> sourceProcessOpenUnavailable_{0};
    std::atomic<uint64_t> duplicateHandleUnavailable_{0};
    std::atomic<uint64_t> handleAccessQueryUnavailable_{0};
    std::atomic<uint64_t> targetQueryUnavailable_{0};
    std::atomic<uint64_t> compareObjectUnavailable_{0};
    std::atomic<uint64_t> lsassIdentityUnavailable_{0};
    std::atomic<uint64_t> unknownIdentity_{0};
    std::atomic<uint64_t> dedupSuppressed_{0};
    mutable std::mutex observationStateMutex_;
    LsassHandleObservationState observationState_;
};

ICollector* CreateLsassSamCollector(uint32_t pollMs, uint32_t dedupMs) {
    return new LsassSamCollector(pollMs, dedupMs, MakeNativeDependencies());
}

ICollector* CreateLsassSamCollector(
    uint32_t pollMs, uint32_t dedupMs,
    LsassSamCollectorDependencies dependencies) {
    return new LsassSamCollector(pollMs, dedupMs, std::move(dependencies));
}

} // namespace edr
