#ifndef EDR_AUDIT_LEDGER_SEGMENTS_H
#define EDR_AUDIT_LEDGER_SEGMENTS_H

// Production storage for the existing v1 manifest. The ledger-specific
// verifier owns canonical hashing and (for responses) request-state replay.
#include <windows.h>
#include <bcrypt.h>
#include <filesystem>
#include <functional>
#include <array>
#include <algorithm>
#include <limits>
#include <set>
#include "audit_segment_manifest.h"

namespace edr {
class AuditLedgerSegments {
public:
    AuditLedgerSegments() = default;
    AuditLedgerSegments(const AuditLedgerSegments&) = delete;
    AuditLedgerSegments& operator=(const AuditLedgerSegments&) = delete;
    using OpenFn = std::function<HANDLE(const std::string&, std::string&)>;
    using VerifyFn = std::function<bool(HANDLE, uint64_t&, std::string&, std::string&)>;
    using WriteFn = std::function<bool(HANDLE, const std::string&)>;
    using CheckpointVerifyFn = std::function<bool(const jsonlite::Value&, uint64_t, const std::string&, std::string&)>;
    using CheckpointBuildFn = std::function<bool(const jsonlite::Value&, const std::vector<jsonlite::Value>&, uint64_t, const std::string&, jsonlite::Value&, std::string&)>;
    static constexpr size_t kRecordBytes = 8u * 1024u * 1024u;
    static constexpr uint64_t kManifestHardLimit = 4ull * 1024ull * 1024ull;
    static constexpr uint64_t kManifestAdmissionLimit =
        (kManifestHardLimit * 9ull) / 10ull;
    static constexpr uint64_t kMaximumLineBytes = kRecordBytes + 1ull;
    ~AuditLedgerSegments() { Close(); }
    HANDLE Handle() const { return active_; }
    uint64_t Sequence() const { return sequence_; }
    const std::string& PreviousHash() const { return previous_; }
    const std::filesystem::path& Directory() const { return directory_; }
    static bool VerifyArchivedSnapshot(HANDLE file, const jsonlite::Value& descriptor,
                                       std::string& error) {
        Summary summary;
        if (!Summarize(file, summary, error)) return false;
        if (summary.hash != descriptor.object.at("sha256").str ||
            std::to_string(summary.bytes) != descriptor.object.at("bytes").str ||
            std::to_string(summary.records) != descriptor.object.at("record_count").str) {
            error = "archived audit segment digest or size mismatch";
            return false;
        }
        return true;
    }
    void SetMaxRetainedSegments(size_t maxRetained) { maxRetainedSegments_ = maxRetained; }
    /* Zero preserves the legacy fixture behavior (per-segment limits only).
     * Production callers set the retention window and whole-stream quota
     * before Open. */
    void SetStorageLimits(size_t maxRetainedSegments, uint64_t maxTotalBytes) {
        maxRetainedSegments_ = maxRetainedSegments;
        maxTotalBytes_ = maxTotalBytes;
    }
    bool QuotaEnabled() const { return maxTotalBytes_ != 0; }
    bool CapacityRejected() const { return capacityRejected_; }
    void ClearCapacityRejected() { capacityRejected_ = false; }
    bool RestoreAppendReservation(uint64_t bytes, std::string& error) {
        capacityRejected_ = false;
        if (!bytes || !QuotaEnabled()) return true;
        if (failed_ || active_ == INVALID_HANDLE_VALUE) {
            error = "segmented audit writer is not available";
            return false;
        }
        if (reservedBytes_ || records_ >= recordLimit_ ||
            bytes > byteLimit_ || bytes_ > byteLimit_ - bytes) {
            error = "pending response outcome does not fit the active segment reservation";
            return false;
        }
        if (!FitsQuota(bytes, error)) {
            capacityRejected_ = true;
            return false;
        }
        reservedBytes_ = bytes;
        return true;
    }
    bool CanReserveAppend(uint64_t appendBytes, uint64_t followingBytes,
                          uint64_t maximumCheckpointBytes,
                          std::string& error) const {
        error.clear();
        if (failed_ || active_ == INVALID_HANDLE_VALUE) {
            error = "segmented audit writer is not available";
            return false;
        }
        if (!QuotaEnabled()) return true;
        if (manifestBlocked_ || manifestBytes_ > kManifestAdmissionLimit) {
            error = "audit manifest is above its admission limit";
            return false;
        }
        if (appendBytes > (std::numeric_limits<uint64_t>::max)() - followingBytes) {
            error = "response admission reservation overflows";
            return false;
        }
        const uint64_t pairBytes = appendBytes + followingBytes;
        const bool pairFitsActive = recordLimit_ >= 2 && records_ <= recordLimit_ - 2 &&
            pairBytes <= byteLimit_ && bytes_ <= byteLimit_ - pairBytes;
        if (pairFitsActive) {
            if (!FitsQuotaReadOnly(pairBytes)) {
                error = "audit stream byte quota cannot reserve an attempt and its outcome";
                return false;
            }
            return true;
        }
        if (recordLimit_ < 2 || pairBytes > byteLimit_) {
            error = "response segment limits cannot hold an attempt and bounded outcome";
            return false;
        }

        uint64_t manifestGrowth = kRotationDescriptorReserveBytes;
        const auto sealed = document_.object.find("segments");
        const size_t sealedCount = sealed != document_.object.end() &&
            sealed->second.type == jsonlite::Type::Array ? sealed->second.array.size() : 0;
        const bool retentionMayRun = maxRetainedSegments_ > 0 &&
            sealedCount >= maxRetainedSegments_ && checkpointBuilder_;
        if (retentionMayRun) {
            uint64_t currentCheckpointBytes = 0;
            const auto checkpoint = document_.object.find("checkpoint");
            if (checkpoint != document_.object.end())
                currentCheckpointBytes = Json(checkpoint->second).size() +
                    kCheckpointFieldOverheadBytes;
            if (maximumCheckpointBytes > currentCheckpointBytes) {
                const uint64_t delta = maximumCheckpointBytes - currentCheckpointBytes;
                if (manifestGrowth > (std::numeric_limits<uint64_t>::max)() - delta) {
                    error = "response checkpoint reservation overflows";
                    return false;
                }
                manifestGrowth += delta;
            }
        }
        if (manifestGrowth > kManifestAdmissionLimit ||
            manifestBytes_ > kManifestAdmissionLimit - manifestGrowth) {
            error = "audit manifest cannot reserve rotation metadata";
            return false;
        }

        /* A rotation commits pending and ready manifests and may also commit
         * a retention checkpoint. The current manifest remains present while
         * each replacement temporary is flushed. Account for the worst peak
         * without writing or rotating during readiness/status reads. */
        if (manifestGrowth > (std::numeric_limits<uint64_t>::max)() / 2 ||
            manifestBytes_ > (std::numeric_limits<uint64_t>::max)() -
                manifestGrowth * 2) {
            error = "audit rotation reservation overflows";
            return false;
        }
        uint64_t metadataReserve = manifestBytes_ + manifestGrowth * 2;
        if (retentionMayRun) {
            if (kManifestAdmissionLimit >
                (std::numeric_limits<uint64_t>::max)() - manifestGrowth) {
                error = "audit retention metadata reservation overflows";
                return false;
            }
            metadataReserve = (std::max)(metadataReserve,
                kManifestAdmissionLimit + manifestGrowth);
        }
        if (pairBytes > (std::numeric_limits<uint64_t>::max)() - metadataReserve) {
            error = "response quota reservation overflows";
            return false;
        }
        const uint64_t required = pairBytes + metadataReserve;
        if (!FitsQuotaReadOnly(required)) {
            error = "audit stream byte quota cannot reserve response rotation metadata";
            return false;
        }
        return true;
    }
    void SetCheckpointCallbacks(CheckpointVerifyFn verifier, CheckpointBuildFn builder) {
        checkpointVerifier_ = std::move(verifier);
        checkpointBuilder_ = std::move(builder);
    }
    /* Caller must serialize with Append/Open. Active counters describe the
     * open segment; totalBytes includes every indexed original, the manifest,
     * and the writer marker. */
    struct Status {
        bool available = false;
        uint64_t sequence = 0;
        uint64_t records = 0;
        uint64_t bytes = 0;
        uint64_t recordLimit = 0;
        uint64_t byteLimit = 0;
        uint64_t totalBytes = 0;
        uint64_t quotaBytes = 0;
        uint64_t manifestBytes = 0;
        bool quotaWarning = false;
        bool manifestWarning = false;
        std::string storageState = "unavailable";
        size_t sealedSegments = 0;
        size_t archivedSegments = 0;
        std::string coverageStatus = "complete";
    };
    Status Snapshot() const {
        Status status;
        status.available = active_ != INVALID_HANDLE_VALUE && !failed_;
        status.sequence = sequence_;
        auto active = document_.object.find("active");
        if (active != document_.object.end() &&
            active->second.type == jsonlite::Type::Object) {
            /* The active descriptor names the segment by its first global
             * record sequence, which is the stable segment number even before
             * the segment has accepted its first record. */
            uint64_t first = 0;
            if (audit_segments::IsCanonicalDecimal(
                    active->second.find("first_seq"), first))
                status.sequence = first;
        }
        status.records = records_;
        status.bytes = bytes_;
        status.recordLimit = recordLimit_;
        status.byteLimit = byteLimit_;
        status.totalBytes = totalBytes_;
        status.quotaBytes = maxTotalBytes_;
        status.manifestBytes = manifestBytes_;
        status.quotaWarning = QuotaWarning();
        status.manifestWarning = ManifestWarning();
        if (failed_) status.storageState = "failed";
        else if (!status.available) status.storageState = "unavailable";
        else if (manifestBlocked_ ||
                 (maxTotalBytes_ && manifestBytes_ > kManifestAdmissionLimit))
            status.storageState = "manifest_exhausted";
        else if (quotaBlocked_ ||
                 (maxTotalBytes_ && totalBytes_ >= maxTotalBytes_))
            status.storageState = "quota_exhausted";
        else if (status.quotaWarning || status.manifestWarning)
            status.storageState = "warning";
        else status.storageState = "ready";
        auto sealed = document_.object.find("segments");
        if (sealed != document_.object.end() &&
            sealed->second.type == jsonlite::Type::Array)
            status.sealedSegments = sealed->second.array.size();
        auto archived = document_.object.find("archived_segments");
        if (archived != document_.object.end() &&
            archived->second.type == jsonlite::Type::Array)
            status.archivedSegments = archived->second.array.size();
        auto coverage = document_.object.find("coverage");
        if (coverage != document_.object.end() &&
            coverage->second.type == jsonlite::Type::Object) {
            const auto* covStatus = coverage->second.find("status");
            if (covStatus && covStatus->type == jsonlite::Type::String)
                status.coverageStatus = covStatus->str;
        }
        return status;
    }
    void Close() {
        if (active_ != INVALID_HANDLE_VALUE) CloseHandle(active_);
        if (lock_ != INVALID_HANDLE_VALUE) CloseHandle(lock_);
        active_ = lock_ = INVALID_HANDLE_VALUE;
    }
    bool Open(const std::string& base, const std::string& stream,
              OpenFn opener, VerifyFn verifier, std::string& error,
              uint64_t maxRecords = 100000, uint64_t maxBytes = 64u * 1024u * 1024u) {
        Close(); failed_ = false; sequence_ = 0; previous_ = audit_segments::kZeroHash;
        bytes_ = records_ = totalBytes_ = manifestBytes_ = 0;
        canonicalManifestBytes_ = orphanManifestBytes_ = 0;
        reservedBytes_ = 0; writerMarkerReservationBytes_ = 0;
        metricsReady_ = false; capacityRejected_ = false;
        quotaBlocked_ = false; manifestBlocked_ = false;
        auto abort = [&](const std::string& reason) { error = reason; Close(); return false; };
        try {
        opener_ = [opener = std::move(opener)](const std::string& path, std::string& error) {
            auto parent = std::filesystem::absolute(std::filesystem::u8path(path)).parent_path();
            while (!parent.empty()) {
                DWORD attrs = GetFileAttributesW(parent.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) {
                    error = "audit parent path is unavailable or is a reparse point"; return INVALID_HANDLE_VALUE;
                }
                auto next = parent.parent_path(); if (next == parent) break; parent = next;
            }
            HANDLE handle = opener(path, error);
            if (handle == INVALID_HANDLE_VALUE) return handle;
            BY_HANDLE_FILE_INFORMATION information{};
            if (GetFileType(handle) != FILE_TYPE_DISK || !GetFileInformationByHandle(handle, &information) ||
                information.nNumberOfLinks != 1 || (information.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
                CloseHandle(handle); error = "audit file must be a regular single-link file"; return INVALID_HANDLE_VALUE;
            }
            return handle;
        };
        base_ = std::filesystem::u8path(base);
        directory_ = base_.parent_path(); manifest_ = base_; manifest_ += L".segments.json";
        recordLimit_ = (std::max<uint64_t>)(1, maxRecords);
        byteLimit_ = (std::max<uint64_t>)(1, maxBytes);
        auto lockPath = base_; lockPath += L".writer.lock";
        lock_ = opener_(lockPath.u8string(), error);
        if (lock_ == INVALID_HANDLE_VALUE) return abort("audit writer lock: " + error);
        LARGE_INTEGER lockBytes{};
        if (!GetFileSizeEx(lock_, &lockBytes) || lockBytes.QuadPart < 0 || lockBytes.QuadPart > 64)
            return abort("invalid audit writer marker");
        if (lockBytes.QuadPart > 0 && !WriterMarker(error, false)) return abort(error);
        writerMarkerReservationBytes_ = lockBytes.QuadPart == 0
            ? WriterMarkerSize() : 0;
            const DWORD attrs = GetFileAttributesW(manifest_.c_str());
            if (attrs == INVALID_FILE_ATTRIBUTES) {
                if (GetLastError() != ERROR_FILE_NOT_FOUND) return abort("audit manifest lookup failed");
                if (lockBytes.QuadPart != 0) return abort("missing previously committed audit manifest");
                active_ = opener_(base, error);
                if (active_ == INVALID_HANDLE_VALUE) return abort(error);
                if (!verifier(active_, sequence_, previous_, error)) return abort(error);
                Summary summary;
                if (!Summarize(active_, summary, error)) return abort(error);
                document_ = jsonlite::parse("{\"kind\":\"edr-audit-segment-manifest\",\"version\":1,\"coverage\":{\"status\":\"complete\",\"first_seq\":\"1\",\"first_prev_hash\":\"" + std::string(audit_segments::kZeroHash) + "\"},\"segments\":[]}");
                document_.object["stream"] = S(stream);
                document_.object["active"] = Descriptor(base_.filename().u8string(), 1, audit_segments::kZeroHash, "ready", summary.records - sequence_);
                bytes_ = summary.bytes; records_ = summary.records;
                if (!RefreshStorageMetrics(error, true)) return abort(error);
                if (!Save(error)) return abort(error);
                if (!WriterMarker(error, true)) return abort(error);
                if (!RefreshStorageMetrics(error)) return abort(error);
                return true;
            }
            HANDLE manifestHandle = opener_(manifest_.u8string(), error);
            if (manifestHandle == INVALID_HANDLE_VALUE) return abort(error);
            BY_HANDLE_FILE_INFORMATION manifestIdentity{};
            const bool identityRead = GetFileInformationByHandle(manifestHandle, &manifestIdentity) != FALSE;
            std::string text;
            bool read = identityRead && ReadManifest(manifestHandle, text);
            CloseHandle(manifestHandle);
            if (!read) return abort("audit manifest read failed or exceeds 4 MiB");
            document_ = jsonlite::parse(text);
            if (!audit_segments::ValidateManifest(document_, error)) return abort(error);
            if (document_.object.at("stream").str != stream) return abort("audit manifest stream mismatch");
            const auto archived = document_.object.find("archived_segments");
            if (archived != document_.object.end()) {
                for (const auto& descriptor : archived->second.array) {
                    const auto path = directory_ / std::filesystem::u8path(
                        descriptor.object.at("file").str);
                    if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES)
                        return abort("missing expected archived audit segment");
                    HANDLE handle = opener_(path.u8string(), error);
                    if (handle == INVALID_HANDLE_VALUE) return abort(error);
                    const bool verified = VerifyArchivedSnapshot(handle, descriptor, error);
                    CloseHandle(handle);
                    if (!verified) return abort(error);
                }
            }
            const auto& coverage = document_.object.at("coverage");
            const std::string coverageStatus = coverage.object.at("status").str;
            uint64_t coverageFirstSeq = 1;
            if (!audit_segments::IsCanonicalDecimal(coverage.find("first_seq"), coverageFirstSeq))
                return abort("invalid coverage.first_seq");
            sequence_ = coverageFirstSeq - 1;
            previous_ = coverage.object.at("first_prev_hash").str;
            if (coverageStatus == "retained_range") {
                if (checkpointVerifier_) {
                    if (!checkpointVerifier_(document_, coverageFirstSeq, previous_, error))
                        return abort(error.empty() ? "retained_range checkpoint verification failed" : error);
                } else if (stream == "responses") {
                    return abort("native replay requires complete retained history; restore missing request state before enabling writes");
                }
            }
            for (const auto& descriptor : document_.object.at("segments").array) {
                const auto path = directory_ / std::filesystem::u8path(descriptor.object.at("file").str);
                if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) return abort("missing expected sealed audit segment");
                HANDLE handle = opener_(path.u8string(), error);
                if (handle == INVALID_HANDLE_VALUE) return abort(error);
                const uint64_t before = sequence_;
                bool verified = verifier(handle, sequence_, previous_, error);
                Summary summary;
                bool summarized = verified && Summarize(handle, summary, error);
                CloseHandle(handle);
                if (!summarized) return abort(error.empty() ? "sealed audit replay failed" : error);
                if (summary.hash != descriptor.object.at("sha256").str ||
                    std::to_string(summary.bytes) != descriptor.object.at("bytes").str ||
                    std::to_string(summary.records) != descriptor.object.at("record_count").str ||
                    std::to_string(sequence_) != descriptor.object.at("last_seq").str ||
                    previous_ != descriptor.object.at("last_hash").str ||
                    summary.records - (sequence_ - before) != static_cast<uint64_t>(descriptor.object.at("legacy_prefix_records").number))
                    return abort("sealed audit segment digest or range mismatch");
            }
            auto& descriptor = document_.object.at("active");
            if (std::to_string(sequence_ + 1) != descriptor.object.at("first_seq").str ||
                previous_ != descriptor.object.at("first_prev_hash").str) return abort("active audit anchor mismatch");
            const auto path = directory_ / std::filesystem::u8path(descriptor.object.at("file").str);
            bool pending = descriptor.object.at("state").str == "pending";
            DWORD activeAttrs = GetFileAttributesW(path.c_str());
            if (activeAttrs == INVALID_FILE_ATTRIBUTES && (!pending || GetLastError() != ERROR_FILE_NOT_FOUND))
                return abort("missing ready active audit segment");
            active_ = opener_(path.u8string(), error);
            if (active_ == INVALID_HANDLE_VALUE) return abort(error);
            Summary summary;
            const auto before = sequence_;
            if (!verifier(active_, sequence_, previous_, error) || !Summarize(active_, summary, error)) return abort(error);
            if (summary.records - (sequence_ - before) != static_cast<uint64_t>(descriptor.object.at("legacy_prefix_records").number))
                return abort("active legacy prefix count mismatch");
            if (pending && summary.bytes != 0) return abort("pending audit segment is unexpectedly nonempty");
            if (GetFileAttributesW(manifest_.c_str()) == INVALID_FILE_ATTRIBUTES) return abort("audit manifest disappeared during replay");
            manifestHandle = opener_(manifest_.u8string(), error);
            if (manifestHandle == INVALID_HANDLE_VALUE) return abort(error);
            BY_HANDLE_FILE_INFORMATION replayIdentity{};
            std::string replayManifest;
            const bool unchanged = GetFileInformationByHandle(manifestHandle, &replayIdentity) &&
                replayIdentity.dwVolumeSerialNumber == manifestIdentity.dwVolumeSerialNumber &&
                replayIdentity.nFileIndexHigh == manifestIdentity.nFileIndexHigh && replayIdentity.nFileIndexLow == manifestIdentity.nFileIndexLow &&
                ReadManifest(manifestHandle, replayManifest) && replayManifest == text;
            CloseHandle(manifestHandle);
            if (!unchanged) return abort("audit manifest changed during replay");
            bytes_ = summary.bytes; records_ = summary.records;
            if (!RefreshStorageMetrics(error)) return abort(error);
            if (pending) { descriptor.object["state"] = S("ready"); if (!Save(error)) return abort(error); }
            if (writerMarkerReservationBytes_ &&
                !FitsQuotaReadOnly(writerMarkerReservationBytes_))
                return abort("audit writer marker would exceed the stream byte quota");
            if (!WriterMarker(error, lockBytes.QuadPart == 0)) return abort(error);
            if (!RefreshStorageMetrics(error)) return abort(error);
            const auto sealed = document_.object.at("segments").array.size();
            if (maxRetainedSegments_ > 0 && sealed > maxRetainedSegments_ &&
                !RetainHotSegments(maxRetainedSegments_, error, true))
                return abort("apply configured hot-segment retention: " + error);
            return true;
        } catch (const std::exception& ex) { return abort(std::string("audit segment open: ") + ex.what()); }
    }
    bool Append(const std::string& line, std::string& error, WriteFn writer = {},
                uint64_t reserveFollowingBytes = 0,
                bool consumeReservation = false) {
        capacityRejected_ = false;
        if (failed_ || active_ == INVALID_HANDLE_VALUE) { error = "segmented audit writer is not available"; return false; }
        auto fail = [&](const std::string& reason) { failed_ = true; error = reason; return false; };
        if (line.empty() || line.back() != '\n' || line.size() - 1 > kRecordBytes) return fail("audit record exceeds 8 MiB or lacks its newline");
        try {
            auto record = jsonlite::parse(line);
            const auto* seq = record.find("chain_seq"); const auto* prev = record.find("chain_prev"); const auto* hash = record.find("chain_hash");
            if (!seq || seq->type != jsonlite::Type::Number || seq->number != static_cast<double>(sequence_ + 1) ||
                sequence_ >= audit_segments::kMaxSequence || !prev || prev->str != previous_ || !audit_segments::IsLowerHex64(hash))
                return fail("audit append anchor mismatch");
            if (consumeReservation && maxTotalBytes_ != 0) {
                if (!reservedBytes_ || line.size() > reservedBytes_ ||
                    records_ >= recordLimit_ || line.size() > byteLimit_ ||
                    bytes_ > byteLimit_ - line.size())
                    return fail("reserved response outcome no longer fits its active segment");
            } else {
                const uint64_t reserve = maxTotalBytes_ ? reserveFollowingBytes : 0;
                if (reserve && reservedBytes_) {
                    return fail("audit writer already holds a response outcome reservation");
                }
                if (!reserve && maxTotalBytes_ && line.size() > byteLimit_) {
                    capacityRejected_ = true; quotaBlocked_ = true;
                    error = "audit record exceeds the configured active segment byte limit";
                    return false;
                }
                if (reserve && (recordLimit_ < 2 || reserve > byteLimit_ ||
                    line.size() > byteLimit_ - reserve)) {
                    capacityRejected_ = true; quotaBlocked_ = true;
                    error = "response segment limits cannot hold an attempt and bounded outcome";
                    return false;
                }
                const bool needsRotation = sequence_ > 0 && records_ > 0 &&
                    (records_ >= recordLimit_ ||
                     (reserve ? bytes_ > byteLimit_ - line.size() - reserve
                              : (line.size() > byteLimit_ ||
                                 bytes_ > byteLimit_ - line.size())));
                if (needsRotation && !Rotate(error)) {
                    if (capacityRejected_) return false;
                    return fail(error);
                }
                if ((reserve && (records_ > recordLimit_ - 2 ||
                                 bytes_ > byteLimit_ - line.size() - reserve)) ||
                    (!reserve && maxTotalBytes_ &&
                     bytes_ > byteLimit_ - line.size())) {
                    capacityRejected_ = true; quotaBlocked_ = true;
                    error = "audit segment limit cannot admit the next record";
                    return false;
                }
                if (maxTotalBytes_ && !FitsQuota(
                        line.size() + reserve, error)) {
                    capacityRejected_ = true; quotaBlocked_ = true;
                    return false;
                }
            }
            bool written = false;
            if (writer) written = writer(active_, line);
            else { DWORD count = 0; written = WriteFile(active_, line.data(), static_cast<DWORD>(line.size()), &count, nullptr) && count == line.size() && FlushFileBuffers(active_); }
            if (!written) return fail("audit append or durable flush failed (win32=" + std::to_string(GetLastError()) + ")");
            ++sequence_; previous_ = hash->str; ++records_; bytes_ += line.size();
            if (totalBytes_ > (std::numeric_limits<uint64_t>::max)() - line.size())
                return fail("audit storage byte counter overflow");
            totalBytes_ += line.size();
            if (consumeReservation && maxTotalBytes_ != 0) reservedBytes_ = 0;
            else if (reserveFollowingBytes && maxTotalBytes_ != 0)
                reservedBytes_ = reserveFollowingBytes;
            quotaBlocked_ = maxTotalBytes_ && totalBytes_ >= maxTotalBytes_;
            return true;
        } catch (const std::exception& ex) { return fail(std::string("audit append: ") + ex.what()); }
        catch (...) { return fail("audit append callback threw"); }
    }
    bool RetainHotSegments(size_t maxRetained, std::string& error, bool allowStepBack = false) {
        if (failed_ || active_ == INVALID_HANDLE_VALUE) {
            error = "segmented audit writer is not available";
            return false;
        }
        auto segIt = document_.object.find("segments");
        if (segIt == document_.object.end() || segIt->second.type != jsonlite::Type::Array) {
            error = "audit manifest is missing segments array";
            return false;
        }
        const auto& currentSegments = segIt->second.array;
        if (currentSegments.size() <= maxRetained) return true;
        size_t archiveCount = currentSegments.size() - maxRetained;
        for (size_t i = 0; i < archiveCount; ++i) {
            const auto& descriptor = currentSegments[i];
            const auto path = directory_ / std::filesystem::u8path(descriptor.object.at("file").str);
            HANDLE handle = opener_(path.u8string(), error);
            if (handle == INVALID_HANDLE_VALUE) return false;
            Summary summary;
            bool summarized = Summarize(handle, summary, error);
            CloseHandle(handle);
            if (!summarized) return false;
            if (summary.hash != descriptor.object.at("sha256").str ||
                std::to_string(summary.bytes) != descriptor.object.at("bytes").str ||
                std::to_string(summary.records) != descriptor.object.at("record_count").str) {
                error = "sealed audit segment digest mismatch before retention archive";
                return false;
            }
        }
        jsonlite::Value checkpointVal;
        bool hasCheckpoint = false;
        while (archiveCount > 0) {
            std::vector<jsonlite::Value> archivingSlice(
                currentSegments.begin(),
                currentSegments.begin() + static_cast<std::ptrdiff_t>(archiveCount));
            const auto& lastArchived = archivingSlice.back();
            uint64_t uptoSeq = 0;
            if (!audit_segments::IsCanonicalDecimal(lastArchived.find("last_seq"), uptoSeq)) {
                error = "invalid last_seq in archived segment";
                return false;
            }
            const std::string uptoHash = lastArchived.object.at("last_hash").str;
            if (checkpointBuilder_) {
                std::string cpError;
                if (checkpointBuilder_(document_, archivingSlice, uptoSeq, uptoHash, checkpointVal, cpError)) {
                    hasCheckpoint = true;
                    break;
                }
                if (!allowStepBack) {
                    error = cpError.empty() ? "cannot build response checkpoint at requested retention boundary" : cpError;
                    return false;
                }
                --archiveCount;
            } else {
                break;
            }
        }
        if (archiveCount == 0) return true;
        std::string nextFirstSeq;
        std::string nextFirstPrevHash;
        if (archiveCount < currentSegments.size()) {
            const auto& firstRetained = currentSegments[archiveCount];
            nextFirstSeq = firstRetained.object.at("first_seq").str;
            nextFirstPrevHash = firstRetained.object.at("first_prev_hash").str;
        } else {
            const auto& activeDesc = document_.object.at("active");
            nextFirstSeq = activeDesc.object.at("first_seq").str;
            nextFirstPrevHash = activeDesc.object.at("first_prev_hash").str;
        }
        jsonlite::Value previousDoc = document_;
        auto& archArr = document_.object["archived_segments"];
        if (archArr.type != jsonlite::Type::Array) archArr = jsonlite::Value::makeArray();
        for (size_t i = 0; i < archiveCount; ++i) {
            archArr.array.push_back(currentSegments[i]);
        }
        document_.object["segments"].array.erase(
            document_.object["segments"].array.begin(),
            document_.object["segments"].array.begin() + static_cast<std::ptrdiff_t>(archiveCount));
        document_.object["coverage"].object["status"] = S("retained_range");
        document_.object["coverage"].object["first_seq"] = S(nextFirstSeq);
        document_.object["coverage"].object["first_prev_hash"] = S(nextFirstPrevHash);
        if (hasCheckpoint) {
            document_.object["checkpoint"] = std::move(checkpointVal);
        }
        if (!Save(error)) {
            document_ = std::move(previousDoc);
            if (lastSaveCapacityRejected_) {
                capacityRejected_ = true;
                manifestBlocked_ = error.find("manifest") != std::string::npos;
                quotaBlocked_ = error.find("quota") != std::string::npos;
            }
            return false;
        }
        return true;
    }
private:
    friend struct AuditLedgerSegmentsTestAccess;
    static constexpr uint64_t kRotationDescriptorReserveBytes = 2048;
    static constexpr uint64_t kCheckpointFieldOverheadBytes = 32;
    bool QuotaWarning() const {
        return maxTotalBytes_ && totalBytes_ >= maxTotalBytes_ - maxTotalBytes_ / 5;
    }
    bool ManifestWarning() const {
        return manifestBytes_ >= kManifestHardLimit - kManifestHardLimit / 5;
    }
    bool FitsQuota(uint64_t additionalBytes, std::string& error) {
        if (!maxTotalBytes_) return true;
        if (additionalBytes > maxTotalBytes_ ||
            totalBytes_ > maxTotalBytes_ - additionalBytes) {
            quotaBlocked_ = true;
            error = "audit stream byte quota would be exceeded";
            return false;
        }
        if (manifestBytes_ > kManifestAdmissionLimit) {
            manifestBlocked_ = true;
            error = "audit manifest is above its 90% admission limit";
            return false;
        }
        return true;
    }
    bool FitsQuotaReadOnly(uint64_t additionalBytes) const {
        return !maxTotalBytes_ ||
            (additionalBytes <= maxTotalBytes_ &&
             totalBytes_ <= maxTotalBytes_ - additionalBytes);
    }
    bool RefreshStorageMetrics(std::string& error,
                               bool allowMissingManifest = false) {
        uint64_t total = 0;
        auto addSize = [&](HANDLE handle, const char* description) {
            LARGE_INTEGER size{};
            if (!GetFileSizeEx(handle, &size) || size.QuadPart < 0) {
                error = std::string("audit ") + description + " size query failed";
                return false;
            }
            const uint64_t bytes = static_cast<uint64_t>(size.QuadPart);
            if (total > (std::numeric_limits<uint64_t>::max)() - bytes) {
                error = "audit stream byte count overflow";
                return false;
            }
            total += bytes;
            return true;
        };
        auto addPath = [&](const std::filesystem::path& path,
                           const char* description) {
            HANDLE handle = opener_(path.u8string(), error);
            if (handle == INVALID_HANDLE_VALUE) return false;
            const bool ok = addSize(handle, description);
            CloseHandle(handle);
            return ok;
        };
        if (active_ == INVALID_HANDLE_VALUE || lock_ == INVALID_HANDLE_VALUE ||
            !addSize(active_, "active segment") || !addSize(lock_, "writer marker"))
            return false;
        auto addDescriptors = [&](const jsonlite::Value& array) {
            if (array.type != jsonlite::Type::Array) {
                error = "audit manifest segment index is malformed";
                return false;
            }
            for (const auto& descriptor : array.array) {
                const auto path = directory_ / std::filesystem::u8path(
                    descriptor.object.at("file").str);
                if (!addPath(path, "indexed segment")) return false;
            }
            return true;
        };
        if (!addDescriptors(document_.object.at("segments"))) return false;
        const auto archived = document_.object.find("archived_segments");
        if (archived != document_.object.end() &&
            !addDescriptors(archived->second)) return false;
        canonicalManifestBytes_ = 0;
        if (GetFileAttributesW(manifest_.c_str()) == INVALID_FILE_ATTRIBUTES) {
            if (!allowMissingManifest || GetLastError() != ERROR_FILE_NOT_FOUND) {
                error = "audit manifest disappeared during storage accounting";
                return false;
            }
        } else {
            HANDLE manifestHandle = opener_(manifest_.u8string(), error);
            if (manifestHandle == INVALID_HANDLE_VALUE) return false;
            LARGE_INTEGER manifestSize{};
            const bool manifestSizeOk = GetFileSizeEx(manifestHandle, &manifestSize) &&
                manifestSize.QuadPart >= 0;
            CloseHandle(manifestHandle);
            if (!manifestSizeOk) {
                error = "audit manifest size query failed";
                return false;
            }
            canonicalManifestBytes_ = static_cast<uint64_t>(manifestSize.QuadPart);
            if (total > (std::numeric_limits<uint64_t>::max)() -
                    canonicalManifestBytes_) {
                error = "audit stream byte count overflow";
                return false;
            }
            total += canonicalManifestBytes_;
        }

        orphanManifestBytes_ = 0;
        if (!AddOrphanManifestTemporaries(total, orphanManifestBytes_, error))
            return false;
        if (canonicalManifestBytes_ >
                (std::numeric_limits<uint64_t>::max)() - orphanManifestBytes_) {
            error = "audit manifest metadata byte count overflow";
            return false;
        }
        manifestBytes_ = canonicalManifestBytes_ + orphanManifestBytes_;
        totalBytes_ = total;
        metricsReady_ = true;
        quotaBlocked_ = maxTotalBytes_ && totalBytes_ >= maxTotalBytes_;
        manifestBlocked_ = maxTotalBytes_ &&
            manifestBytes_ > kManifestAdmissionLimit;
        return true;
    }
    static bool IsCanonicalNonce(const std::wstring& text) {
        if (text.empty() || text.size() > 20 ||
            (text.size() > 1 && text.front() == L'0')) return false;
        uint64_t value = 0;
        const uint64_t maximum = (std::numeric_limits<uint64_t>::max)();
        for (wchar_t ch : text) {
            if (ch < L'0' || ch > L'9') return false;
            const uint64_t digit = static_cast<uint64_t>(ch - L'0');
            if (value > (maximum - digit) / 10) return false;
            value = value * 10 + digit;
        }
        return true;
    }
    static constexpr uint64_t WriterMarkerSize() {
        return sizeof("edr-audit-segments-v1\n") - 1;
    }
    bool AddOrphanManifestTemporaries(uint64_t& total,
                                      uint64_t& orphanBytes,
                                      std::string& error) {
        const std::wstring manifestName = manifest_.filename().wstring();
        const std::wstring prefix = manifestName + L'.';
        const std::wstring suffix = L".tmp";
        const auto searchPattern = directory_ /
            std::filesystem::path(prefix + L"*.tmp");
        WIN32_FIND_DATAW entry{};
        HANDLE search = FindFirstFileW(searchPattern.c_str(), &entry);
        if (search == INVALID_HANDLE_VALUE) {
            const DWORD result = GetLastError();
            if (result == ERROR_FILE_NOT_FOUND || result == ERROR_PATH_NOT_FOUND)
                return true;
            error = "audit manifest temporary-file inventory failed (win32=" +
                std::to_string(result) + ')';
            return false;
        }
        bool valid = true;
        do {
            const std::wstring name(entry.cFileName);
            if (name.size() <= prefix.size() + suffix.size() ||
                name.compare(0, prefix.size(), prefix) != 0 ||
                name.compare(name.size() - suffix.size(), suffix.size(), suffix) != 0) {
                error = "unrecognized file matches the audit manifest temporary prefix";
                valid = false;
                break;
            }
            const std::wstring nonces = name.substr(
                prefix.size(), name.size() - prefix.size() - suffix.size());
            const size_t separator = nonces.find(L'.');
            if (separator == std::wstring::npos ||
                nonces.find(L'.', separator + 1) != std::wstring::npos ||
                !IsCanonicalNonce(nonces.substr(0, separator)) ||
                !IsCanonicalNonce(nonces.substr(separator + 1))) {
                error = "audit manifest temporary-file name is malformed";
                valid = false;
                break;
            }
            if (entry.dwFileAttributes &
                (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) {
                error = "audit manifest temporary metadata must be a regular file";
                valid = false;
                break;
            }
            const auto path = directory_ / std::filesystem::path(name);
            if (GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                error = "audit manifest temporary disappeared during inventory";
                valid = false;
                break;
            }
            HANDLE file = opener_(path.u8string(), error);
            if (file == INVALID_HANDLE_VALUE) {
                valid = false;
                break;
            }
            LARGE_INTEGER size{};
            const bool sizeRead = GetFileSizeEx(file, &size) && size.QuadPart >= 0;
            CloseHandle(file);
            if (!sizeRead) {
                error = "audit manifest temporary size query failed";
                valid = false;
                break;
            }
            const uint64_t bytes = static_cast<uint64_t>(size.QuadPart);
            const uint64_t listedBytes =
                (static_cast<uint64_t>(entry.nFileSizeHigh) << 32) |
                static_cast<uint64_t>(entry.nFileSizeLow);
            if (bytes != listedBytes) {
                error = "audit manifest temporary changed during inventory";
                valid = false;
                break;
            }
            if (orphanBytes > (std::numeric_limits<uint64_t>::max)() - bytes ||
                total > (std::numeric_limits<uint64_t>::max)() - bytes) {
                error = "audit manifest temporary byte count overflow";
                valid = false;
                break;
            }
            orphanBytes += bytes;
            total += bytes;
        } while (FindNextFileW(search, &entry));
        const DWORD iterationError = GetLastError();
        FindClose(search);
        if (!valid) return false;
        if (iterationError != ERROR_NO_MORE_FILES) {
            error = "audit manifest temporary enumeration failed (win32=" +
                std::to_string(iterationError) + ')';
            return false;
        }
        return true;
    }
    bool WriterMarker(std::string& error, bool create) {
        const std::string marker = "edr-audit-segments-v1\n";
        DWORD count = 0;
        if (create) {
            if (WriteFile(lock_, marker.data(), static_cast<DWORD>(marker.size()), &count, nullptr) && count == marker.size() && FlushFileBuffers(lock_)) {
                writerMarkerReservationBytes_ = 0;
                return true;
            }
            error = "audit writer marker commit failed"; return false;
        }
        LARGE_INTEGER zero{}, size{};
        char bytes[64]{};
        if (GetFileSizeEx(lock_, &size) && size.QuadPart == static_cast<LONGLONG>(marker.size()) &&
            SetFilePointerEx(lock_, zero, nullptr, FILE_BEGIN) &&
            ReadFile(lock_, bytes, static_cast<DWORD>(marker.size()), &count, nullptr) && count == marker.size() &&
            std::string(bytes, count) == marker) return true;
        error = "audit writer marker is corrupt"; return false;
    }
    struct Summary { uint64_t bytes = 0, records = 0; std::string hash; };
    static jsonlite::Value S(const std::string& text) { return jsonlite::Value::makeString(text); }
    static jsonlite::Value Descriptor(const std::string& file, uint64_t first, const std::string& prev, const char* state, uint64_t legacy) {
        auto v = jsonlite::Value::makeObject();
        v.object["file"] = S(file); v.object["first_seq"] = S(std::to_string(first));
        v.object["first_prev_hash"] = S(prev); v.object["state"] = S(state);
        v.object["legacy_prefix_records"] = jsonlite::Value::makeNumber(static_cast<double>(legacy)); return v;
    }
    static std::string Json(const jsonlite::Value& value) {
        switch (value.type) {
        case jsonlite::Type::Bool: return value.boolean ? "true" : "false";
        case jsonlite::Type::String: return "\"" + jsonlite::escape(value.str) + "\"";
        case jsonlite::Type::Number: return std::to_string(static_cast<uint64_t>(value.number));
        case jsonlite::Type::Array: { std::string result = "["; for (const auto& item : value.array) { if (result.size() > 1) result += ','; result += Json(item); } return result + ']'; }
        case jsonlite::Type::Object: { std::string result = "{"; for (const auto& item : value.object) { if (result.size() > 1) result += ','; result += "\"" + jsonlite::escape(item.first) + "\":" + Json(item.second); } return result + '}'; }
        default: throw std::runtime_error("unsupported manifest value");
        }
    }
    static bool ReadManifest(HANDLE handle, std::string& text) {
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(handle, &size) || size.QuadPart < 1 ||
            size.QuadPart > static_cast<LONGLONG>(kManifestHardLimit)) return false;
        text.resize(static_cast<size_t>(size.QuadPart)); DWORD read = 0;
        return ReadFile(handle, text.data(), static_cast<DWORD>(text.size()), &read, nullptr) && read == text.size();
    }
    static bool Summarize(HANDLE handle, Summary& summary, std::string& error) {
        LARGE_INTEGER zero{}, size{};
        if (!SetFilePointerEx(handle, zero, nullptr, FILE_BEGIN) || !GetFileSizeEx(handle, &size) || size.QuadPart < 0) { error = "audit segment seek/size failed"; return false; }
        BCRYPT_ALG_HANDLE algorithm = nullptr; BCRYPT_HASH_HANDLE hash = nullptr;
        NTSTATUS status = BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
        if (status >= 0) status = BCryptCreateHash(algorithm, &hash, nullptr, 0, nullptr, 0, 0);
        std::array<char, 65536> block{}; uint64_t left = static_cast<uint64_t>(size.QuadPart);
        bool ok = status >= 0;
        while (ok && left) {
            DWORD read = 0, request = static_cast<DWORD>((std::min<uint64_t>)(block.size(), left));
            ok = ReadFile(handle, block.data(), request, &read, nullptr) && read > 0;
            if (!ok) break;
            status = BCryptHashData(hash, reinterpret_cast<PUCHAR>(block.data()), read, 0); ok = status >= 0;
            for (DWORD i = 0; i < read; ++i) if (block[i] == '\n') ++summary.records;
            left -= read; summary.bytes += read;
        }
        unsigned char digest[32]{};
        if (ok) ok = BCryptFinishHash(hash, digest, sizeof(digest), 0) >= 0;
        if (hash) BCryptDestroyHash(hash); if (algorithm) BCryptCloseAlgorithmProvider(algorithm, 0);
        LARGE_INTEGER after{};
        if (!GetFileSizeEx(handle, &after) || after.QuadPart != size.QuadPart) ok = false;
        if (!ok) { error = "audit segment digest/snapshot read failed"; return false; }
        const char* hex = "0123456789abcdef";
        for (auto byte : digest) { summary.hash += hex[byte >> 4]; summary.hash += hex[byte & 15]; }
        return true;
    }
    bool Save(std::string& error) {
        lastSaveCapacityRejected_ = false;
        if (!audit_segments::ValidateManifest(document_, error)) return false;
        auto bytes = Json(document_);
        const uint64_t manifestLimit = maxTotalBytes_
            ? kManifestAdmissionLimit : kManifestHardLimit;
        if (bytes.size() > manifestLimit ||
            (maxTotalBytes_ && orphanManifestBytes_ > manifestLimit -
                (std::min<uint64_t>)(manifestLimit, bytes.size()))) {
            error = maxTotalBytes_
                ? "audit manifest metadata exceeds the 90% admission limit of its 4 MiB hard cap"
                : "audit manifest exceeds metadata budget";
            lastSaveCapacityRejected_ = maxTotalBytes_ != 0;
            manifestBlocked_ = lastSaveCapacityRejected_;
            return false;
        }
        const uint64_t replacementBytes = static_cast<uint64_t>(bytes.size());
        if (metricsReady_ && maxTotalBytes_ &&
            (replacementBytes > (std::numeric_limits<uint64_t>::max)() -
                writerMarkerReservationBytes_ ||
             replacementBytes + writerMarkerReservationBytes_ > maxTotalBytes_ ||
             totalBytes_ > maxTotalBytes_ -
                replacementBytes - writerMarkerReservationBytes_)) {
            error = "audit manifest atomic replacement exceeds stream byte quota";
            lastSaveCapacityRejected_ = true;
            quotaBlocked_ = true;
            return false;
        }
        uint64_t nonce[2]{};
        if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(nonce), sizeof(nonce), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) { error = "audit manifest temporary name failed"; return false; }
        auto temporary = manifest_; temporary += L"." + std::to_wstring(nonce[0]) + L"." + std::to_wstring(nonce[1]) + L".tmp";
        if (GetFileAttributesW(temporary.c_str()) != INVALID_FILE_ATTRIBUTES) { error = "audit manifest temporary file already exists"; return false; }
        HANDLE handle = opener_(temporary.u8string(), error);
        if (handle == INVALID_HANDLE_VALUE) return false;
        DWORD count = 0;
        bool ok = WriteFile(handle, bytes.data(), static_cast<DWORD>(bytes.size()), &count, nullptr) && count == bytes.size() && FlushFileBuffers(handle);
        CloseHandle(handle);
        if (ok) ok = MoveFileExW(temporary.c_str(), manifest_.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
        if (!ok) { error = "audit manifest durable commit failed (win32=" + std::to_string(GetLastError()) + ")"; DeleteFileW(temporary.c_str()); }
        if (ok) {
            if (metricsReady_) {
                if (bytes.size() >= canonicalManifestBytes_) {
                    const auto delta = bytes.size() - canonicalManifestBytes_;
                    if (totalBytes_ > (std::numeric_limits<uint64_t>::max)() - delta) {
                        error = "audit stream byte count overflow after manifest commit";
                        return false;
                    }
                    totalBytes_ += delta;
                } else {
                    totalBytes_ -= canonicalManifestBytes_ - bytes.size();
                }
            }
            canonicalManifestBytes_ = bytes.size();
            manifestBytes_ = canonicalManifestBytes_ + orphanManifestBytes_;
            manifestBlocked_ = maxTotalBytes_ &&
                manifestBytes_ > kManifestAdmissionLimit;
            quotaBlocked_ = maxTotalBytes_ && totalBytes_ >= maxTotalBytes_;
        }
        return ok;
    }
    bool Rotate(std::string& error) {
        if (!FlushFileBuffers(active_)) { error = "audit seal flush failed"; return false; }
        Summary summary;
        if (!Summarize(active_, summary, error)) return false;
        if (summary.bytes != bytes_ || summary.records != records_) { error = "audit segment changed before seal"; return false; }
        auto sealed = document_.object.at("active");
        sealed.object["state"] = S("sealed"); sealed.object["bytes"] = S(std::to_string(bytes_));
        sealed.object["record_count"] = S(std::to_string(records_)); sealed.object["last_seq"] = S(std::to_string(sequence_));
        sealed.object["last_hash"] = S(previous_); sealed.object["sha256"] = S(summary.hash);
        jsonlite::Value previousDoc = document_;
        document_.object["segments"].array.push_back(sealed);
        const std::string name = base_.stem().u8string() + "." + std::to_string(sequence_ + 1) + ".jsonl";
        const auto path = directory_ / std::filesystem::u8path(name);
        if (GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES || GetLastError() != ERROR_FILE_NOT_FOUND) {
            document_ = std::move(previousDoc);
            error = "next audit segment path is occupied or unavailable";
            return false;
        }
        document_.object["active"] = Descriptor(name, sequence_ + 1, previous_, "pending", 0);
        if (metricsReady_ && maxTotalBytes_) {
            const uint64_t pendingManifestBytes = Json(document_).size();
            auto readyDocument = document_;
            readyDocument.object["active"].object["state"] = S("ready");
            const uint64_t readyManifestBytes = Json(readyDocument).size();
            const uint64_t oldManifestBytes = canonicalManifestBytes_;
            if (oldManifestBytes > totalBytes_) {
                document_ = std::move(previousDoc);
                error = "audit manifest accounting exceeds total stream bytes";
                failed_ = true;
                return false;
            }
            uint64_t peak = totalBytes_;
            bool exceedsQuota = peak > maxTotalBytes_;
            auto includePeak = [&](uint64_t base, uint64_t extra) {
                if (extra > maxTotalBytes_ || base > maxTotalBytes_ - extra) {
                    exceedsQuota = true;
                    return;
                }
                peak = (std::max)(peak, base + extra);
            };
            includePeak(totalBytes_, pendingManifestBytes);
            const uint64_t afterPending = totalBytes_ - oldManifestBytes +
                pendingManifestBytes;
            includePeak(afterPending, readyManifestBytes);
            const size_t retained = document_.object["segments"].array.size();
            if (maxRetainedSegments_ > 0 && retained > maxRetainedSegments_) {
                const uint64_t afterReady = totalBytes_ - oldManifestBytes +
                    readyManifestBytes;
                includePeak(afterReady, kManifestAdmissionLimit);
            }
            if (exceedsQuota || peak > maxTotalBytes_) {
                document_ = std::move(previousDoc);
                capacityRejected_ = true;
                quotaBlocked_ = true;
                error = "audit stream quota cannot reserve rotation metadata";
                return false;
            }
        }
        if (!Save(error)) {
            document_ = std::move(previousDoc);
            if (lastSaveCapacityRejected_) {
                capacityRejected_ = true;
                return false;
            }
            return false;
        }
        CloseHandle(active_); active_ = INVALID_HANDLE_VALUE;
        active_ = opener_(path.u8string(), error);
        if (active_ == INVALID_HANDLE_VALUE) return false;
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(active_, &size) || size.QuadPart != 0) { error = "new audit segment is not empty"; return false; }
        document_.object["active"].object["state"] = S("ready");
        if (!Save(error)) return false;
        bytes_ = records_ = 0;
        if (maxRetainedSegments_ > 0 &&
            document_.object["segments"].array.size() > maxRetainedSegments_) {
            if (!RetainHotSegments(maxRetainedSegments_, error, true)) return false;
        }
        return true;
    }
    HANDLE active_ = INVALID_HANDLE_VALUE, lock_ = INVALID_HANDLE_VALUE;
    std::filesystem::path base_, directory_, manifest_;
    OpenFn opener_; jsonlite::Value document_;
    CheckpointVerifyFn checkpointVerifier_;
    CheckpointBuildFn checkpointBuilder_;
    uint64_t sequence_ = 0, bytes_ = 0, records_ = 0, recordLimit_ = 100000, byteLimit_ = 64u * 1024u * 1024u;
    uint64_t maxTotalBytes_ = 0, totalBytes_ = 0, manifestBytes_ = 0;
    uint64_t canonicalManifestBytes_ = 0, orphanManifestBytes_ = 0;
    uint64_t reservedBytes_ = 0;
    uint64_t writerMarkerReservationBytes_ = 0;
    size_t maxRetainedSegments_ = 0;
    std::string previous_ = audit_segments::kZeroHash;
    bool failed_ = false, metricsReady_ = false, capacityRejected_ = false;
    bool quotaBlocked_ = false, manifestBlocked_ = false;
    bool lastSaveCapacityRejected_ = false;
};
} // namespace edr
#endif
