#ifndef EDR_AUDIT_SEGMENT_MANIFEST_H
#define EDR_AUDIT_SEGMENT_MANIFEST_H

/*
 * Standalone validator for the cross-language v1 audit segment manifest.
 * This validates protocol metadata only. It does not open, rotate, truncate,
 * rename, remove, or repair ledger files.
 */

#include "json_lite.h"

#include <cmath>
#include <cstdint>
#include <limits>
#include <set>
#include <string>

namespace edr {
namespace audit_segments {

constexpr const char* kManifestKind = "edr-audit-segment-manifest";
constexpr uint32_t kManifestVersion = 1;
constexpr const char* kZeroHash =
    "0000000000000000000000000000000000000000000000000000000000000000";
constexpr uint64_t kMaxSequence = 9007199254740991ULL;

inline const jsonlite::Value* Field(const jsonlite::Value& object,
                                    const char* name) {
    return object.find(name);
}

inline bool IsCanonicalDecimal(const jsonlite::Value* value,
                               uint64_t& parsed,
                               bool allowZero = false) {
    if (value == nullptr || value->type != jsonlite::Type::String ||
        value->str.empty()) return false;
    if (value->str.size() > 1 && value->str[0] == '0') return false;
    uint64_t number = 0;
    for (unsigned char ch : value->str) {
        if (ch < '0' || ch > '9') return false;
        const uint64_t digit = static_cast<uint64_t>(ch - '0');
        if (number > (kMaxSequence - digit) / 10ULL) return false;
        number = number * 10ULL + digit;
    }
    if ((!allowZero && number == 0) || number > kMaxSequence) return false;
    parsed = number;
    return true;
}

inline bool IsLowerHex64(const jsonlite::Value* value) {
    if (value == nullptr || value->type != jsonlite::Type::String ||
        value->str.size() != 64) return false;
    for (unsigned char ch : value->str) {
        if (!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
            return false;
    }
    return true;
}

inline std::string WindowsSegmentName(std::string name) {
    for (char& ch : name) {
        if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch + ('a' - 'A'));
    }
    return name;
}

inline bool IsSegmentFileName(const jsonlite::Value* value) {
    if (value == nullptr || value->type != jsonlite::Type::String ||
        value->str.empty() || value->str.size() > 126) return false;
    const std::string& name = value->str;
    if (name.size() < 7 || name.substr(name.size() - 6) != ".jsonl")
        return false;
    if (!((name[0] >= 'A' && name[0] <= 'Z') ||
          (name[0] >= 'a' && name[0] <= 'z') ||
          (name[0] >= '0' && name[0] <= '9'))) return false;
    for (unsigned char ch : name) {
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
              (ch >= '0' && ch <= '9') || ch == '.' || ch == '_' || ch == '-'))
            return false;
    }
    const auto stem = WindowsSegmentName(name.substr(0, name.find('.')));
    if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul") return false;
    return !(stem.size() == 4 && (stem.compare(0, 3, "com") == 0 ||
        stem.compare(0, 3, "lpt") == 0) && stem[3] >= '1' && stem[3] <= '9');
}

inline bool IsNonNegativeSafeInteger(const jsonlite::Value* value,
                                     uint64_t& parsed) {
    if (value == nullptr || value->type != jsonlite::Type::Number ||
        !std::isfinite(value->number) || value->number < 0.0 ||
        std::floor(value->number) != value->number ||
        value->number > static_cast<double>(kMaxSequence)) return false;
    parsed = static_cast<uint64_t>(value->number);
    return true;
}

inline bool ValidateManifest(const jsonlite::Value& manifest,
                             std::string& error) {
    auto reject = [&](const std::string& reason) {
        error = reason;
        return false;
    };
    error.clear();
    if (manifest.type != jsonlite::Type::Object)
        return reject("manifest must be a JSON object");
    const auto* kind = Field(manifest, "kind");
    if (kind == nullptr || kind->type != jsonlite::Type::String ||
        kind->str != kManifestKind) return reject("invalid manifest kind");
    const auto* version = Field(manifest, "version");
    if (version == nullptr || version->type != jsonlite::Type::Number ||
        version->number != static_cast<double>(kManifestVersion))
        return reject("unsupported manifest version");
    const auto* stream = Field(manifest, "stream");
    if (stream == nullptr || stream->type != jsonlite::Type::String ||
        stream->str.empty() || stream->str.size() > 32 ||
        stream->str[0] < 'a' || stream->str[0] > 'z')
        return reject("invalid stream name");
    for (unsigned char ch : stream->str) {
        if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
              ch == '_' || ch == '-')) return reject("invalid stream name");
    }

    const auto* coverage = Field(manifest, "coverage");
    if (coverage == nullptr || coverage->type != jsonlite::Type::Object)
        return reject("coverage must be an object");
    const auto* coverageStatus = Field(*coverage, "status");
    const auto* coverageFirst = Field(*coverage, "first_seq");
    const auto* coveragePrev = Field(*coverage, "first_prev_hash");
    uint64_t expectedSeq = 0;
    if (!IsCanonicalDecimal(coverageFirst, expectedSeq))
        return reject("coverage.first_seq must be a positive canonical decimal string");
    if (!IsLowerHex64(coveragePrev))
        return reject("coverage.first_prev_hash must be lowercase SHA-256 hex");
    std::string coverageType;
    if (coverageStatus != nullptr && coverageStatus->type == jsonlite::Type::String)
        coverageType = coverageStatus->str;
    if (coverageType == "complete") {
        if (expectedSeq != 1 || coveragePrev->str != kZeroHash)
            return reject("complete coverage must begin at sequence 1 with the zero hash");
    } else if (coverageType == "retained_range") {
        if (expectedSeq <= 1 || coveragePrev->str == kZeroHash)
            return reject("retained_range must preserve a prior sequence hash");
    } else {
        return reject("coverage.status must be complete or retained_range");
    }

    const auto* segments = Field(manifest, "segments");
    if (segments == nullptr || segments->type != jsonlite::Type::Array)
        return reject("segments must be an array");
    const auto* active = Field(manifest, "active");
    if (active == nullptr || active->type != jsonlite::Type::Object)
        return reject("active must be an object");

    std::string expectedPrev = coveragePrev->str;
    std::set<std::string> names;
    if (const auto* archived = Field(manifest, "archived_segments")) {
        if (archived->type != jsonlite::Type::Array)
            return reject("archived_segments must be an array");
        if (!archived->array.empty()) {
            if (coverageType != "retained_range")
                return reject("archived_segments requires retained_range coverage");
            uint64_t archSeq = 1;
            std::string archPrev = kZeroHash;
            for (size_t index = 0; index < archived->array.size(); ++index) {
                const auto& segment = archived->array[index];
                if (segment.type != jsonlite::Type::Object)
                    return reject("archived segment entry must be an object");
                const auto* file = Field(segment, "file");
                if (!IsSegmentFileName(file)) return reject("archived segment file must be a plain .jsonl basename");
                if (!names.insert(WindowsSegmentName(file->str)).second) return reject("archived segment file is duplicated");
                const auto* state = Field(segment, "state");
                if (state == nullptr || state->type != jsonlite::Type::String || state->str != "sealed")
                    return reject("archived segment state must be sealed");
                uint64_t first = 0, last = 0, bytes = 0, records = 0, legacy = 0;
                if (!IsCanonicalDecimal(Field(segment, "first_seq"), first) ||
                    !IsCanonicalDecimal(Field(segment, "last_seq"), last) ||
                    !IsCanonicalDecimal(Field(segment, "bytes"), bytes, true) ||
                    !IsCanonicalDecimal(Field(segment, "record_count"), records, true) ||
                    !IsNonNegativeSafeInteger(Field(segment, "legacy_prefix_records"), legacy))
                    return reject("archived segment range or sizes are invalid");
                const auto* firstPrev = Field(segment, "first_prev_hash");
                const auto* lastHash = Field(segment, "last_hash");
                const auto* fileHash = Field(segment, "sha256");
                if (!IsLowerHex64(firstPrev) || !IsLowerHex64(lastHash) || !IsLowerHex64(fileHash))
                    return reject("archived segment digest fields must be lowercase SHA-256 hex");
                if (last < first || first != archSeq || firstPrev->str != archPrev)
                    return reject("archived segment sequence or previous hash is not continuous");
                if (records != (last - first + 1) + legacy)
                    return reject("archived segment record_count does not match its sequence range");
                if (legacy > 0 && (index != 0 || first != 1))
                    return reject("legacy prefix is only allowed in the genesis archived segment");
                if (last == kMaxSequence) return reject("archived segment sequence is exhausted");
                archSeq = last + 1;
                archPrev = lastHash->str;
            }
            if (archSeq != expectedSeq || archPrev != expectedPrev)
                return reject("archived_segments tail does not match coverage anchor");
        }
    }
    if (const auto* checkpoint = Field(manifest, "checkpoint")) {
        if (checkpoint->type != jsonlite::Type::Object)
            return reject("checkpoint must be an object");
        if (coverageType != "retained_range")
            return reject("checkpoint requires retained_range coverage");
        uint64_t uptoSeq = 0;
        if (!IsCanonicalDecimal(Field(*checkpoint, "upto_seq"), uptoSeq) ||
            uptoSeq + 1 != expectedSeq)
            return reject("checkpoint.upto_seq must match coverage.first_seq - 1");
        const auto* uptoHash = Field(*checkpoint, "upto_hash");
        if (!IsLowerHex64(uptoHash) || uptoHash->str != expectedPrev)
            return reject("checkpoint.upto_hash must match coverage.first_prev_hash");
        const auto* pending = Field(*checkpoint, "pending_attempt");
        if (pending == nullptr || pending->type != jsonlite::Type::Bool || pending->boolean)
            return reject("checkpoint.pending_attempt must be false");
        const auto* reqIds = Field(*checkpoint, "request_ids");
        if (reqIds == nullptr || reqIds->type != jsonlite::Type::Array || reqIds->array.size() > 50000)
            return reject("checkpoint.request_ids must be a bounded array");
        std::set<std::string> seenIds;
        for (const auto& item : reqIds->array) {
            if (item.type != jsonlite::Type::String || item.str.empty() || item.str.size() > 128 ||
                !seenIds.insert(item.str).second)
                return reject("checkpoint.request_ids entries must be unique non-empty strings");
        }
    }
    for (size_t index = 0; index < segments->array.size(); ++index) {
        const auto& segment = segments->array[index];
        if (segment.type != jsonlite::Type::Object)
            return reject("segment entry must be an object");
        const auto* file = Field(segment, "file");
        if (!IsSegmentFileName(file)) return reject("segment file must be a plain .jsonl basename");
        if (!names.insert(WindowsSegmentName(file->str)).second) return reject("segment file is duplicated");
        const auto* state = Field(segment, "state");
        if (state == nullptr || state->type != jsonlite::Type::String ||
            state->str != "sealed") return reject("segment state must be sealed");
        uint64_t first = 0, last = 0, bytes = 0, records = 0;
        if (!IsCanonicalDecimal(Field(segment, "first_seq"), first))
            return reject("segment first_seq must be a positive canonical decimal string");
        if (!IsCanonicalDecimal(Field(segment, "last_seq"), last))
            return reject("segment last_seq must be a positive canonical decimal string");
        if (!IsCanonicalDecimal(Field(segment, "bytes"), bytes, true) ||
            !IsCanonicalDecimal(Field(segment, "record_count"), records, true))
            return reject("segment sizes must be canonical decimal strings");
        uint64_t legacy = 0;
        if (!IsNonNegativeSafeInteger(Field(segment, "legacy_prefix_records"), legacy))
            return reject("legacy_prefix_records must be a non-negative safe integer");
        const auto* firstPrev = Field(segment, "first_prev_hash");
        const auto* lastHash = Field(segment, "last_hash");
        const auto* fileHash = Field(segment, "sha256");
        if (!IsLowerHex64(firstPrev) || !IsLowerHex64(lastHash) ||
            !IsLowerHex64(fileHash)) return reject("segment digest fields must be lowercase SHA-256 hex");
        if (last < first) return reject("segment has a reversed sequence range");
        if (first != expectedSeq) return reject("segment sequence is not continuous");
        if (firstPrev->str != expectedPrev) return reject("segment previous hash is not continuous");
        const uint64_t chainedRecords = last - first + 1;
        if (records != chainedRecords + legacy)
            return reject("segment record_count does not match its sequence range");
        if (legacy > 0 && (index != 0 || coverageType != "complete" || first != 1))
            return reject("legacy prefix is only allowed in the complete genesis segment");
        if (last == kMaxSequence) return reject("segment sequence is exhausted");
        expectedSeq = last + 1;
        expectedPrev = lastHash->str;
    }

    const auto* activeFile = Field(*active, "file");
    if (!IsSegmentFileName(activeFile)) return reject("active file must be a plain .jsonl basename");
    if (!names.insert(WindowsSegmentName(activeFile->str)).second)
        return reject("active file duplicates a sealed segment");
    const auto* activeState = Field(*active, "state");
    if (activeState == nullptr || activeState->type != jsonlite::Type::String ||
        (activeState->str != "pending" && activeState->str != "ready"))
        return reject("active state must be pending or ready");
    uint64_t activeFirst = 0, activeLegacy = 0;
    if (!IsCanonicalDecimal(Field(*active, "first_seq"), activeFirst))
        return reject("active first_seq must be a positive canonical decimal string");
    if (!IsNonNegativeSafeInteger(Field(*active, "legacy_prefix_records"), activeLegacy))
        return reject("active legacy_prefix_records must be a non-negative safe integer");
    const auto* activePrev = Field(*active, "first_prev_hash");
    if (!IsLowerHex64(activePrev)) return reject("active previous hash must be lowercase SHA-256 hex");
    if (activeFirst != expectedSeq) return reject("active sequence is not continuous");
    if (activePrev->str != expectedPrev) return reject("active previous hash is not continuous");
    if (activeLegacy > 0 && (segments->array.size() != 0 || coverageType != "complete" || activeFirst != 1))
        return reject("active legacy prefix is only allowed before the first complete-history segment");
    if (activeState->str == "pending" && activeLegacy != 0)
        return reject("pending active segment cannot contain a legacy prefix");
    return true;
}

inline bool ValidateManifestJson(const std::string& text, std::string& error) {
    try {
        const auto manifest = jsonlite::parse(text);
        return ValidateManifest(manifest, error);
    } catch (const std::exception& exception) {
        error = std::string("manifest JSON parse failed: ") + exception.what();
        return false;
    }
}

} // namespace audit_segments
} // namespace edr

#endif // EDR_AUDIT_SEGMENT_MANIFEST_H
