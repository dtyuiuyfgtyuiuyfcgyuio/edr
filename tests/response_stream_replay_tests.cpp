/*
 * response_stream_replay_tests.cpp - large-file full-history replay tests for
 * the native response audit ledger.
 */
#include "response_stream_replay_tests.h"

#include <windows.h>
#include "audit_ledger_test_cleanup.h"

#include <fstream>
#include <iterator>
#include <atomic>
#include <stdexcept>
#include <string>
#include <vector>

#include "response_server.h"

namespace edr {
struct AuditLedgerSegmentsTestAccess {
    static void RecordLimit(AuditLedgerSegments& segments, uint64_t limit) { segments.recordLimit_ = limit; }
};
struct ResponseAuditLedgerTestAccess {
    static void Sequence(ResponseAuditLedger& ledger, uint64_t value) {
        ledger.auditChainSeq_ = value;
    }
    static void RotateEvery(ResponseAuditLedger& ledger, uint64_t limit) {
        AuditLedgerSegmentsTestAccess::RecordLimit(ledger.segments_, limit);
    }
};
}

namespace {

#define SR_CHECK(condition) Check((condition), #condition, __LINE__)

constexpr size_t kLegacyRecordCount = 50001;
constexpr size_t kReplayRecentRecordCount = 50000;
constexpr size_t kReplayMiB = 1024 * 1024;

void Check(bool condition, const char* expression, int line) {
    if (!condition) {
        throw std::runtime_error("response stream replay test failed at line " +
            std::to_string(line) + ": " + expression);
    }
}

std::string TempPath(const char* prefix) {
    char directory[MAX_PATH] = {};
    SR_CHECK(GetTempPathA(MAX_PATH, directory) != 0);
    return std::string(directory) + prefix +
        std::to_string(GetCurrentProcessId()) + ".jsonl";
}

void RemoveIfPresent(const std::string& path) {
    RemoveAuditLedgerTestFiles(path);
}

uint64_t FileSize(const std::string& path) {
    HANDLE file = CreateFileA(path.c_str(), FILE_READ_ATTRIBUTES,
                              FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE,
                              nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL,
                              nullptr);
    SR_CHECK(file != INVALID_HANDLE_VALUE);
    LARGE_INTEGER size = {};
    const BOOL sized = GetFileSizeEx(file, &size);
    CloseHandle(file);
    SR_CHECK(sized != FALSE && size.QuadPart >= 0);
    return static_cast<uint64_t>(size.QuadPart);
}

std::string ReadAll(const std::string& path);

uint64_t ManifestStorageBytes(const std::string& path) {
    const auto manifestPath = path + ".segments.json";
    const auto manifest = jsonlite::parse(ReadAll(manifestPath));
    uint64_t total = FileSize(manifestPath) + FileSize(path + ".writer.lock");
    const auto add = [&](const jsonlite::Value& descriptor) {
        const auto file = (std::filesystem::u8path(path).parent_path() /
            std::filesystem::u8path(descriptor.object.at("file").str)).u8string();
        total += FileSize(file);
    };
    add(manifest.object.at("active"));
    for (const auto& entry : manifest.object.at("segments").array) add(entry);
    if (const auto* archived = manifest.find("archived_segments")) {
        for (const auto& entry : archived->array) add(entry);
    }
    return total;
}

std::string ReadAll(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    SR_CHECK(input.is_open());
    std::string contents((std::istreambuf_iterator<char>(input)),
                         std::istreambuf_iterator<char>());
    SR_CHECK(!input.bad());
    return contents;
}

std::string LegacyRequestId(size_t index) {
    return "legacy-" + std::to_string(index) + "-123456789abc";
}

void WriteLegacyPrefix(const std::string& path, size_t recordCount,
                       size_t paddingBytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    SR_CHECK(output.is_open());
    const std::string padding(paddingBytes, 'x');
    for (size_t index = 1; index <= recordCount; ++index) {
        output << "{\"requestId\":\"" << LegacyRequestId(index)
               << "\",\"padding\":\"" << padding
               << "\"}\n";
    }
    output.close();
    SR_CHECK(output.good());
}

edr::ResponseActionRequest MakeAction(const std::string& requestId,
                                      const std::string& timestamp) {
    edr::ResponseActionRequest request;
    request.requestId = requestId;
    request.timestamp = timestamp;
    request.pid = 12345;
    request.createTime100ns = 123456789;
    return request;
}

std::vector<std::string> BuildPendingSuffix(const std::string& requestId,
                                           const std::string& timestamp) {
    const std::string builderPath = TempPath("edr-response-stream-seed-");
    RemoveIfPresent(builderPath);
    std::vector<std::string> lines;
    std::string error;
    {
        edr::ResponseAuditLedger builder(
            [&](HANDLE, const std::string& line) {
                lines.push_back(line);
                return true;
            });
        if (!builder.Open(builderPath, error)) {
            throw std::runtime_error("could not open chain-line fixture builder: " +
                                     error);
        }
        const auto request = MakeAction(requestId, timestamp);
        if (!builder.Attempt(request, error)) {
            throw std::runtime_error("could not make pending fixture record: " +
                                     error);
        }
        builder.Close();
    }
    RemoveIfPresent(builderPath);
    SR_CHECK(lines.size() == 1);
    return lines;
}

std::vector<std::string> BuildCompletedSuffix(const std::string& requestId) {
    const std::string builderPath = TempPath("edr-response-stream-seed-complete-");
    RemoveIfPresent(builderPath);
    std::vector<std::string> lines;
    std::string error;
    {
        edr::ResponseAuditLedger builder(
            [&](HANDLE, const std::string& line) {
                lines.push_back(line);
                return true;
            });
        if (!builder.Open(builderPath, error))
            throw std::runtime_error("could not open completed chain fixture builder: " + error);
        const auto request = MakeAction(requestId, "134348719355421281");
        if (!builder.Attempt(request, error))
            throw std::runtime_error("could not make attempt fixture: " + error);
        edr::ResponseActionResult outcome;
        outcome.requestId = requestId;
        outcome.status = "terminated";
        if (!builder.Outcome(outcome, error))
            throw std::runtime_error("could not make outcome fixture: " + error);
        builder.Close();
    }
    RemoveIfPresent(builderPath);
    SR_CHECK(lines.size() == 2);
    return lines;
}

std::vector<std::string> BuildLargeSuffix(const std::string& firstId,
                                         const std::string& secondId,
                                         size_t largePayloadBytes) {
    const std::string builderPath = TempPath("edr-response-stream-seed-");
    RemoveIfPresent(builderPath);
    std::vector<std::string> lines;
    std::string error;
    {
        edr::ResponseAuditLedger builder(
            [&](HANDLE, const std::string& line) {
                lines.push_back(line);
                return true;
            });
        if (!builder.Open(builderPath, error)) {
            throw std::runtime_error("could not open chain-line fixture builder: " +
                                     error);
        }

        auto first = MakeAction(firstId, "134348719355421281");
        if (!builder.Attempt(first, error)) {
            throw std::runtime_error("could not make first chain fixture record: " +
                                     error);
        }
        edr::ResponseActionResult outcome;
        outcome.requestId = firstId;
        outcome.status.assign(largePayloadBytes, 's');
        if (!builder.Outcome(outcome, error)) {
            throw std::runtime_error("could not make large outcome fixture record: " +
                                     error);
        }
        auto second = MakeAction(secondId,
                                 std::string(largePayloadBytes, '7'));
        if (!builder.Attempt(second, error)) {
            throw std::runtime_error("could not make late pending fixture record: " +
                                     error);
        }
        builder.Close();
    }
    RemoveIfPresent(builderPath);
    SR_CHECK(lines.size() == 3);
    return lines;
}

void AppendLines(const std::string& path,
                 const std::vector<std::string>& lines) {
    std::ofstream output(path, std::ios::binary | std::ios::app);
    SR_CHECK(output.is_open());
    for (const auto& line : lines) output << line;
    output.close();
    SR_CHECK(output.good());
}

void MutateFirstChainHash(std::string& line) {
    const std::string field = "\"chain_hash\":\"";
    const size_t marker = line.find(field);
    SR_CHECK(marker != std::string::npos);
    const size_t value = marker + field.size();
    SR_CHECK(value < line.size());
    line[value] = line[value] == '0' ? '1' : '0';
}

void ReplaceFirstChainSequence(std::string& line, const std::string& sequence) {
    const std::string field = "\"chain_seq\":";
    const size_t marker = line.find(field);
    SR_CHECK(marker != std::string::npos);
    const size_t begin = marker + field.size();
    size_t end = begin;
    while (end < line.size() && line[end] >= '0' && line[end] <= '9') ++end;
    SR_CHECK(end > begin);
    line.replace(begin, end - begin, sequence);
}

void TestResponseAuditStreamsLargeLegacyPrefixAndLatePending() {
    const std::string path = TempPath("edr-response-stream-valid-");
    RemoveIfPresent(path);
    WriteLegacyPrefix(path, kLegacyRecordCount, 160);
    const std::string pendingId = "stream-pending-1234-1234-123456789abc";
    AppendLines(path, BuildPendingSuffix(pendingId, "134348719355421281"));
    SR_CHECK(FileSize(path) > 8 * kReplayMiB);

    edr::ResponseAuditLedger ledger;
    std::string error;
    if (!ledger.Open(path, error)) {
        throw std::runtime_error("large legacy response history failed to replay: " +
                                 error);
    }
    const size_t expiredCount = kLegacyRecordCount + 1 -
        kReplayRecentRecordCount;
    for (size_t index = 1; index <= expiredCount; ++index)
        SR_CHECK(!ledger.Contains(LegacyRequestId(index)));
    SR_CHECK(ledger.Contains(LegacyRequestId(expiredCount + 1)));
    SR_CHECK(ledger.Contains(LegacyRequestId(kLegacyRecordCount)));
    SR_CHECK(ledger.Contains(pendingId));
    const auto state = ledger.State();
    SR_CHECK(state.available && state.pending && !state.writable);

    auto blocked = MakeAction("blocked-after-pending-1234-123456789abc",
                              "134348719355421282");
    SR_CHECK(!ledger.Attempt(blocked, error));
    SR_CHECK(error == "prior attempt has no outcome");
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAuditRejectsTamperedEarlyChainBeyondEightMiB() {
    const std::string path = TempPath("edr-response-stream-tampered-");
    RemoveIfPresent(path);
    auto lines = BuildLargeSuffix(
        "stream-first-1234-123456789abc",
        "stream-late-1234-123456789abc", 4 * kReplayMiB + 64);
    MutateFirstChainHash(lines.front());
    AppendLines(path, lines);
    SR_CHECK(FileSize(path) > 8 * kReplayMiB);
    const std::string before = ReadAll(path);

    edr::ResponseAuditLedger ledger;
    std::string error;
    SR_CHECK(!ledger.Open(path, error));
    SR_CHECK(!ledger.State().available);
    SR_CHECK(ReadAll(path) == before);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAuditRejectsOversizedRecord() {
    const std::string path = TempPath("edr-response-stream-oversized-");
    RemoveIfPresent(path);
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    SR_CHECK(output.is_open());
    output << "{\"requestId\":\"oversized-1234-123456789abc\",\"padding\":\""
           << std::string(8 * kReplayMiB + 1, 'x') << "\"}\n";
    output.close();
    SR_CHECK(output.good());
    const std::string before = ReadAll(path);

    edr::ResponseAuditLedger ledger;
    std::string error;
    SR_CHECK(!ledger.Open(path, error));
    SR_CHECK(!ledger.State().available);
    SR_CHECK(ReadAll(path) == before);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAuditRejectsMalformedAndTruncatedStream() {
    const std::string malformedPath = TempPath("edr-response-stream-malformed-");
    RemoveIfPresent(malformedPath);
    {
        std::ofstream output(malformedPath, std::ios::binary | std::ios::trunc);
        SR_CHECK(output.is_open());
        output << "{\"requestId\":\"malformed-1234-123456789abc\"}\n"
                  "{\"record_type\":\n";
    }
    const std::string malformedBefore = ReadAll(malformedPath);
    edr::ResponseAuditLedger malformed;
    std::string error;
    SR_CHECK(!malformed.Open(malformedPath, error));
    SR_CHECK(ReadAll(malformedPath) == malformedBefore);
    malformed.Close();
    RemoveIfPresent(malformedPath);

    const std::string truncatedPath = TempPath("edr-response-stream-truncated-");
    RemoveIfPresent(truncatedPath);
    {
        std::ofstream output(truncatedPath, std::ios::binary | std::ios::trunc);
        SR_CHECK(output.is_open());
        output << "{\"requestId\":\"truncated-1234-123456789abc\"}";
    }
    const std::string truncatedBefore = ReadAll(truncatedPath);
    edr::ResponseAuditLedger truncated;
    SR_CHECK(!truncated.Open(truncatedPath, error));
    SR_CHECK(ReadAll(truncatedPath) == truncatedBefore);
    truncated.Close();
    RemoveIfPresent(truncatedPath);
}

void TestResponseAuditRejectsInvalidUtf8() {
    const std::string path = TempPath("edr-response-stream-invalid-utf8-");
    RemoveIfPresent(path);
    {
        std::ofstream output(path, std::ios::binary | std::ios::trunc);
        SR_CHECK(output.is_open());
        output << "{\"requestId\":\"invalid-utf8-1234-123456789abc\",\"padding\":\"";
        output.put(static_cast<char>(0xc3)); // Truncated UTF-8 two-byte sequence.
        output << "\"}\n";
    }
    const std::string before = ReadAll(path);

    edr::ResponseAuditLedger ledger;
    std::string error;
    SR_CHECK(!ledger.Open(path, error));
    SR_CHECK(!ledger.State().available);
    SR_CHECK(ReadAll(path) == before);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAuditRejectsUnsafeChainSequence() {
    const std::vector<std::string> unsafeSequences = {
        "9007199254740992", // First integer that cannot be represented safely.
        "9007199254740993", // Rounds when parsed as a JSON double.
        "18446744073709551615", // UINT64_MAX rounds to 2^64 as a double.
        "18446744073709551616" // 2^64, outside uint64_t conversion range.
    };
    for (size_t index = 0; index < unsafeSequences.size(); ++index) {
        const std::string prefix = "edr-response-stream-unsafe-sequence-" +
                                   std::to_string(index) + "-";
        const std::string path = TempPath(prefix.c_str());
        RemoveIfPresent(path);
        auto lines = BuildPendingSuffix(
            "stream-unsafe-sequence-123456789abc", "134348719355421283");
        ReplaceFirstChainSequence(lines.front(), unsafeSequences[index]);
        AppendLines(path, lines);
        const std::string before = ReadAll(path);

        edr::ResponseAuditLedger ledger;
        std::string error;
        SR_CHECK(!ledger.Open(path, error));
        SR_CHECK(!ledger.State().available);
        SR_CHECK(ReadAll(path) == before);
        ledger.Close();
        RemoveIfPresent(path);
    }
}

void TestResponseAuditRejectsChainedOutcomeWithoutExplicitRequestId() {
    const std::string path = TempPath("edr-response-stream-missing-outcome-id-");
    RemoveIfPresent(path);
    const std::string requestId = "stream-outcome-id-1234-123456789abc";
    auto lines = BuildCompletedSuffix(requestId);
    const std::string idField = "\"requestId\":\"" + requestId + "\",";
    const size_t marker = lines[1].find(idField);
    SR_CHECK(marker != std::string::npos);
    lines[1].erase(marker, idField.size());
    AppendLines(path, lines);
    const std::string before = ReadAll(path);

    edr::ResponseAuditLedger ledger;
    std::string error;
    SR_CHECK(!ledger.Open(path, error));
    SR_CHECK(!ledger.State().available);
    SR_CHECK(ReadAll(path) == before);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAuditRejectsUnsafeIntegerPayload() {
    const std::string path = TempPath("edr-response-stream-unsafe-payload-");
    RemoveIfPresent(path);
    auto lines = BuildPendingSuffix(
        "stream-unsafe-payload-1234-123456789abc", "134348719355421281");
    const std::string pidField = "\"pid\":12345";
    const size_t marker = lines.front().find(pidField);
    SR_CHECK(marker != std::string::npos);
    lines.front().replace(marker, pidField.size(), "\"pid\":9007199254740992");
    AppendLines(path, lines);
    const std::string before = ReadAll(path);

    edr::ResponseAuditLedger ledger;
    std::string error;
    SR_CHECK(!ledger.Open(path, error));
    SR_CHECK(!ledger.State().available);
    SR_CHECK(ReadAll(path) == before);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAuditReportsSegmentStatus() {
    const std::string path = TempPath("edr-response-segment-status-");
    RemoveIfPresent(path);
    std::string error;
    edr::ResponseAuditLedger ledger;
    SR_CHECK(ledger.Open(path, error, 2, 2 * kReplayMiB));
    auto state = ledger.State();
    SR_CHECK(state.available && state.segmented && state.writable);
    SR_CHECK(!state.pending);
    SR_CHECK(state.segmentSequence == 1 && state.segmentRecords == 0);
    SR_CHECK(state.segmentBytes == 0);
    SR_CHECK(state.segmentRecordLimit == 2);
    SR_CHECK(state.segmentByteLimit == 2 * kReplayMiB);
    SR_CHECK(state.sealedSegments == 0);

    for (int index = 0; index < 2; ++index) {
        const auto request = MakeAction(
            "segment-status-" + std::to_string(index) + "-123456789abc",
            std::to_string(200 + index));
        SR_CHECK(ledger.Attempt(request, error));
        edr::ResponseActionResult outcome;
        outcome.requestId = request.requestId;
        outcome.status = "terminated";
        SR_CHECK(ledger.Outcome(outcome, error));
    }
    state = ledger.State();
    SR_CHECK(state.writable && !state.pending);
    SR_CHECK(state.segmentSequence == 3 && state.segmentRecords == 2);
    SR_CHECK(state.sealedSegments == 1);
    SR_CHECK(state.segmentBytes > 0);
    ledger.Close();

    edr::ResponseAuditLedger restored;
    SR_CHECK(restored.Open(path, error, 2, 2 * kReplayMiB));
    state = restored.State();
    SR_CHECK(state.available && state.segmented && state.writable);
    SR_CHECK(state.segmentSequence == 3 && state.segmentRecords == 2);
    SR_CHECK(state.sealedSegments == 1);
    SR_CHECK(state.segmentRecordLimit == 2);
    SR_CHECK(state.segmentByteLimit == 2 * kReplayMiB);
    restored.Close();
    RemoveIfPresent(path);
}

} // namespace

void TestResponseAuditRetainedRangeCheckpointAndReplayDeduplication() {
    const std::string path = TempPath("edr-response-retained-checkpoint-");
    RemoveIfPresent(path);
    std::string error;
    const auto req0 = MakeAction("retained-req-0-123456789abc", "300");
    const auto req1 = MakeAction("retained-req-1-123456789abc", "301");
    const auto req2 = MakeAction("retained-req-2-123456789abc", "302");
    {
        edr::ResponseAuditLedger ledger;
        SR_CHECK(ledger.Open(path, error, 2, 2 * kReplayMiB));
        for (const auto& req : {req0, req1, req2}) {
            SR_CHECK(ledger.Attempt(req, error));
            edr::ResponseActionResult outcome;
            outcome.requestId = req.requestId;
            outcome.status = "terminated";
            SR_CHECK(ledger.Outcome(outcome, error));
        }
        auto state = ledger.State();
        SR_CHECK(state.sealedSegments == 2);
        SR_CHECK(state.archivedSegments == 0);
        SR_CHECK(state.coverageStatus == "complete");
        SR_CHECK(ledger.RetainHotSegments(1, error));
        state = ledger.State();
        SR_CHECK(state.sealedSegments == 1);
        SR_CHECK(state.archivedSegments == 1);
        SR_CHECK(state.coverageStatus == "retained_range");
        ledger.Close();
    }
    const auto manifest = jsonlite::parse(ReadAll(path + ".segments.json"));
    SR_CHECK(manifest.object.at("coverage").object.at("status").str == "retained_range");
    SR_CHECK(manifest.object.at("coverage").object.at("first_seq").str == "3");
    SR_CHECK(manifest.object.at("archived_segments").array.size() == 1);
    SR_CHECK(manifest.object.at("segments").array.size() == 1);
    SR_CHECK(manifest.object.at("checkpoint").object.at("upto_seq").str == "2");
    SR_CHECK(!manifest.object.at("checkpoint").object.at("pending_attempt").boolean);

    {
        edr::ResponseAuditLedger reopened;
        SR_CHECK(reopened.Open(path, error, 2, 2 * kReplayMiB));
        const auto state = reopened.State();
        SR_CHECK(state.available && state.writable && !state.pending);
        SR_CHECK(state.coverageStatus == "retained_range");
        SR_CHECK(state.sealedSegments == 1 && state.archivedSegments == 1);
        SR_CHECK(reopened.Contains(req0.requestId));
        SR_CHECK(reopened.Contains(req1.requestId));
        SR_CHECK(reopened.Contains(req2.requestId));
        SR_CHECK(!reopened.Attempt(req0, error));
        SR_CHECK(error == "requestId replay");
        const auto req3 = MakeAction("retained-req-3-123456789abc", "303");
        SR_CHECK(reopened.Attempt(req3, error));
        edr::ResponseActionResult outcome;
        outcome.requestId = req3.requestId;
        outcome.status = "terminated";
        SR_CHECK(reopened.Outcome(outcome, error));
        reopened.Close();
    }

    const std::string originalManifestRaw = ReadAll(path + ".segments.json");
    const auto archivedPath = (std::filesystem::u8path(path).parent_path() /
        std::filesystem::u8path(manifest.object.at("archived_segments").array[0].object.at("file").str)).u8string();
    const std::string originalArchive = ReadAll(archivedPath);
    {
        std::ofstream out(archivedPath, std::ios::binary | std::ios::trunc);
        out << originalArchive.substr(0, originalArchive.size() - 1);
    }
    {
        edr::ResponseAuditLedger tampered;
        SR_CHECK(!tampered.Open(path, error, 2, 2 * kReplayMiB));
        tampered.Close();
    }
    {
        std::ofstream out(archivedPath, std::ios::binary | std::ios::trunc);
        out << originalArchive;
    }
    {
        const auto heldPath = archivedPath + ".held";
        std::filesystem::rename(std::filesystem::u8path(archivedPath), std::filesystem::u8path(heldPath));
        edr::ResponseAuditLedger missingArchive;
        const bool opened = missingArchive.Open(path, error, 2, 2 * kReplayMiB);
        missingArchive.Close();
        std::filesystem::rename(std::filesystem::u8path(heldPath), std::filesystem::u8path(archivedPath));
        SR_CHECK(!opened);
    }
    {
        std::string raw = originalManifestRaw;
        const auto uptoPos = raw.find("\"upto_seq\":\"2\"");
        SR_CHECK(uptoPos != std::string::npos);
        raw.replace(uptoPos, 14, "\"upto_seq\":\"1\"");
        std::ofstream out(path + ".segments.json", std::ios::binary | std::ios::trunc);
        out << raw;
    }
    {
        edr::ResponseAuditLedger tampered;
        SR_CHECK(!tampered.Open(path, error, 2, 2 * kReplayMiB));
        tampered.Close();
    }
    {
        std::ofstream out(path + ".segments.json", std::ios::binary | std::ios::trunc);
        out << originalManifestRaw;
    }
    // A syntactically valid checkpoint must not authorize replay of an
    // archived request after its ID has been changed independently.
    {
        std::string raw = originalManifestRaw;
        const auto pos = raw.find(req0.requestId);
        SR_CHECK(pos != std::string::npos);
        raw.replace(pos, req0.requestId.size(), "retained-req-x-123456789abc");
        std::ofstream out(path + ".segments.json", std::ios::binary | std::ios::trunc);
        out << raw;
    }
    {
        edr::ResponseAuditLedger tampered;
        SR_CHECK(!tampered.Open(path, error, 2, 2 * kReplayMiB));
        tampered.Close();
    }
    {
        std::ofstream out(path + ".segments.json", std::ios::binary | std::ios::trunc);
        out << originalManifestRaw;
    }
    RemoveIfPresent(path);

    const std::string pendingPath = TempPath("edr-response-retained-pending-refuse-");
    RemoveIfPresent(pendingPath);
    {
        edr::ResponseAuditLedger ledger;
        SR_CHECK(ledger.Open(pendingPath, error, 1, 2 * kReplayMiB));
        const auto splitReq = MakeAction("retained-split-123456789abc", "400");
        SR_CHECK(ledger.Attempt(splitReq, error));
        edr::ResponseActionResult outcome;
        outcome.requestId = splitReq.requestId;
        outcome.status = "terminated";
        SR_CHECK(ledger.Outcome(outcome, error));
        SR_CHECK(!ledger.RetainHotSegments(0, error));
        SR_CHECK(ledger.State().coverageStatus == "complete");
        ledger.Close();
    }
    RemoveIfPresent(pendingPath);
}

void TestResponseAttemptReservesOutcomeSequence() {
    const std::string path = TempPath("edr-response-sequence-reserve-");
    RemoveIfPresent(path);
    std::string error;
    size_t writes = 0;
    edr::ResponseAuditLedger ledger([&](HANDLE, const std::string&) { ++writes; return true; });
    SR_CHECK(ledger.Open(path, error));
    edr::ResponseAuditLedgerTestAccess::Sequence(ledger, 9007199254740990ULL);
    const auto request = MakeAction("sequence-reserve-123456789abc", "123");
    SR_CHECK(!ledger.Attempt(request, error));
    SR_CHECK(writes == 0);
    SR_CHECK(!ledger.State().pending);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseAttemptReservesOutcomeCapacityAcrossRestart() {
    const std::string blockedPath = TempPath("edr-response-quota-blocked-");
    RemoveIfPresent(blockedPath);
    {
        edr::ResponseAuditLedger blocked;
        blocked.SetStorageLimits(1, 8ull * kReplayMiB);
        std::string blockedError;
        SR_CHECK(blocked.Open(blockedPath, blockedError));
        const auto before = blocked.State();
        SR_CHECK(before.totalBytes < before.quotaBytes);
        SR_CHECK(!before.writable);
        SR_CHECK(before.storageState == "quota_exhausted");
        SR_CHECK(!blocked.Attempt(
            MakeAction("quota-blocked-123456789abc", "550"), blockedError));
        const auto after = blocked.State();
        SR_CHECK(after.available && !after.pending);
        SR_CHECK(after.storageState == "quota_exhausted");
        SR_CHECK(after.totalBytes == before.totalBytes);
        blocked.Close();
    }
    RemoveIfPresent(blockedPath);

    const std::string path = TempPath("edr-response-quota-reservation-");
    RemoveIfPresent(path);
    constexpr uint64_t quota = 16ull * kReplayMiB;
    std::string error;
    const auto request = MakeAction("quota-pending-123456789abc", "551");
    {
        edr::ResponseAuditLedger ledger;
        ledger.SetStorageLimits(1, quota);
        SR_CHECK(ledger.Open(path, error));
        SR_CHECK(ledger.Attempt(request, error));
        const auto state = ledger.State();
        SR_CHECK(state.pending && state.totalBytes < quota);
        SR_CHECK(state.quotaBytes == quota);
        ledger.Close();
    }

    {
        edr::ResponseAuditLedger reopened;
        reopened.SetStorageLimits(1, quota);
        SR_CHECK(reopened.Open(path, error));
        auto state = reopened.State();
        SR_CHECK(state.available && state.pending && !state.writable);
        edr::ResponseActionResult mismatch;
        mismatch.requestId = "different-request-123456789abc";
        mismatch.status = "terminated";
        SR_CHECK(!reopened.Outcome(mismatch, error));
        SR_CHECK(reopened.State().pending);
        edr::ResponseActionResult outcome;
        outcome.requestId = request.requestId;
        outcome.status = "terminated";
        SR_CHECK(reopened.Outcome(outcome, error));
        state = reopened.State();
        SR_CHECK(!state.pending && state.writable);
        SR_CHECK(state.totalBytes <= quota);
        reopened.Close();
    }
    RemoveIfPresent(path);
}

void TestLegacyByteLimitAllowsOneOversizedRecordInEmptySegment() {
    const std::string path = TempPath("edr-response-legacy-byte-soft-limit-");
    RemoveIfPresent(path);
    std::string error;
    edr::ResponseAuditLedger ledger;
    SR_CHECK(ledger.Open(path, error, 100000, 1));
    const auto request = MakeAction("legacy-byte-limit-123456789abc", "571");
    SR_CHECK(ledger.Attempt(request, error));
    auto state = ledger.State();
    SR_CHECK(state.segmentRecords == 1 && state.segmentBytes > 1);
    edr::ResponseActionResult outcome;
    outcome.requestId = request.requestId;
    outcome.status = "terminated";
    SR_CHECK(ledger.Outcome(outcome, error));
    state = ledger.State();
    SR_CHECK(state.sealedSegments == 1 && state.segmentRecords == 1);
    ledger.Close();
    RemoveIfPresent(path);
}

void TestResponseQuotaCountsArchivedOriginalsAndMetadata() {
    const std::string path = TempPath("edr-response-quota-archive-");
    RemoveIfPresent(path);
    constexpr uint64_t quota = 64ull * kReplayMiB;
    std::string error;
    {
        edr::ResponseAuditLedger ledger;
        ledger.SetStorageLimits(1, quota);
        SR_CHECK(ledger.Open(path, error, 2, 16 * kReplayMiB));
        for (int index = 0; index < 3; ++index) {
            const auto request = MakeAction(
                "quota-archive-" + std::to_string(index) + "-123456789abc",
                std::to_string(560 + index));
            SR_CHECK(ledger.Attempt(request, error));
            edr::ResponseActionResult outcome;
            outcome.requestId = request.requestId;
            outcome.status = "terminated";
            SR_CHECK(ledger.Outcome(outcome, error));
        }
        const auto state = ledger.State();
        SR_CHECK(state.archivedSegments == 1);
        SR_CHECK(state.totalBytes == ManifestStorageBytes(path));
        SR_CHECK(state.manifestBytes == FileSize(path + ".segments.json"));
        SR_CHECK(state.totalBytes > state.segmentBytes + state.manifestBytes);
        ledger.Close();
    }

    const auto manifest = jsonlite::parse(ReadAll(path + ".segments.json"));
    const auto archivedPath = (std::filesystem::u8path(path).parent_path() /
        std::filesystem::u8path(manifest.object.at("archived_segments").array[0]
            .object.at("file").str)).u8string();
    const auto archivedOriginal = ReadAll(archivedPath);
    const uint64_t existingBytes = ManifestStorageBytes(path);
    {
        edr::ResponseAuditLedger full;
        full.SetStorageLimits(1, existingBytes);
        SR_CHECK(full.Open(path, error, 2, 16 * kReplayMiB));
        const auto before = full.State();
        SR_CHECK(before.totalBytes == existingBytes);
        SR_CHECK(before.quotaBytes == existingBytes);
        SR_CHECK(before.storageState == "quota_exhausted");
        const auto rejected = MakeAction("quota-full-123456789abc", "570");
        SR_CHECK(!full.Attempt(rejected, error));
        SR_CHECK(!full.State().pending);
        SR_CHECK(full.State().totalBytes == existingBytes);
        full.Close();
    }
    SR_CHECK(ReadAll(archivedPath) == archivedOriginal);
    {
        const uint64_t rotationQuota = existingBytes + 9ull * kReplayMiB;
        edr::ResponseAuditLedger rotationBlocked;
        rotationBlocked.SetStorageLimits(1, rotationQuota);
        SR_CHECK(rotationBlocked.Open(path, error, 2, 16 * kReplayMiB));
        const auto before = rotationBlocked.State();
        SR_CHECK(before.totalBytes < before.quotaBytes);
        SR_CHECK(!before.writable);
        SR_CHECK(before.storageState == "quota_exhausted");
        SR_CHECK(before.totalBytes == existingBytes);
        SR_CHECK(before.segmentSequence == 5 && before.segmentRecords == 2);
        rotationBlocked.Close();
    }
    SR_CHECK(ReadAll(archivedPath) == archivedOriginal);
    {
        const uint64_t warningQuota = existingBytes + existingBytes / 10;
        edr::ResponseAuditLedger warning;
        warning.SetStorageLimits(1, warningQuota);
        SR_CHECK(warning.Open(path, error, 2, 16 * kReplayMiB));
        const auto state = warning.State();
        SR_CHECK(state.quotaWarning);
        SR_CHECK(state.storageState == "quota_exhausted");
        SR_CHECK(state.totalBytes == existingBytes);
        warning.Close();
    }
    SR_CHECK(ReadAll(archivedPath) == archivedOriginal);
    RemoveIfPresent(path);
}

void TestResponseQuotaCountsCrashLeftManifestTemporary() {
    const std::string path = TempPath("edr-response-orphan-manifest-temp-");
    const std::string tempPath = path + ".segments.json.123.456.tmp";
    RemoveIfPresent(path);
    DeleteFileA(tempPath.c_str());
    {
        edr::ResponseAuditLedger initial;
        initial.SetStorageLimits(1, 64ull * kReplayMiB);
        std::string error;
        SR_CHECK(initial.Open(path, error));
        initial.Close();
    }

    const std::string orphanBytes(4096, 'm');
    {
        std::ofstream orphan(tempPath, std::ios::binary | std::ios::trunc);
        SR_CHECK(orphan.is_open());
        orphan.write(orphanBytes.data(),
                     static_cast<std::streamsize>(orphanBytes.size()));
        orphan.close();
        SR_CHECK(orphan.good());
    }
    const uint64_t expectedBytes = ManifestStorageBytes(path) + orphanBytes.size();
    std::string error;
    {
        edr::ResponseAuditLedger reopened;
        reopened.SetStorageLimits(1, expectedBytes);
        SR_CHECK(reopened.Open(path, error));
        const auto state = reopened.State();
        SR_CHECK(state.totalBytes == expectedBytes);
        SR_CHECK(state.manifestBytes ==
            FileSize(path + ".segments.json") + orphanBytes.size());
        SR_CHECK(state.storageState == "quota_exhausted");
        SR_CHECK(!reopened.Attempt(
            MakeAction("orphan-temp-full-123456789abc", "580"), error));
        reopened.Close();
    }
    SR_CHECK(ReadAll(tempPath) == orphanBytes);
    DeleteFileA(tempPath.c_str());
    RemoveIfPresent(path);
}

void TestManifestTemporaryInventoryRejectsHardLinks() {
    const std::string path = TempPath("edr-response-manifest-temp-hardlink-");
    const std::string tempPath = path + ".segments.json.321.654.tmp";
    const std::string linkPath = path + ".segments.json-held.tmp";
    RemoveIfPresent(path);
    DeleteFileA(tempPath.c_str());
    DeleteFileA(linkPath.c_str());
    {
        edr::ResponseAuditLedger initial;
        initial.SetStorageLimits(1, 64ull * kReplayMiB);
        std::string error;
        SR_CHECK(initial.Open(path, error));
        initial.Close();
    }
    const std::string orphan = "crash-left-manifest-bytes";
    {
        std::ofstream file(tempPath, std::ios::binary | std::ios::trunc);
        SR_CHECK(file.is_open());
        file.write(orphan.data(), static_cast<std::streamsize>(orphan.size()));
        file.close();
        SR_CHECK(file.good());
    }
    SR_CHECK(CreateHardLinkA(linkPath.c_str(), tempPath.c_str(), nullptr));
    {
        edr::ResponseAuditLedger linked;
        linked.SetStorageLimits(1, 64ull * kReplayMiB);
        std::string error;
        SR_CHECK(!linked.Open(path, error));
        SR_CHECK(!error.empty());
        linked.Close();
    }
    SR_CHECK(ReadAll(tempPath) == orphan);
    SR_CHECK(ReadAll(linkPath) == orphan);
    DeleteFileA(linkPath.c_str());
    DeleteFileA(tempPath.c_str());
    RemoveIfPresent(path);
}

void TestResponseServerListenerFailureAfterServingConnectionIsReported() {
    const std::string suffix = std::to_string(GetCurrentProcessId());
    const std::string keyPath = "edr-native-response-health-key-" + suffix + ".txt";
    const std::string auditPath = "edr-native-response-health-audit-" + suffix + ".jsonl";
    {
        std::ofstream key(keyPath, std::ios::binary | std::ios::trunc);
        key << "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=";
        std::ofstream audit(auditPath, std::ios::binary | std::ios::trunc);
    }
    std::atomic<unsigned> eventCalls{0};
    std::atomic<unsigned> served{0};
    edr::ResponseServer server([&eventCalls]() -> HANDLE {
        const unsigned call = ++eventCalls;
        if (call > 1) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        return CreateEventW(nullptr, TRUE, FALSE, nullptr);
    }, [](HANDLE, OVERLAPPED* overlapped) -> BOOL {
        SetEvent(overlapped->hEvent);
        return TRUE;
    }, [&served] { ++served; });
    std::string error;
    SR_CHECK(server.Start("\\\\.\\pipe\\edr-response-health-" + suffix,
        keyPath, auditPath, false, error));

    auto status = server.HealthSnapshot();
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (status.state != "failed" && GetTickCount64() < deadline) {
        Sleep(10);
        status = server.HealthSnapshot();
    }
    SR_CHECK(status.state == "failed");
    SR_CHECK(status.listenerFailures == 1);
    SR_CHECK(status.lastError == ERROR_NOT_ENOUGH_MEMORY);
    SR_CHECK(served.load() == 1);
    server.Stop();
    DeleteFileA(keyPath.c_str());
    RemoveAuditLedgerTestFiles(auditPath);
}

void TestResponseServerInitialListenerFailureIsReported() {
    const std::string suffix = std::to_string(GetCurrentProcessId()) + "-initial";
    const std::string keyPath = "edr-native-response-health-key-" + suffix + ".txt";
    const std::string auditPath = "edr-native-response-health-audit-" + suffix + ".jsonl";
    {
        std::ofstream key(keyPath, std::ios::binary | std::ios::trunc);
        key << "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=";
        std::ofstream audit(auditPath, std::ios::binary | std::ios::trunc);
    }
    edr::ResponseServer server([]() -> HANDLE {
        SetLastError(ERROR_ACCESS_DENIED);
        return nullptr;
    });
    std::string error;
    SR_CHECK(server.Start("\\\\.\\pipe\\edr-response-health-" + suffix,
        keyPath, auditPath, false, error));
    auto status = server.HealthSnapshot();
    const ULONGLONG deadline = GetTickCount64() + 5000;
    while (status.state != "failed" && GetTickCount64() < deadline) {
        Sleep(10);
        status = server.HealthSnapshot();
    }
    SR_CHECK(status.state == "failed");
    SR_CHECK(status.listenerFailures == 1);
    SR_CHECK(status.lastError == ERROR_ACCESS_DENIED);
    server.Stop();
    SR_CHECK(server.HealthSnapshot().state == "failed");
    DeleteFileA(keyPath.c_str());
    RemoveAuditLedgerTestFiles(auditPath);
}

void TestResponseServerNormalStopIsNotListenerFailure() {
    const std::string suffix = std::to_string(GetCurrentProcessId()) + "-stop";
    const std::string keyPath = "edr-native-response-health-key-" + suffix + ".txt";
    const std::string auditPath = "edr-native-response-health-audit-" + suffix + ".jsonl";
    {
        std::ofstream key(keyPath, std::ios::binary | std::ios::trunc);
        key << "WlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlpaWlo=";
        std::ofstream audit(auditPath, std::ios::binary | std::ios::trunc);
    }
    edr::ResponseServer server;
    server.SetAuditStorageLimits(1, 16ull * kReplayMiB);
    std::string error;
    SR_CHECK(server.Start("\\\\.\\pipe\\edr-response-health-" + suffix,
        keyPath, auditPath, false, error));
    const ULONGLONG deadline = GetTickCount64() + 5000;
    auto status = server.HealthSnapshot();
    while (status.state != "listening" && GetTickCount64() < deadline) {
        Sleep(10);
        status = server.HealthSnapshot();
    }
    SR_CHECK(status.state == "listening");
    SR_CHECK(status.auditAvailable && status.auditWritable);
    SR_CHECK(!status.auditPending && status.auditSegmented);
    SR_CHECK(status.auditSegmentSequence == 1 && status.auditSegmentRecords == 0);
    SR_CHECK(status.auditSegmentBytes == 0);
    SR_CHECK(status.auditSegmentRecordLimit == 100000);
    SR_CHECK(status.auditSegmentByteLimit == 64ull * 1024ull * 1024ull);
    SR_CHECK(status.auditSealedSegments == 0);
    SR_CHECK(status.storageState == "ready");
    SR_CHECK(status.quotaBytes == 16ull * kReplayMiB);
    SR_CHECK(status.manifestBytes > 0 && status.totalBytes >= status.manifestBytes);
    server.Stop();
    status = server.HealthSnapshot();
    SR_CHECK(status.state == "stopped");
    SR_CHECK(status.listenerFailures == 0);
    DeleteFileA(keyPath.c_str());
    RemoveAuditLedgerTestFiles(auditPath);
}

void RunResponseStreamReplayTests() {
    {
        const auto path = TempPath("edr-response-cross-segment-");
        RemoveIfPresent(path); std::string error;
        const auto first = MakeAction("rotation-first-123456789abc", "123");
        const auto pending = MakeAction("rotation-pending-123456789abc", "124");
        {
            edr::ResponseAuditLedger ledger;
            SR_CHECK(ledger.Open(path, error));
            edr::ResponseAuditLedgerTestAccess::RotateEvery(ledger, 1);
            SR_CHECK(ledger.Attempt(first, error));
            edr::ResponseActionResult outcome; outcome.requestId = first.requestId; outcome.status = "terminated";
            SR_CHECK(ledger.Outcome(outcome, error));
            SR_CHECK(ledger.Attempt(pending, error));
            ledger.Close();
        }
        const auto manifest = jsonlite::parse(ReadAll(path + ".segments.json"));
        SR_CHECK(manifest.object.at("segments").array.size() == 2);
        edr::ResponseAuditLedger restored;
        SR_CHECK(restored.Open(path, error));
        SR_CHECK(restored.Contains(first.requestId) && restored.Contains(pending.requestId));
        SR_CHECK(restored.State().pending && !restored.State().writable);
        SR_CHECK(!restored.Attempt(MakeAction("rotation-blocked-123456789abc", "125"), error));
        restored.Close(); RemoveIfPresent(path);
    }
    TestResponseServerInitialListenerFailureIsReported();
    TestResponseServerNormalStopIsNotListenerFailure();
    TestResponseServerListenerFailureAfterServingConnectionIsReported();
    TestResponseAttemptReservesOutcomeSequence();
    TestResponseAuditRejectsInvalidUtf8();
    TestResponseAuditStreamsLargeLegacyPrefixAndLatePending();
    TestResponseAuditRejectsTamperedEarlyChainBeyondEightMiB();
    TestResponseAuditRejectsOversizedRecord();
    TestResponseAuditRejectsMalformedAndTruncatedStream();
    TestResponseAuditRejectsUnsafeChainSequence();
    TestResponseAuditRejectsChainedOutcomeWithoutExplicitRequestId();
    TestResponseAuditRejectsUnsafeIntegerPayload();
    TestResponseAuditReportsSegmentStatus();
    TestResponseAuditRetainedRangeCheckpointAndReplayDeduplication();
    TestResponseAttemptReservesOutcomeCapacityAcrossRestart();
    TestLegacyByteLimitAllowsOneOversizedRecordInEmptySegment();
    TestResponseQuotaCountsArchivedOriginalsAndMetadata();
    TestResponseQuotaCountsCrashLeftManifestTemporary();
    TestManifestTemporaryInventoryRejectsHardLinks();
}
