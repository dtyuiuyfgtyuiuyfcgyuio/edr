#include "audit_segment_manifest.h"

#include <fstream>
#include <algorithm>
#include <iostream>
#include <iterator>
#include <string>

namespace {

bool Require(bool condition, const char* message) {
    if (condition) return true;
    std::cerr << "FAIL: " << message << '\n';
    return false;
}

} // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::cerr << "usage: edr_audit_segment_manifest_tests <complete-fixture.json> [retained-fixture.json]\n";
        return 2;
    }
    std::string text;
    for (int index = 1; index < argc; ++index) {
        std::ifstream input(argv[index], std::ios::binary);
        if (!input) {
            std::cerr << "could not open shared v1 manifest fixture: " << argv[index] << '\n';
            return 2;
        }
        const std::string current((std::istreambuf_iterator<char>(input)),
                                  std::istreambuf_iterator<char>());
        std::string error;
        if (!Require(edr::audit_segments::ValidateManifestJson(current, error),
                     "C++ accepts the shared Node/C++ v1 manifest fixture")) {
            std::cerr << error << '\n';
            return 1;
        }
        if (index == 1) text = current;
    }
    std::string error;
    const auto manifest = jsonlite::parse(text);
    auto invalid = manifest;
    invalid.object["version"] = jsonlite::Value::makeNumber(2);
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "unsupported manifest version is rejected")) return 1;

    invalid = manifest;
    invalid.object["active"].object["file"] = jsonlite::Value::makeString("..\\outside.jsonl");
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "active path traversal is rejected")) return 1;

    invalid = manifest;
    auto sealed = jsonlite::parse(R"({"file":"alerts-old.jsonl","state":"sealed","first_seq":"1","last_seq":"1","bytes":"100","record_count":"1","legacy_prefix_records":0})");
    sealed.object["first_prev_hash"] = jsonlite::Value::makeString(edr::audit_segments::kZeroHash);
    sealed.object["last_hash"] = jsonlite::Value::makeString(std::string(64, 'a'));
    sealed.object["sha256"] = jsonlite::Value::makeString(std::string(64, 'b'));
    invalid.object["segments"].array.push_back(sealed);
    invalid.object["active"].object["first_seq"] = jsonlite::Value::makeString("2");
    invalid.object["active"].object["first_prev_hash"] = sealed.object["last_hash"];
    auto alias = invalid.object["segments"].array.front().object["file"].str;
    std::transform(alias.begin(), alias.end() - 6, alias.begin(), [](unsigned char value) {
        return static_cast<char>(value >= 'a' && value <= 'z' ? value - ('a' - 'A') : value);
    });
    invalid.object["active"].object["file"] = jsonlite::Value::makeString(alias);
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "case-insensitive segment alias is rejected")) return 1;
    invalid.object["active"].object["file"] = jsonlite::Value::makeString("NUL.backup.jsonl");
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "Windows device file name is rejected")) return 1;

    invalid = manifest;
    invalid.object["coverage"].object["first_seq"] = jsonlite::Value::makeString("01");
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "non-canonical sequence strings are rejected")) return 1;

    invalid = manifest;
    invalid.object["coverage"].object["status"] = jsonlite::Value::makeString("retained_range");
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "retained-range metadata cannot masquerade as a complete genesis")) return 1;

    invalid = manifest;
    invalid.object["active"].object["state"] = jsonlite::Value::makeString("pending");
    invalid.object["active"].object["legacy_prefix_records"] = jsonlite::Value::makeNumber(1);
    if (!Require(!edr::audit_segments::ValidateManifest(invalid, error),
                 "pending active state cannot claim pre-existing legacy records")) return 1;

    auto retainedWithCheckpoint = jsonlite::parse(
        R"({"kind":"edr-audit-segment-manifest","version":1,"stream":"responses",)"
        R"("coverage":{"status":"retained_range","first_seq":"3","first_prev_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},)"
        R"("archived_segments":[{"file":"responses.jsonl","state":"sealed","first_seq":"1","last_seq":"2","bytes":"400","record_count":"2","legacy_prefix_records":0,"first_prev_hash":"0000000000000000000000000000000000000000000000000000000000000000","last_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}],)"
        R"("checkpoint":{"upto_seq":"2","upto_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","pending_attempt":false,"request_ids":["req-1-123456789abc"]},)"
        R"("segments":[],"active":{"file":"responses.3.jsonl","state":"ready","first_seq":"3","first_prev_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","legacy_prefix_records":0}})");
    if (!Require(edr::audit_segments::ValidateManifest(retainedWithCheckpoint, error),
                 "retained_range manifest with valid archived_segments and checkpoint is accepted")) {
        std::cerr << error << '\n';
        return 1;
    }

    auto badCheckpointPending = retainedWithCheckpoint;
    badCheckpointPending.object["checkpoint"].object["pending_attempt"] = jsonlite::Value::makeBool(true);
    if (!Require(!edr::audit_segments::ValidateManifest(badCheckpointPending, error),
                 "checkpoint with pending_attempt=true is rejected")) return 1;

    auto badArchivedAnchor = retainedWithCheckpoint;
    badArchivedAnchor.object["archived_segments"].array[0].object["last_seq"] = jsonlite::Value::makeString("1");
    badArchivedAnchor.object["archived_segments"].array[0].object["record_count"] = jsonlite::Value::makeString("1");
    if (!Require(!edr::audit_segments::ValidateManifest(badArchivedAnchor, error),
                 "archived_segments tail mismatch with coverage.first_seq is rejected")) return 1;

    std::cout << "audit segment manifest C++ contract tests passed\n";
    return 0;
}
