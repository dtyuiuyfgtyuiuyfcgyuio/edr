#pragma once
#include <filesystem>
#include <fstream>
#include "audit_segment_manifest.h"
// Delete only the validated fixture's indexed basenames, never a directory.
inline void RemoveAuditLedgerTestFiles(const std::string& file) {
    const auto base = std::filesystem::u8path(file);
    std::ifstream input(file + ".segments.json", std::ios::binary);
    if (input) {
        std::string text((std::istreambuf_iterator<char>(input)), {});
        auto value = jsonlite::parse(text); std::string error;
        if (!edr::audit_segments::ValidateManifest(value, error)) throw std::runtime_error(error);
        if (const auto* archived = value.find("archived_segments");
            archived && archived->type == jsonlite::Type::Array) {
            for (const auto& entry : archived->array)
                DeleteFileW((base.parent_path() / std::filesystem::u8path(entry.object.at("file").str)).c_str());
        }
        for (const auto& entry : value.object.at("segments").array)
            DeleteFileW((base.parent_path() / std::filesystem::u8path(entry.object.at("file").str)).c_str());
        DeleteFileW((base.parent_path() / std::filesystem::u8path(value.object.at("active").object.at("file").str)).c_str());
        input.close();
    }
    DeleteFileA(file.c_str());
    DeleteFileA((file + ".segments.json").c_str());
    DeleteFileA((file + ".writer.lock").c_str());
}
