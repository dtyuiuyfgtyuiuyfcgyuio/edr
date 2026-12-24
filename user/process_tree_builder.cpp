#include "process_tree_builder.h"
#include "event_bus.h"
#include "edr_event.h"

#include <windows.h>
#include <tlhelp32.h>
#include <algorithm>
#include <functional>
#include <unordered_set>

#include <cstdio>
#include <sstream>

namespace edr {
namespace {

std::string JsonEscape(const std::string& value) {
    std::string out;
    out.reserve(value.size() + 8);
    for (char c : value) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (static_cast<unsigned char>(c) < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x",
                                  static_cast<unsigned int>(c));
                    out += buf;
                } else {
                    out += c;
                }
        }
    }
    return out;
}

uint64_t CreationTime(uint32_t pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    FILETIME created{}, exited{}, kernel{}, user{};
    const bool ok = GetProcessTimes(h, &created, &exited, &kernel, &user) != 0;
    CloseHandle(h);
    return ok ? (static_cast<uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime : 0;
}
} // namespace

bool ProcessTreeBuilder::SeedInventory() {
    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE) return false;
    PROCESSENTRY32W entry{};
    entry.dwSize = sizeof(entry);
    std::unordered_map<uint32_t, ProcessRecord> records;
    bool complete = true;
    const auto now = GetTickCount64();
    for (BOOL more = Process32FirstW(snapshot, &entry); more; more = Process32NextW(snapshot, &entry)) {
        if (!entry.th32ProcessID) continue;
        ProcessRecord row;
        row.pid = entry.th32ProcessID;
        row.parentPid = entry.th32ParentProcessID;
        row.started = CreationTime(row.pid);
        if (!row.started) complete = false;
        row.firstSeenMs = row.lastSeenMs = now;
        char image[4 * MAX_PATH]{};
        if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, entry.szExeFile, -1,
                                image, sizeof(image), nullptr, nullptr)) row.image = image;
        else complete = false;
        records.emplace(row.pid, std::move(row));
    }
    const DWORD end = GetLastError();
    CloseHandle(snapshot);
    if (end != ERROR_NO_MORE_FILES || records.empty()) return false;
    for (auto& item : records) {
        auto& row = item.second;
        const auto parent = records.find(row.parentPid);
        if (parent != records.end() && (!row.started || !parent->second.started ||
                                        parent->second.started > row.started)) {
            row.parentPid = 0;
            complete = false;
        }
    }
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_processes.empty()) return false;
    m_processes.swap(records);
    m_inventoryComplete = complete;
    return complete;
}

void ProcessTreeBuilder::ForgetLocked(uint32_t pid) {
    m_processes.erase(pid);
    // A later owner of the PID must not inherit this generation's children.
    for (auto& item : m_processes)
        if (item.second.parentPid == pid) item.second.parentPid = 0;
}

void ProcessTreeBuilder::Observe(const Event& event) {
    if (!event.pid || (event.type != EDR_EVT_PROCESS_START && event.type != EDR_EVT_PROCESS_STOP)) return;
    std::lock_guard<std::mutex> lock(m_mutex);
    auto current = m_processes.find(event.pid);
    if (current != m_processes.end()) {
        const auto& old = current->second;
        const bool hasTimes = old.started && event.processStartTime100ns;
        const bool hasIds = !old.identity.empty() && !event.processIdentity.empty();
        if (event.type == EDR_EVT_PROCESS_STOP) {
            if ((hasTimes || hasIds) && (!hasTimes || old.started == event.processStartTime100ns) &&
                (!hasIds || old.identity == event.processIdentity)) ForgetLocked(event.pid);
            return;
        }
        if ((hasTimes && old.started > event.processStartTime100ns) ||
            (!hasTimes && old.observed && event.ts100ns && event.ts100ns < old.observed)) return;
        if ((hasTimes && old.started != event.processStartTime100ns) ||
            (hasIds && old.identity != event.processIdentity)) ForgetLocked(event.pid);
        else if ((old.started || !old.identity.empty()) && !hasTimes && !hasIds) return;
    } else if (event.type == EDR_EVT_PROCESS_STOP) return;

    auto& rec = m_processes[event.pid];
    const auto now = GetTickCount64();
    if (!rec.pid) rec.firstSeenMs = now;
    rec.pid = event.pid;
    rec.parentPid = event.ppid;
    rec.parentIdentity = event.parentProcessIdentity;
    if (event.processStartTime100ns) rec.started = event.processStartTime100ns;
    if (!event.processIdentity.empty()) rec.identity = event.processIdentity;
    rec.observed = (std::max)(rec.observed, event.ts100ns);
    const auto image = event.fields.find(field::kImage);
    if (image != event.fields.end()) rec.image = image->second;
    rec.lastSeenMs = now;
    const auto parent = m_processes.find(event.ppid);
    if (parent != m_processes.end() &&
        ((rec.started && parent->second.started > rec.started) ||
         (!rec.parentIdentity.empty() && !parent->second.identity.empty() &&
          rec.parentIdentity != parent->second.identity))) rec.parentPid = 0;
}

void ProcessTreeBuilder::AddParentChild(uint32_t parentPid, uint32_t childPid,
                                        const std::string& image) {
    Event event;
    event.type = EDR_EVT_PROCESS_START;
    event.pid = childPid;
    event.ppid = parentPid;
    event.fields[field::kImage] = image;
    Observe(event);
}

std::string ProcessTreeBuilder::GetProcessTreeJson(uint32_t pid, uint32_t maxDepth) {
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_processes.count(pid)) return "{}";
    constexpr size_t maxNodes = 1024;
    constexpr size_t maxBytes = 1024 * 1024;
    maxDepth = (std::min)(maxDepth, 20u);
    std::unordered_map<uint32_t, std::vector<uint32_t>> children;
    for (const auto& item : m_processes) children[item.second.parentPid].push_back(item.first);
    std::unordered_set<uint32_t> visited;
    bool truncated = false, cycle = false, exhausted = false;
    std::string out;
    std::function<bool(uint32_t,uint32_t)> visit = [&](uint32_t id, uint32_t depth) {
        if (visited.count(id)) { truncated = cycle = true; return false; }
        const auto& row = m_processes.at(id);
        // Reserve space for closing delimiters and root metadata, even on truncation.
        if (visited.size() >= maxNodes || row.image.size() > 32768 ||
            out.size() + 512 + 6 * row.image.size() > maxBytes) {
            truncated = exhausted = true;
            return false;
        }
        visited.insert(id);
        out += "{\"pid\":" + std::to_string(id) + ",\"parent_pid\":" + std::to_string(row.parentPid) +
            ",\"image\":\"" + JsonEscape(row.image) + "\",\"first_seen_ms\":" +
            std::to_string(row.firstSeenMs) + ",\"last_seen_ms\":" + std::to_string(row.lastSeenMs) +
            ",\"start_time\":\"" + std::to_string(row.started) + "\",\"children\":[";
        auto found = children.find(id);
        if (found != children.end()) {
            if (depth >= maxDepth) truncated = true;
            else {
                bool first = true;
                for (const auto child : found->second) {
                    const auto pos = out.size();
                    if (!first) out += ',';
                    if (visit(child, depth + 1)) first = false;
                    else out.resize(pos);
                    if (exhausted) break;
                }
            }
        }
        out += ']';
        if (!depth) {
            out += truncated ? ",\"truncated\":true" : ",\"truncated\":false";
            out += cycle ? ",\"cycle\":true" : ",\"cycle\":false";
            out += m_inventoryComplete ? ",\"inventory_complete\":true" : ",\"inventory_complete\":false";
            out += m_evicted ? ",\"evicted\":true" : ",\"evicted\":false";
        }
        out += '}';
        return true;
    };
    if (!visit(pid, 0)) return "{\"truncated\":true,\"children\":[]}";
    return out;
}

void ProcessTreeBuilder::PruneOldEntries(uint64_t nowMs, uint64_t maxAgeMs) {
    if (!maxAgeMs) return;
    std::lock_guard<std::mutex> lock(m_mutex);
    std::unordered_set<uint32_t> expired;
    for (auto it = m_processes.begin(); it != m_processes.end();) {
        const auto& rec = it->second;
        if (nowMs >= rec.lastSeenMs && nowMs - rec.lastSeenMs > maxAgeMs &&
            (!rec.started || CreationTime(it->first) != rec.started)) {
            expired.insert(it->first);
            it = m_processes.erase(it);
        } else ++it;
    }
    if (!expired.empty()) {
        m_evicted = true;
        for (auto& item : m_processes)
            if (expired.count(item.second.parentPid)) item.second.parentPid = 0;
    }
}

bool ProcessTreeBuilder::HasProcess(uint32_t pid) {
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_processes.find(pid) != m_processes.end();
}

std::vector<uint32_t> ProcessTreeBuilder::GetAncestors(uint32_t pid,
                                                       uint32_t maxDepth) {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<uint32_t> ancestors;
    std::unordered_set<uint32_t> seen{pid};
    uint32_t current = pid;
    for (uint32_t i = 0; i < maxDepth; ++i) {
        auto it = m_processes.find(current);
        if (it == m_processes.end()) break;
        const uint32_t parent = it->second.parentPid;
        if (!parent || !seen.insert(parent).second) break;
        ancestors.push_back(parent);
        current = parent;
    }
    return ancestors;
}

std::vector<uint32_t> ProcessTreeBuilder::GetChildren(uint32_t pid) {
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<uint32_t> children;
    for (const auto& entry : m_processes) {
        if (entry.second.parentPid == pid) children.push_back(entry.first);
    }
    return children;
}

} // namespace edr
