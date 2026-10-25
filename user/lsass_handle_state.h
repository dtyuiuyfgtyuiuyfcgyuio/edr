/*
 * Bounded, testable state for LSASS handle observations.
 *
 * The native extended-handle record layout follows the PHNT definition in
 * System Informer (MIT):
 * https://github.com/winsiderss/phnt/blob/53fbbdc5b5d2b08761db1c7b26bfa8c820924356/ntexapi.h
 * Copyright (c) 2022 Winsider Seminars & Solutions, Inc. Licensed under MIT;
 * the full license is available at the pinned repository's LICENSE file.
 * Only the ABI fields needed by this collector are represented here.
 *
 * MIT License
 * Copyright (c) 2022 Winsider Seminars & Solutions, Inc.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all
 * copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */
#ifndef EDR_LSASS_HANDLE_STATE_H
#define EDR_LSASS_HANDLE_STATE_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <unordered_map>
#include <utility>
#include <vector>
#include <chrono>

namespace edr {

struct NativeExtendedHandleHeader {
    uintptr_t numberOfHandles;
    uintptr_t reserved;
};

struct NativeExtendedHandleEntry {
    uintptr_t object;
    uintptr_t uniqueProcessId;
    uintptr_t handleValue;
    uint32_t grantedAccess;
    uint16_t creatorBackTraceIndex;
    uint16_t objectTypeIndex;
    uint32_t handleAttributes;
    uint32_t reserved;
};

static_assert(sizeof(NativeExtendedHandleHeader) == 2 * sizeof(uintptr_t),
              "unexpected extended handle header ABI");
static_assert(offsetof(NativeExtendedHandleEntry, grantedAccess) ==
                  3 * sizeof(uintptr_t),
              "unexpected extended handle entry ABI");
static_assert(sizeof(NativeExtendedHandleEntry) ==
                  3 * sizeof(uintptr_t) + 16,
              "unexpected extended handle entry size");

struct ExtendedHandleRecord {
    uintptr_t processId = 0;
    uintptr_t handleValue = 0;
    uint32_t grantedAccess = 0;
    uint16_t objectTypeIndex = 0;
};

/*
 * Parse one successful SystemExtendedHandleInformation result. The caller
 * supplies both the returned byte count and allocation capacity so malformed
 * native lengths cannot authorize reads outside the buffer. Output is cleared
 * on any failure; a partial snapshot is never returned.
 */
inline bool ParseExtendedHandleSnapshot(const void* data,
                                        size_t returnedLength,
                                        size_t bufferCapacity,
                                        size_t maxEntries,
                                        std::vector<ExtendedHandleRecord>& out) {
    out.clear();
    if (data == nullptr || returnedLength > bufferCapacity ||
        returnedLength < sizeof(NativeExtendedHandleHeader))
        return false;

    NativeExtendedHandleHeader header{};
    std::memcpy(&header, data, sizeof(header));
    if (header.numberOfHandles > maxEntries ||
        header.numberOfHandles >
            (std::numeric_limits<size_t>::max() -
             sizeof(NativeExtendedHandleHeader)) /
                sizeof(NativeExtendedHandleEntry))
        return false;

    const size_t entriesBytes = static_cast<size_t>(header.numberOfHandles) *
                                sizeof(NativeExtendedHandleEntry);
    const size_t expectedLength = sizeof(NativeExtendedHandleHeader) +
                                  entriesBytes;
    if (expectedLength != returnedLength) return false;

    std::vector<ExtendedHandleRecord> parsed;
    parsed.reserve(static_cast<size_t>(header.numberOfHandles));
    const auto* bytes = static_cast<const unsigned char*>(data);
    size_t offset = sizeof(NativeExtendedHandleHeader);
    for (size_t index = 0;
         index < static_cast<size_t>(header.numberOfHandles); ++index) {
        NativeExtendedHandleEntry entry{};
        std::memcpy(&entry, bytes + offset, sizeof(entry));
        parsed.push_back({entry.uniqueProcessId, entry.handleValue,
                          entry.grantedAccess, entry.objectTypeIndex});
        offset += sizeof(entry);
    }
    out.swap(parsed);
    return true;
}

struct LsassHandleObservationKey {
    uint64_t sourcePid = 0;
    uint64_t sourceStartTime100ns = 0;
    uint64_t targetPid = 0;
    uint64_t targetStartTime100ns = 0;
    uint64_t handleValue = 0;
    uint32_t grantedAccess = 0;

    bool HasReliableIdentity() const noexcept {
        return sourcePid != 0 && sourceStartTime100ns != 0 && targetPid != 0 &&
               targetStartTime100ns != 0 && handleValue != 0;
    }

    bool operator==(const LsassHandleObservationKey& other) const noexcept {
        return sourcePid == other.sourcePid &&
               sourceStartTime100ns == other.sourceStartTime100ns &&
               targetPid == other.targetPid &&
               targetStartTime100ns == other.targetStartTime100ns &&
               handleValue == other.handleValue &&
               grantedAccess == other.grantedAccess;
    }
};

struct LsassHandleObservationKeyHash {
    size_t operator()(const LsassHandleObservationKey& key) const noexcept {
        size_t value = 0;
        HashCombine(value, key.sourcePid);
        HashCombine(value, key.sourceStartTime100ns);
        HashCombine(value, key.targetPid);
        HashCombine(value, key.targetStartTime100ns);
        HashCombine(value, key.handleValue);
        HashCombine(value, key.grantedAccess);
        return value;
    }

private:
    template <typename T>
    static void HashCombine(size_t& seed, T value) noexcept {
        const size_t part = std::hash<T>{}(value);
        seed ^= part + static_cast<size_t>(0x9e3779b9U) + (seed << 6) +
                (seed >> 2);
    }
};

/*
 * Observe() returns true when the caller should publish an observation.
 * Unknown instance identity is deliberately fail-open and is never cached.
 * The injected steady-clock value makes expiry deterministic in tests.
 * Suppressed repeats refresh LRU order but do not extend the time until the
 * next publish; the dedup window is anchored to the last emitted observation.
 */
class LsassHandleObservationState {
public:
    using Clock = std::chrono::steady_clock;
    using TimePoint = Clock::time_point;
    using Duration = Clock::duration;

    LsassHandleObservationState(size_t capacity, Duration dedupWindow)
        : capacity_(capacity), dedupWindow_(dedupWindow) {}

    LsassHandleObservationState(const LsassHandleObservationState&) = delete;
    LsassHandleObservationState& operator=(
        const LsassHandleObservationState&) = delete;
    LsassHandleObservationState(LsassHandleObservationState&&) = delete;
    LsassHandleObservationState& operator=(LsassHandleObservationState&&) = delete;

    bool Observe(const LsassHandleObservationKey& key, TimePoint now) {
        PruneExpired(now);
        if (!key.HasReliableIdentity() || capacity_ == 0 ||
            dedupWindow_ <= Duration::zero())
            return true;

        auto found = entries_.find(key);
        if (found != entries_.end()) {
            Node& node = *found->second;
            if (now >= node.lastEmitted &&
                now - node.lastEmitted < dedupWindow_) {
                lru_.splice(lru_.begin(), lru_, found->second);
                return false;
            }
            expiry_.erase(node.expiry);
            node.lastEmitted = now;
            node.expiry = expiry_.emplace(now, key);
            lru_.splice(lru_.begin(), lru_, found->second);
            return true;
        }

        while (entries_.size() >= capacity_) EvictOldest();
        auto expiry = expiry_.emplace(now, key);
        lru_.push_front(Node{key, now, expiry});
        entries_.emplace(key, lru_.begin());
        return true;
    }

    size_t StateCount() const noexcept { return entries_.size(); }
    uint64_t EvictionCount() const noexcept { return evictions_; }

private:
    struct Node {
        LsassHandleObservationKey key;
        TimePoint lastEmitted;
        std::multimap<TimePoint, LsassHandleObservationKey>::iterator expiry;
    };

    void PruneExpired(TimePoint now) {
        while (!expiry_.empty() && now >= expiry_.begin()->first &&
               now - expiry_.begin()->first >= dedupWindow_) {
            auto expiry = expiry_.begin();
            auto found = entries_.find(expiry->second);
            if (found != entries_.end()) {
                lru_.erase(found->second);
                entries_.erase(found);
            }
            expiry_.erase(expiry);
        }
    }

    void EvictOldest() {
        expiry_.erase(lru_.back().expiry);
        entries_.erase(lru_.back().key);
        lru_.pop_back();
        if (evictions_ != std::numeric_limits<uint64_t>::max()) ++evictions_;
    }

    size_t capacity_;
    Duration dedupWindow_;
    std::list<Node> lru_; // Most recently observed at the front.
    std::multimap<TimePoint, LsassHandleObservationKey> expiry_;
    std::unordered_map<LsassHandleObservationKey,
                       std::list<Node>::iterator,
                       LsassHandleObservationKeyHash>
        entries_;
    uint64_t evictions_ = 0;
};

} // namespace edr

#endif // EDR_LSASS_HANDLE_STATE_H
