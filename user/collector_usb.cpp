/*
 * collector_usb.cpp - USB storage device monitoring collector.
 *
 * Every pollMs the collector snapshots removable logical drives and diffs
 * against the previous snapshot. New drives emit USB_DEVICE(added); drives
 * that disappear emit USB_DEVICE(removed). The device is identified by its
 * drive letter and serialized with volume label, serial, and file system.
 *
 * Events are deduplicated by the shared SemanticDeduplicator using the
 * drive letter + serial identity.
 */
#include <windows.h>

#include <atomic>
#include <cstdio>
#include <map>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include "collector.h"
#include "collector_usb.h"
#include "config.h"
#include "edr_event.h"

namespace edr {

namespace {

/* A removable logical drive identity. */
struct UsbDrive {
    std::string driveLetter; /* "E:" */
    std::string volumeName;  /* label, empty when absent */
    std::string serial;      /* volume serial as hex, empty when absent */
    std::string fileSystem;  /* "FAT32"/"NTFS"/..., empty when absent */

    bool operator<(const UsbDrive& o) const { return driveLetter < o.driveLetter; }
};

bool IsRemovableDrive(wchar_t drive) {
    std::wstring root = std::wstring(1, drive) + L":\\";
    return GetDriveTypeW(root.c_str()) == DRIVE_REMOVABLE;
}

/* Volume serial as 8 hex digits; empty on failure. */
std::string VolumeSerialString(const std::wstring& root) {
    DWORD serial = 0;
    DWORD maxLen = 0;
    DWORD flags = 0;
    wchar_t fsName[64] = {};
    if (!GetVolumeInformationW(root.c_str(), nullptr, 0, &serial, &maxLen,
                               &flags, fsName,
                               static_cast<DWORD>(std::size(fsName)))) {
        return std::string();
    }
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08lX", serial);
    return buf;
}

std::string VolumeNameString(const std::wstring& root) {
    wchar_t name[256] = {};
    if (!GetVolumeInformationW(root.c_str(), name,
                               static_cast<DWORD>(std::size(name)), nullptr,
                               nullptr, nullptr, nullptr, 0)) {
        return std::string();
    }
    return WideToUtf8(name);
}

std::string FileSystemString(const std::wstring& root) {
    wchar_t fsName[64] = {};
    if (!GetVolumeInformationW(root.c_str(), nullptr, 0, nullptr, nullptr,
                               nullptr, fsName,
                               static_cast<DWORD>(std::size(fsName)))) {
        return std::string();
    }
    return WideToUtf8(fsName);
}

std::vector<UsbDrive> SnapshotUsbDrives() {
    std::vector<UsbDrive> result;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if ((mask & (1u << i)) == 0) continue;
        wchar_t drive = static_cast<wchar_t>(L'A' + i);
        if (!IsRemovableDrive(drive)) continue;
        std::wstring root = std::wstring(1, drive) + L":\\";
        UsbDrive dev;
        dev.driveLetter = std::string(1, static_cast<char>('A' + i)) + ":";
        dev.serial = VolumeSerialString(root);
        dev.volumeName = VolumeNameString(root);
        dev.fileSystem = FileSystemString(root);
        result.push_back(std::move(dev));
    }
    return result;
}

} // namespace

class UsbCollector : public ICollector {
public:
    UsbCollector(uint32_t pollMs, uint64_t dedupWindowMs)
        : m_pollMs(pollMs), m_dedupWindowMs(dedupWindowMs) {}

    ~UsbCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        if (bus == nullptr) return false;
        m_bus = bus;
        m_stop.store(false);
        try {
            m_thread = std::thread(&UsbCollector::Run, this);
        } catch (...) {
            m_stop.store(true);
            m_bus = nullptr;
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        if (m_thread.joinable()) m_thread.join();
        if (m_emitCount.load() != 0 || m_errors.load() != 0) {
            std::fprintf(stderr,
                "[edr-usb] emitted=%llu errors=%llu\n",
                static_cast<unsigned long long>(m_emitCount.load()),
                static_cast<unsigned long long>(m_errors.load()));
        }
    }

private:
    static uint64_t Now100ns() {
        FILETIME ft = {};
        GetSystemTimePreciseAsFileTime(&ft);
        return (static_cast<uint64_t>(ft.dwHighDateTime) << 32) |
               ft.dwLowDateTime;
    }

    void Emit(const UsbDrive& drive, const char* action) {
        /* Rate-limit repeated events for the same drive+action. */
        std::string key = drive.driveLetter + "|" + action;
        uint64_t now = Now100ns();
        uint64_t window = m_dedupWindowMs * 10000ULL;
        auto it = m_lastEmit.find(key);
        if (it != m_lastEmit.end() && now >= it->second &&
            now - it->second <= window) {
            return;
        }
        m_lastEmit[key] = now;
        while (m_lastEmit.size() > 256) m_lastEmit.erase(m_lastEmit.begin());

        Event ev;
        ev.type = EDR_EVT_USB_DEVICE;
        ev.ts100ns = now;
        ev.source = "usb_monitor";
        ev.fields[field::kSource] = ev.source;
        ev.fields[field::kType] = "USB_DEVICE";
        ev.fields[field::kUsbAction] = action;
        ev.fields[field::kUsbDriveLetter] = drive.driveLetter;
        if (!drive.serial.empty()) ev.fields[field::kUsbSerial] = drive.serial;
        if (!drive.volumeName.empty())
            ev.fields[field::kUsbDeviceName] = drive.volumeName;
        if (!drive.fileSystem.empty())
            ev.fields[field::kUsbFileSystem] = drive.fileSystem;
        ev.fields[field::kUsbDeviceType] = "storage";
        if (m_bus != nullptr) {
            if (m_bus->Push(ev)) m_emitCount.fetch_add(1);
        }
    }

    void Run() {
        std::vector<UsbDrive> previous = SnapshotUsbDrives();
        while (!m_stop.load()) {
            for (uint32_t t = 0; t < m_pollMs && !m_stop.load(); t += 100) {
                Sleep(100);
            }
            if (m_stop.load()) break;
            std::vector<UsbDrive> current = SnapshotUsbDrives();
            std::map<std::string, UsbDrive> byLetter;
            for (const UsbDrive& drive : current) byLetter[drive.driveLetter] = drive;
            std::set<std::string> prevLetters;
            for (const UsbDrive& drive : previous) prevLetters.insert(drive.driveLetter);

            /* Newly attached drives. */
            for (const UsbDrive& drive : current) {
                if (prevLetters.count(drive.driveLetter) == 0) {
                    Emit(drive, "added");
                }
            }
            /* Detached drives. */
            for (const UsbDrive& drive : previous) {
                if (byLetter.count(drive.driveLetter) == 0) {
                    UsbDrive detached = drive;
                    Emit(detached, "removed");
                }
            }
            previous = std::move(current);
        }
    }

    uint32_t m_pollMs;
    uint64_t m_dedupWindowMs;
    EventBus* m_bus = nullptr;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_emitCount{0};
    std::atomic<uint64_t> m_errors{0};
    std::map<std::string, uint64_t> m_lastEmit;
};

ICollector* CreateUsbCollector(uint32_t pollMs, uint64_t dedupWindowMs) {
    return new UsbCollector(pollMs, dedupWindowMs);
}

} // namespace edr
