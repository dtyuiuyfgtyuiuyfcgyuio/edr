#include <windows.h>
#include <winevt.h>

#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "collector.h"
#include "config.h"
#include "edr_event.h"
#include "file_reputation.h"
#include "sysmon_parser.h"

namespace edr {

class SysmonCollector : public ICollector {
public:
    SysmonCollector(bool enableImageLoad, bool enableProcessAccess,
                     bool enableRemoteThread, bool enableNamedPipe,
                     uint32_t queueCapacity,
                     uint32_t workers, uint32_t maxXmlBytes,
                     bool reputationEnable, uint64_t reputationMaxBytes,
                     bool reputationCacheOnlyTrust)
        : m_enableImageLoad(enableImageLoad),
          m_enableProcessAccess(enableProcessAccess),
          m_enableRemoteThread(enableRemoteThread),
          m_enableNamedPipe(enableNamedPipe),
          m_queueCapacity(queueCapacity),
          m_workerCount(workers),
          m_maxXmlBytes(maxXmlBytes) {
        m_reputation.enabled = reputationEnable;
        m_reputation.maxFileBytes = reputationMaxBytes;
        (void)reputationCacheOnlyTrust;
        m_reputation.cacheOnlyTrust = true;
    }

    ~SysmonCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_subscription != nullptr) return true;
        if (bus == nullptr) return false;
        m_bus.store(bus);
        m_stop.store(false);
        for (uint32_t i = 0; i < m_workerCount; ++i) {
            m_workers.emplace_back(&SysmonCollector::WorkerLoop, this);
        }

        m_signalEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (m_signalEvent == nullptr) {
            std::fprintf(stderr, "[edr-sysmon] CreateEventW failed: %lu\n",
                         GetLastError());
            StopWorkers();
            m_bus.store(nullptr);
            return false;
        }

        std::wstring query =
            L"*[System[(EventID=1 or EventID=2 or EventID=3 or EventID=5 or EventID=6";
        if (m_enableImageLoad) query += L" or EventID=7";
        if (m_enableProcessAccess) query += L" or EventID=10";
        if (m_enableRemoteThread) query += L" or EventID=8";
        if (m_enableNamedPipe) query += L" or EventID=17 or EventID=18";
        query += L" or EventID=11 or EventID=12 or EventID=13 or "
                 L"EventID=14 or EventID=22)]]";
        m_subscription = EvtSubscribe(nullptr, m_signalEvent,
            L"Microsoft-Windows-Sysmon/Operational", query.c_str(), nullptr, nullptr,
            nullptr, EvtSubscribeToFutureEvents);
        if (m_subscription == nullptr) {
            std::fprintf(stderr, "[edr-sysmon] subscription unavailable: %lu\n",
                         GetLastError());
            StopWorkers();
            CloseHandle(m_signalEvent);
            m_signalEvent = nullptr;
            m_bus.store(nullptr);
            return false;
        }
        try {
            m_pullThread = std::thread(&SysmonCollector::PullLoop, this);
        } catch (...) {
            EvtClose(m_subscription);
            m_subscription = nullptr;
            CloseHandle(m_signalEvent);
            m_signalEvent = nullptr;
            StopWorkers();
            m_bus.store(nullptr);
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        EVT_HANDLE subscription = m_subscription;
        if (m_signalEvent != nullptr) SetEvent(m_signalEvent);
        if (m_pullThread.joinable()) m_pullThread.join();
        m_subscription = nullptr;
        if (subscription != nullptr) EvtClose(subscription);
        if (m_signalEvent != nullptr) {
            CloseHandle(m_signalEvent);
            m_signalEvent = nullptr;
        }
        StopWorkers();
        m_bus.store(nullptr);
        if (subscription != nullptr) {
            std::fprintf(stderr,
                "[edr-sysmon] rendered=%llu queued=%llu queue_dropped=%llu "
                "render_errors=%llu parse_errors=%llu pushed=%llu bus_dropped=%llu "
                "subscription_errors=%llu\n",
                static_cast<unsigned long long>(m_rendered.load()),
                static_cast<unsigned long long>(m_queued.load()),
                static_cast<unsigned long long>(m_queueDropped.load()),
                static_cast<unsigned long long>(m_renderErrors.load()),
                static_cast<unsigned long long>(m_parseErrors.load()),
                static_cast<unsigned long long>(m_pushed.load()),
                static_cast<unsigned long long>(m_busDropped.load()),
                static_cast<unsigned long long>(m_subscriptionErrors.load()));
        }
    }

private:
    void PullLoop() {
        constexpr DWORD kBatchSize = 16;
        EVT_HANDLE events[kBatchSize] = {};
        while (!m_stop.load()) {
            DWORD wait = WaitForSingleObject(m_signalEvent, 1000);
            if (m_stop.load()) break;
            if (wait != WAIT_OBJECT_0) {
                if (wait == WAIT_FAILED) m_subscriptionErrors.fetch_add(1);
                continue;
            }
            ResetEvent(m_signalEvent);
            for (;;) {
                DWORD returned = 0;
                EVT_HANDLE subscription = m_subscription;
                if (subscription == nullptr ||
                    !EvtNext(subscription, kBatchSize, events, 0, 0, &returned)) {
                    DWORD error = GetLastError();
                    if (error != ERROR_NO_MORE_ITEMS && error != ERROR_TIMEOUT &&
                        !m_stop.load()) {
                        m_subscriptionErrors.fetch_add(1);
                        std::fprintf(stderr, "[edr-sysmon] EvtNext failed: %lu\n", error);
                    }
                    break;
                }
                for (DWORD i = 0; i < returned; ++i) {
                    RenderAndEnqueue(events[i]);
                    EvtClose(events[i]);
                    events[i] = nullptr;
                }
            }
        }
    }

    void RenderAndEnqueue(EVT_HANDLE handle) {
        DWORD needed = 0, properties = 0;
        if (!EvtRender(nullptr, handle, EvtRenderEventXml, 0, nullptr,
                       &needed, &properties) && GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            m_renderErrors.fetch_add(1);
            return;
        }
        if (needed < sizeof(wchar_t) || needed > m_maxXmlBytes) {
            m_renderErrors.fetch_add(1);
            return;
        }
        std::vector<wchar_t> buffer((needed + sizeof(wchar_t) - 1) / sizeof(wchar_t));
        if (!EvtRender(nullptr, handle, EvtRenderEventXml, needed, buffer.data(),
                       &needed, &properties)) {
            m_renderErrors.fetch_add(1);
            return;
        }
        m_rendered.fetch_add(1);
        std::wstring xml(buffer.data());

        std::unique_lock<std::mutex> lock(m_queueMutex, std::try_to_lock);
        if (!lock.owns_lock() || m_queue.size() >= m_queueCapacity || m_stop.load()) {
            m_queueDropped.fetch_add(1);
            return;
        }
        m_queue.push_back(std::move(xml));
        m_queued.fetch_add(1);
        lock.unlock();
        m_queueCv.notify_one();
    }

    void WorkerLoop() {
        for (;;) {
            std::wstring xml;
            {
                std::unique_lock<std::mutex> lock(m_queueMutex);
                m_queueCv.wait(lock, [&] { return m_stop.load() || !m_queue.empty(); });
                if (m_queue.empty()) {
                    if (m_stop.load()) return;
                    continue;
                }
                xml = std::move(m_queue.front());
                m_queue.pop_front();
            }
            Event event;
            if (!ParseSysmonXml(xml, event)) {
                m_parseErrors.fetch_add(1);
                continue;
            }
            EnrichFileReputation(event);
            EventBus* bus = m_bus.load();
            if (bus != nullptr) {
                if (!bus->Push(event)) m_busDropped.fetch_add(1);
                m_pushed.fetch_add(1);
            }
        }
    }

    static const char* ReputationStatus(FileReputationStatus status) {
        switch (status) {
        case FileReputationStatus::Complete: return "complete";
        case FileReputationStatus::Disabled: return "disabled";
        case FileReputationStatus::InvalidPath: return "invalid_path";
        case FileReputationStatus::OpenError: return "open_error";
        case FileReputationStatus::NotDiskFile: return "not_disk_file";
        case FileReputationStatus::UncRejected: return "unc_rejected";
        case FileReputationStatus::DevicePathRejected: return "device_path_rejected";
        case FileReputationStatus::ReparsePointRejected: return "reparse_rejected";
        case FileReputationStatus::FileTooLarge: return "too_large";
        case FileReputationStatus::IdentityError: return "identity_error";
        case FileReputationStatus::ReadError: return "read_error";
        case FileReputationStatus::HashError: return "hash_error";
        case FileReputationStatus::Changed: return "changed";
        default: return "error";
        }
    }

    static const char* SignatureStatus(AuthenticodeStatus status) {
        switch (status) {
        case AuthenticodeStatus::NotChecked: return "not_checked";
        case AuthenticodeStatus::Trusted: return "trusted";
        case AuthenticodeStatus::Unsigned: return "unsigned_embedded";
        case AuthenticodeStatus::Untrusted: return "untrusted";
        case AuthenticodeStatus::Revoked: return "revoked";
        case AuthenticodeStatus::Expired: return "expired";
        case AuthenticodeStatus::Error: return "error";
        default: return "error";
        }
    }

    void EnrichFileReputation(Event& event) {
        const bool sourceSignaturePresent =
            event.fields.find(field::kSignatureStatus) != event.fields.end();
        const bool sourceSignerPresent =
            event.fields.find(field::kSignerSubject) != event.fields.end();
        const std::string* path = nullptr;
        if (event.type == EDR_EVT_PROCESS_START) {
            auto found = event.fields.find(field::kImage);
            if (found != event.fields.end()) path = &found->second;
        } else if (event.type == EDR_EVT_IMAGE_LOAD) {
            auto found = event.fields.find(field::kTargetImage);
            if (found != event.fields.end()) path = &found->second;
        } else if (event.type == EDR_EVT_FILE_CREATE) {
            auto found = event.fields.find(field::kFilePath);
            if (found != event.fields.end()) path = &found->second;
        } else if (event.type == EDR_EVT_THREAD_CREATE) {
            auto found = event.fields.find(field::kImage);
            if (found != event.fields.end()) path = &found->second;
        } else {
            event.fields[field::kFileReputationStatus] = "not_applicable";
            return;
        }
        if (path == nullptr || path->empty()) {
            event.fields[field::kFileReputationStatus] = "invalid_path";
            return;
        }

        FileReputationResult result = GetFileReputation(*path, m_reputation);
        event.fields[field::kFileReputationStatus] = ReputationStatus(result.status);
        event.fields[field::kFileReputationCode] = std::to_string(result.statusCode);
        event.fields[field::kCatalogSignatureSupported] =
            result.catalogSignaturesSupported ? "true" : "false";
        if (!result.sha256.empty()) event.fields[field::kSha256] = result.sha256;
        if (!sourceSignaturePresent)
            event.fields[field::kSignatureStatus] =
                SignatureStatus(result.authenticode);
        char statusCode[16] = {};
        std::snprintf(statusCode, sizeof(statusCode), "0x%08x",
            static_cast<unsigned int>(result.authenticodeStatusCode));
        event.fields[field::kSignatureStatusCode] = statusCode;
        if (result.signer.available) {
            std::string subject = WideToUtf8(result.signer.subject.c_str());
            std::string issuer = WideToUtf8(result.signer.issuer.c_str());
            if (!sourceSignerPresent && !subject.empty())
                event.fields[field::kSignerSubject] = subject;
            if (!issuer.empty()) event.fields[field::kSignerIssuer] = issuer;
            if (!result.signer.certificateSha256.empty())
                event.fields[field::kSignerCertificateSha256] =
                    result.signer.certificateSha256;
        }
    }

    void StopWorkers() {
        m_stop.store(true);
        m_queueCv.notify_all();
        for (auto& worker : m_workers) {
            if (worker.joinable()) worker.join();
        }
        m_workers.clear();
    }

    bool m_enableImageLoad;
    bool m_enableProcessAccess;
    bool m_enableRemoteThread;
    bool m_enableNamedPipe;
    size_t m_queueCapacity;
    uint32_t m_workerCount;
    DWORD m_maxXmlBytes;
    FileReputationSettings m_reputation;
    std::atomic<EventBus*> m_bus{nullptr};
    std::atomic<bool> m_stop{false};
    EVT_HANDLE m_subscription = nullptr;
    HANDLE m_signalEvent = nullptr;
    std::thread m_pullThread;
    std::mutex m_queueMutex;
    std::condition_variable m_queueCv;
    std::deque<std::wstring> m_queue;
    std::vector<std::thread> m_workers;
    std::atomic<uint64_t> m_rendered{0};
    std::atomic<uint64_t> m_queued{0};
    std::atomic<uint64_t> m_queueDropped{0};
    std::atomic<uint64_t> m_renderErrors{0};
    std::atomic<uint64_t> m_parseErrors{0};
    std::atomic<uint64_t> m_pushed{0};
    std::atomic<uint64_t> m_busDropped{0};
    std::atomic<uint64_t> m_subscriptionErrors{0};
};

ICollector* CreateSysmonCollector(bool enableImageLoad, bool enableProcessAccess,
                                   bool enableRemoteThread, bool enableNamedPipe,
                                   uint32_t queueCapacity,
                                   uint32_t workers, uint32_t maxXmlBytes,
                                   bool reputationEnable, uint64_t reputationMaxBytes,
                                   bool reputationCacheOnlyTrust) {
    return new SysmonCollector(enableImageLoad, enableProcessAccess,
        enableRemoteThread, enableNamedPipe, queueCapacity, workers, maxXmlBytes,
        reputationEnable, reputationMaxBytes, reputationCacheOnlyTrust);
}

} // namespace edr
