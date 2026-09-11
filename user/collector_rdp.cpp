/*
 * collector_rdp.cpp - Terminal Services / RDP session collector.
 *
 * Two EvtSubscribe handles share one signal event. LocalSessionManager
 * 21/23/24/25 and RemoteConnectionManager 1149 are pulled, bounded-queued,
 * and parsed on worker threads. Either subscription may fail independently;
 * Start succeeds when at least one channel is available.
 */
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
#include "collector_rdp.h"
#include "rdp_parser.h"

namespace edr {

class RdpCollector : public ICollector {
public:
    RdpCollector(uint32_t queueCapacity, uint32_t workers, uint32_t maxXmlBytes)
        : m_queueCapacity(queueCapacity),
          m_workerCount(workers),
          m_maxXmlBytes(maxXmlBytes) {}

    ~RdpCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_sessionSub != nullptr || m_authSub != nullptr) return true;
        if (bus == nullptr) return false;
        m_bus.store(bus);
        m_stop.store(false);
        try {
            for (uint32_t i = 0; i < m_workerCount; ++i)
                m_workers.emplace_back(&RdpCollector::WorkerLoop, this);
        } catch (...) {
            StopWorkers();
            m_bus.store(nullptr);
            return false;
        }

        m_signalEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (m_signalEvent == nullptr) {
            std::fprintf(stderr, "[edr-rdp] CreateEventW failed: %lu\n",
                         GetLastError());
            StopWorkers();
            m_bus.store(nullptr);
            return false;
        }

        m_sessionSub = EvtSubscribe(nullptr, m_signalEvent,
            L"Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
            L"*[System[(EventID=21 or EventID=23 or EventID=24 or EventID=25)]]",
            nullptr, nullptr, nullptr, EvtSubscribeToFutureEvents);
        if (m_sessionSub == nullptr) {
            std::fprintf(stderr,
                         "[edr-rdp] LocalSessionManager unavailable: %lu\n",
                         GetLastError());
        }

        m_authSub = EvtSubscribe(nullptr, m_signalEvent,
            L"Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational",
            L"*[System[(EventID=1149)]]",
            nullptr, nullptr, nullptr, EvtSubscribeToFutureEvents);
        if (m_authSub == nullptr) {
            std::fprintf(stderr,
                         "[edr-rdp] RemoteConnectionManager unavailable: %lu\n",
                         GetLastError());
        }

        if (m_sessionSub == nullptr && m_authSub == nullptr) {
            StopWorkers();
            CloseHandle(m_signalEvent);
            m_signalEvent = nullptr;
            m_bus.store(nullptr);
            return false;
        }

        try {
            m_pullThread = std::thread(&RdpCollector::PullLoop, this);
        } catch (...) {
            CloseSubscriptions();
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
        if (m_signalEvent != nullptr) SetEvent(m_signalEvent);
        if (m_pullThread.joinable()) m_pullThread.join();
        CloseSubscriptions();
        if (m_signalEvent != nullptr) {
            CloseHandle(m_signalEvent);
            m_signalEvent = nullptr;
        }
        StopWorkers();
        m_bus.store(nullptr);
    }

private:
    void CloseSubscriptions() {
        if (m_sessionSub != nullptr) {
            EvtClose(m_sessionSub);
            m_sessionSub = nullptr;
        }
        if (m_authSub != nullptr) {
            EvtClose(m_authSub);
            m_authSub = nullptr;
        }
    }

    void DrainSubscription(EVT_HANDLE subscription) {
        if (subscription == nullptr) return;
        constexpr DWORD kBatchSize = 16;
        EVT_HANDLE events[kBatchSize] = {};
        for (;;) {
            DWORD returned = 0;
            if (!EvtNext(subscription, kBatchSize, events, 0, 0, &returned)) {
                DWORD error = GetLastError();
                if (error != ERROR_NO_MORE_ITEMS &&
                    error != ERROR_TIMEOUT && !m_stop.load()) {
                    m_subscriptionErrors.fetch_add(1);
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

    void PullLoop() {
        while (!m_stop.load()) {
            DWORD wait = WaitForSingleObject(m_signalEvent, 1000);
            if (m_stop.load()) break;
            if (wait != WAIT_OBJECT_0) {
                if (wait == WAIT_FAILED) m_subscriptionErrors.fetch_add(1);
                continue;
            }
            ResetEvent(m_signalEvent);
            DrainSubscription(m_sessionSub);
            DrainSubscription(m_authSub);
        }
    }

    void RenderAndEnqueue(EVT_HANDLE handle) {
        DWORD needed = 0;
        DWORD properties = 0;
        if (!EvtRender(nullptr, handle, EvtRenderEventXml, 0, nullptr,
                       &needed, &properties) &&
            GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            m_renderErrors.fetch_add(1);
            return;
        }
        if (needed < sizeof(wchar_t) || needed > m_maxXmlBytes) {
            m_renderErrors.fetch_add(1);
            return;
        }
        std::vector<wchar_t> buffer(
            (needed + sizeof(wchar_t) - 1) / sizeof(wchar_t));
        if (!EvtRender(nullptr, handle, EvtRenderEventXml, needed,
                       buffer.data(), &needed, &properties)) {
            m_renderErrors.fetch_add(1);
            return;
        }
        m_rendered.fetch_add(1);

        std::unique_lock<std::mutex> lock(m_queueMutex, std::try_to_lock);
        if (!lock.owns_lock() || m_queue.size() >= m_queueCapacity ||
            m_stop.load()) {
            m_queueDropped.fetch_add(1);
            return;
        }
        m_queue.emplace_back(buffer.data());
        m_queued.fetch_add(1);
        lock.unlock();
        m_queueCv.notify_one();
    }

    void WorkerLoop() {
        for (;;) {
            std::wstring xml;
            {
                std::unique_lock<std::mutex> lock(m_queueMutex);
                m_queueCv.wait(lock, [&] {
                    return m_stop.load() || !m_queue.empty();
                });
                if (m_queue.empty()) {
                    if (m_stop.load()) return;
                    continue;
                }
                xml = std::move(m_queue.front());
                m_queue.pop_front();
            }
            Event event;
            if (!ParseRdpXml(xml, event)) {
                m_parseErrors.fetch_add(1);
                continue;
            }
            EventBus* bus = m_bus.load();
            if (bus == nullptr || !bus->Push(event))
                m_busDropped.fetch_add(1);
            else
                m_pushed.fetch_add(1);
        }
    }

    void StopWorkers() {
        m_stop.store(true);
        m_queueCv.notify_all();
        for (std::thread& worker : m_workers) {
            if (worker.joinable()) worker.join();
        }
        m_workers.clear();
    }

    size_t m_queueCapacity;
    uint32_t m_workerCount;
    DWORD m_maxXmlBytes;
    std::atomic<EventBus*> m_bus{nullptr};
    std::atomic<bool> m_stop{false};
    EVT_HANDLE m_sessionSub = nullptr;
    EVT_HANDLE m_authSub = nullptr;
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

ICollector* CreateRdpCollector(uint32_t queueCapacity, uint32_t workers,
                               uint32_t maxXmlBytes) {
    return new RdpCollector(queueCapacity, workers, maxXmlBytes);
}

} // namespace edr
