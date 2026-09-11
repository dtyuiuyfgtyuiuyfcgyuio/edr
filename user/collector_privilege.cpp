/*
 * collector_privilege.cpp - Security log subscriber for privilege
 * escalation events (4673, 4674, 4703).
 *
 * Subscribes to Windows Security log events for sensitive privilege
 * usage and token rights adjustments. Uses a pull-thread + worker-pool
 * architecture mirroring SecurityLogCollector so XML rendering happens
 * off the subscription thread.
 *
 * Emits EDR_EVT_PRIVILEGE events parsed by privilege_log_parser.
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
#include "config.h"
#include "edr_event.h"
#include "privilege_log_parser.h"

#pragma comment(lib, "wevtapi.lib")

namespace edr {

class PrivilegeCollector : public ICollector {
public:
    PrivilegeCollector(uint32_t queueCapacity, uint32_t workers,
                       uint32_t maxXmlBytes)
        : m_queueCapacity(queueCapacity),
          m_workerCount(workers),
          m_maxXmlBytes(maxXmlBytes) {}

    ~PrivilegeCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_subscription != nullptr) return true;
        if (bus == nullptr) return false;
        m_bus.store(bus);
        m_stop.store(false);
        for (uint32_t i = 0; i < m_workerCount; ++i) {
            m_workers.emplace_back(&PrivilegeCollector::WorkerLoop, this);
        }

        m_signalEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (m_signalEvent == nullptr) {
            std::fprintf(stderr,
                "[edr-privilege] CreateEventW failed: %lu\n",
                GetLastError());
            StopWorkers();
            m_bus.store(nullptr);
            return false;
        }

        m_subscription = EvtSubscribe(nullptr, m_signalEvent,
            L"Security",
            L"*[System[(EventID=4673 or EventID=4674 or EventID=4703)]]",
            nullptr, nullptr,
            nullptr, EvtSubscribeToFutureEvents);
        if (m_subscription == nullptr) {
            std::fprintf(stderr,
                "[edr-privilege] subscription unavailable: %lu\n",
                GetLastError());
            StopWorkers();
            CloseHandle(m_signalEvent);
            m_signalEvent = nullptr;
            m_bus.store(nullptr);
            return false;
        }
        try {
            m_pullThread = std::thread(&PrivilegeCollector::PullLoop, this);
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
                "[edr-privilege] rendered=%llu queued=%llu queue_dropped=%llu "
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
                    !EvtNext(subscription, kBatchSize, events, 0, 0,
                            &returned)) {
                    DWORD error = GetLastError();
                    if (error != ERROR_NO_MORE_ITEMS &&
                        error != ERROR_TIMEOUT && !m_stop.load()) {
                        m_subscriptionErrors.fetch_add(1);
                        std::fprintf(stderr,
                            "[edr-privilege] EvtNext failed: %lu\n",
                            error);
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
                       &needed, &properties) &&
            GetLastError() != ERROR_INSUFFICIENT_BUFFER) {
            m_renderErrors.fetch_add(1);
            return;
        }
        if (needed < sizeof(wchar_t) || needed > m_maxXmlBytes) {
            m_renderErrors.fetch_add(1);
            return;
        }
        std::vector<wchar_t> buffer((needed + sizeof(wchar_t) - 1) /
                                     sizeof(wchar_t));
        if (!EvtRender(nullptr, handle, EvtRenderEventXml, needed,
                       buffer.data(), &needed, &properties)) {
            m_renderErrors.fetch_add(1);
            return;
        }
        m_rendered.fetch_add(1);
        std::wstring xml(buffer.data());

        std::unique_lock<std::mutex> lock(m_queueMutex, std::try_to_lock);
        if (!lock.owns_lock() || m_queue.size() >= m_queueCapacity ||
            m_stop.load()) {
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
            if (!ParsePrivilegeLogXml(xml, event)) {
                m_parseErrors.fetch_add(1);
                continue;
            }
            EventBus* bus = m_bus.load();
            if (bus != nullptr) {
                if (!bus->Push(event)) m_busDropped.fetch_add(1);
                m_pushed.fetch_add(1);
            }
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

    size_t m_queueCapacity;
    uint32_t m_workerCount;
    DWORD m_maxXmlBytes;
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

ICollector* CreatePrivilegeCollector(uint32_t queueCapacity,
                                      uint32_t workers,
                                      uint32_t maxXmlBytes) {
    return new PrivilegeCollector(queueCapacity, workers, maxXmlBytes);
}

} // namespace edr
