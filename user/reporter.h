/*
 * reporter.h - Optional HTTP reporter (OFF by default). When enabled, a
 * dedicated thread POSTs alert JSON lines via WinHTTP with a 5s timeout,
 * exponential backoff 1s -> 60s, and a bounded cache (<=1000 entries,
 * overflow dropped).
 */
#ifndef EDR_REPORTER_H
#define EDR_REPORTER_H

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>
#include <thread>

namespace edr {

class Reporter {
public:
    Reporter(std::string url, std::string apiKey = "", size_t cacheLimit = 1000);
    ~Reporter();

    bool Start();
    void Stop();
    void Enqueue(std::string jsonLine);

private:
    void WorkerLoop();
    bool Post(const std::string& body);
    static uint32_t NextBackoff(uint32_t current);

    std::string m_url;
    std::string m_apiKey;
    size_t m_cacheLimit;
    std::mutex m_mutex;
    std::condition_variable m_cv;
    std::deque<std::string> m_queue;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
    std::atomic<uint64_t> m_dropped{0};
};

} // namespace edr

#endif /* EDR_REPORTER_H */
