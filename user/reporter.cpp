#include "reporter.h"

#include <windows.h>
#include <winhttp.h>

#include "config.h"

namespace edr {

Reporter::Reporter(std::string url, std::string apiKey, size_t cacheLimit)
    : m_url(std::move(url)), m_apiKey(std::move(apiKey)), m_cacheLimit(cacheLimit) {}

Reporter::~Reporter() {
    Stop();
}

bool Reporter::Start() {
    if (m_url.empty()) {
        return false;
    }
    m_stop.store(false);
    m_thread = std::thread(&Reporter::WorkerLoop, this);
    return true;
}

void Reporter::Stop() {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!m_thread.joinable()) {
            return;
        }
        m_stop.store(true);
    }
    m_cv.notify_all();
    if (m_thread.joinable()) {
        m_thread.join();
    }
}

void Reporter::Enqueue(std::string jsonLine) {
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (m_queue.size() >= m_cacheLimit) {
            m_queue.pop_front();
            m_dropped.fetch_add(1);
        }
        m_queue.push_back(std::move(jsonLine));
    }
    m_cv.notify_one();
}

uint32_t Reporter::NextBackoff(uint32_t current) {
    uint32_t next = current == 0 ? 1000 : current * 2;
    return next > 60000 ? 60000 : next;
}

bool Reporter::Post(const std::string& body) {
    std::wstring url = Utf8ToWide(m_url);

    URL_COMPONENTS uc = {};
    uc.dwStructSize = sizeof(uc);
    wchar_t host[256] = {};
    wchar_t path[1024] = {};
    uc.lpszHostName = host;
    uc.dwHostNameLength = (DWORD)std::size(host);
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = (DWORD)std::size(path);
    if (!WinHttpCrackUrl(url.c_str(), 0, 0, &uc)) {
        return false;
    }

    HINTERNET session = WinHttpOpen(L"edr-agent/0.1",
                                    WINHTTP_ACCESS_TYPE_NO_PROXY,
                                    WINHTTP_NO_PROXY_NAME,
                                    WINHTTP_NO_PROXY_BYPASS, 0);
    if (session == nullptr) {
        return false;
    }
    bool ok = false;
    WinHttpSetTimeouts(session, 5000, 5000, 5000, 5000);

    HINTERNET connect = WinHttpConnect(session, host, uc.nPort, 0);
    if (connect != nullptr) {
        DWORD flags = (uc.nScheme == INTERNET_SCHEME_HTTPS)
            ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET request = WinHttpOpenRequest(connect, L"POST", path,
                                               nullptr, WINHTTP_NO_REFERER,
                                               WINHTTP_DEFAULT_ACCEPT_TYPES,
                                               flags);
        if (request != nullptr) {
            std::wstring headers = L"Content-Type: application/json\r\n";
            if (!m_apiKey.empty()) {
                headers += L"X-API-Key: " + Utf8ToWide(m_apiKey) + L"\r\n";
            }
            if (WinHttpSendRequest(request, headers.c_str(), (DWORD)-1,
                                   (LPVOID)body.data(), (DWORD)body.size(),
                                   (DWORD)body.size(), 0) &&
                WinHttpReceiveResponse(request, nullptr)) {
                DWORD status = 0;
                DWORD statusSize = sizeof(status);
                WinHttpQueryHeaders(request,
                    WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                    WINHTTP_HEADER_NAME_BY_INDEX, &status, &statusSize,
                    WINHTTP_NO_HEADER_INDEX);
                ok = status >= 200 && status < 300;
            }
            WinHttpCloseHandle(request);
        }
        WinHttpCloseHandle(connect);
    }
    WinHttpCloseHandle(session);
    return ok;
}

void Reporter::WorkerLoop() {
    uint32_t backoff = 0;
    for (;;) {
        std::string item;
        {
            std::unique_lock<std::mutex> lock(m_mutex);
            m_cv.wait_for(lock, std::chrono::milliseconds(backoff ? backoff : 10),
                          [&] { return m_stop.load(); });
            if (m_stop.load()) {
                return;
            }
            if (m_queue.empty()) {
                continue;
            }
            item = m_queue.front();
        }
        if (Post(item)) {
            std::lock_guard<std::mutex> lock(m_mutex);
            if (!m_queue.empty()) {
                m_queue.pop_front();
            }
            backoff = 0;
        } else {
            backoff = NextBackoff(backoff);
        }
    }
}

} // namespace edr
