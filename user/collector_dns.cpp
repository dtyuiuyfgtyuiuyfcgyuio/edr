#include <windows.h>
#include <tdh.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "collector.h"
#include "config.h"
#include "edr_event.h"
#include "event_bus.h"
#include "process_query.h"

#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "dnsapi.lib")

namespace edr {

/* Microsoft-Windows-DNS-Client ETW Provider GUID */
static const GUID kDnsProvider = {
    0x1C95126E, 0x7EEA, 0x49A9,
    {0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D}
};

/* DNS Event IDs from Microsoft-Windows-DNS-Client */
enum DnsEventId {
    DNS_EVENT_QUERY = 3008,    /* DNS query completed */
    DNS_EVENT_RESPONSE = 3009, /* DNS network query initiated */
};

class DnsEtwCollector : public ICollector {
public:
    DnsEtwCollector() = default;
    ~DnsEtwCollector() override { Stop(); }

    bool Start(EventBus* bus) override {
        if (m_thread.joinable()) return true;
        m_bus = bus;
        m_stop.store(false);

        if (!StartEtwSession()) {
            std::fprintf(stderr, "[edr-dns] ETW unavailable; DNS events disabled\n");
            return false;
        }

        try { m_thread = std::thread(&DnsEtwCollector::Run, this); }
        catch (...) {
            CloseTrace(m_traceHandle);
            m_traceHandle = 0;
            StopEtwSession();
            return false;
        }
        return true;
    }

    void Stop() override {
        m_stop.store(true);
        StopEtwSession();
        if (m_traceHandle && m_traceHandle != INVALID_PROCESSTRACE_HANDLE) {
            CloseTrace(m_traceHandle);
            m_traceHandle = 0;
        }
        if (m_thread.joinable()) m_thread.join();
    }

private:
    void StopEtwSession() {
        if (!m_sessionHandle) return;
        ULONG size = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) +
            (m_sessionName.size() + 1) * sizeof(wchar_t));
        std::vector<uint8_t> buffer(size);
        auto* properties = reinterpret_cast<EVENT_TRACE_PROPERTIES*>(buffer.data());
        properties->Wnode.BufferSize = size;
        properties->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        wcscpy(reinterpret_cast<wchar_t*>(buffer.data() + properties->LoggerNameOffset),
               m_sessionName.c_str());
        ULONG status = ControlTraceW(m_sessionHandle, m_sessionName.c_str(), properties,
                                     EVENT_TRACE_CONTROL_STOP);
        if (status != ERROR_SUCCESS && status != ERROR_WMI_INSTANCE_NOT_FOUND)
            std::fprintf(stderr, "[edr-dns] ControlTraceW stop failed: %lu\n", status);
        m_sessionHandle = 0;
    }

    static VOID WINAPI EventRecordCallback(EVENT_RECORD* rec) {
        auto* self = (DnsEtwCollector*)rec->UserContext;
        if (self && !self->m_stop.load()) self->OnEventRecord(rec);
    }

    bool StartEtwSession() {
        m_sessionName = L"EDR-DnsTrace-" + std::to_wstring(GetCurrentProcessId());

        ULONG bufSize = static_cast<ULONG>(sizeof(EVENT_TRACE_PROPERTIES) +
            (m_sessionName.size() + 1) * sizeof(wchar_t));
        std::vector<uint8_t> buf(bufSize);
        auto* prop = (EVENT_TRACE_PROPERTIES*)buf.data();
        prop->Wnode.BufferSize = bufSize;
        prop->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        prop->Wnode.ClientContext = 2; // system time (FILETIME epoch)
        prop->BufferSize = 256;
        prop->MinimumBuffers = 2;
        prop->MaximumBuffers = 16;
        prop->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        prop->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        wcscpy((wchar_t*)((char*)prop + prop->LoggerNameOffset), m_sessionName.c_str());

        ULONG status = StartTraceW(&m_sessionHandle, m_sessionName.c_str(), prop);
        if (status != ERROR_SUCCESS) {
            std::fprintf(stderr, "[edr-dns] StartTraceW failed: %lu\n", status);
            return false;
        }

        ENABLE_TRACE_PARAMETERS etp = {};
        etp.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
        etp.EnableProperty = EVENT_ENABLE_PROPERTY_SID;
        status = EnableTraceEx2(m_sessionHandle, &kDnsProvider,
                                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                TRACE_LEVEL_INFORMATION, 0xFFFFFFFFFFFFFFFFULL, 0,
                                INFINITE, &etp);
        if (status != ERROR_SUCCESS) {
            std::fprintf(stderr, "[edr-dns] EnableTraceEx2 failed: %lu\n", status);
            StopEtwSession();
            return false;
        }

        EVENT_TRACE_LOGFILEW logfile = {};
        logfile.LoggerName = const_cast<LPWSTR>(m_sessionName.c_str());
        logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME |
                                   PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.EventRecordCallback = EventRecordCallback;
        logfile.Context = this;
        m_traceHandle = OpenTraceW(&logfile);
        if (m_traceHandle == INVALID_PROCESSTRACE_HANDLE) {
            std::fprintf(stderr, "[edr-dns] OpenTraceW failed: %lu\n", GetLastError());
            m_traceHandle = 0;
            StopEtwSession();
            return false;
        }

        return true;
    }

    void Run() {
        ProcessTrace(&m_traceHandle, 1, nullptr, nullptr);
    }

    void OnEventRecord(EVENT_RECORD* rec) {
        if (rec->EventHeader.ProviderId != kDnsProvider) return;

        USHORT eventId = rec->EventHeader.EventDescriptor.Id;
        if (eventId == DNS_EVENT_QUERY) {
            OnDnsQuery(rec);
        } else if (eventId == DNS_EVENT_RESPONSE) {
            OnDnsResponse(rec);
        }
    }

    /* Calculate Shannon entropy of a string (lowercase) */
    double CalculateEntropy(const std::string& s) {
        if (s.empty()) return 0.0;
        std::map<char, int> freq;
        for (char c : s) freq[c]++;
        double entropy = 0.0;
        double len = static_cast<double>(s.size());
        for (const auto& kv : freq) {
            double p = static_cast<double>(kv.second) / len;
            entropy -= p * std::log2(p);
        }
        return entropy;
    }

    /* Count subdomains (labels separated by '.') */
    int CountSubdomains(const std::string& name) {
        if (name.empty()) return 0;
        int count = 1;
        for (char c : name) if (c == '.') count++;
        return count;
    }

    /* Find max label length in domain name */
    int MaxLabelLength(const std::string& name) {
        int maxLen = 0, curLen = 0;
        for (char c : name) {
            if (c == '.') {
                maxLen = std::max(maxLen, curLen);
                curLen = 0;
            } else {
                curLen++;
            }
        }
        return std::max(maxLen, curLen);
    }

    /* Extract property from TDH event. TdhGetPropertySize returns the byte
     * size of the decoded value; TdhGetProperty then fills the buffer with
     * the raw value (a nul-terminated wchar string for UnicodeString
     * properties, a little-endian integer for numeric ones). */
    bool GetPropertyData(EVENT_RECORD* rec, const wchar_t* name,
                         std::vector<uint8_t>& data) {
        PROPERTY_DATA_DESCRIPTOR desc = {};
        desc.PropertyName = reinterpret_cast<ULONGLONG>(name);
        desc.ArrayIndex = 0;
        ULONG size = 0;
        ULONG status =
            TdhGetPropertySize(rec, 0, nullptr, 1, &desc, &size);
        if (status != ERROR_SUCCESS || size == 0) return false;
        data.resize(size);
        status = TdhGetProperty(rec, 0, nullptr, 1, &desc, size, data.data());
        return status == ERROR_SUCCESS;
    }

    std::string GetPropertyString(EVENT_RECORD* rec, const wchar_t* name) {
        std::vector<uint8_t> data;
        if (!GetPropertyData(rec, name, data)) return "";
        if (data.size() < sizeof(wchar_t)) return "";
        const wchar_t* wstr = reinterpret_cast<const wchar_t*>(data.data());
        return WideToUtf8(wstr, wcsnlen(wstr, data.size() / sizeof(wchar_t)));
    }

    bool TryGetPropertyUInt32(EVENT_RECORD* rec, const wchar_t* name,
                              uint32_t& out) {
        std::vector<uint8_t> data;
        if (!GetPropertyData(rec, name, data)) return false;
        if (data.size() < sizeof(uint32_t)) return false;
        std::memcpy(&out, data.data(), sizeof(out));
        return true;
    }

    void OnDnsQuery(EVENT_RECORD* rec) {
        Event ev;
        ev.type = EDR_EVT_DNS_QUERY;
        ev.ts100ns = rec->EventHeader.TimeStamp.QuadPart;
        ev.pid = rec->EventHeader.ProcessId;
        ev.source = "dns_etw";

        /* Query name */
        std::string queryName = GetPropertyString(rec, L"QueryName");
        if (!queryName.empty()) {
            ev.fields[field::kDnsQueryName] = queryName;

            /* Enrichment: entropy, subdomain count, max label length */
            std::string lower = queryName;
            std::transform(lower.begin(), lower.end(), lower.begin(),
                [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
            double entropy = CalculateEntropy(lower);
            int subdomains = CountSubdomains(lower);
            int maxLabel = MaxLabelLength(lower);

            ev.fields[field::kDnsEntropy] = std::to_string(entropy);
            ev.fields[field::kDnsSubdomainCount] = std::to_string(subdomains);
            ev.fields[field::kDnsMaxLabelLength] = std::to_string(maxLabel);
        }

        /* Query type */
        uint32_t queryType = 0;
        if (TryGetPropertyUInt32(rec, L"QueryType", queryType) &&
            queryType != 0) {
            ev.fields[field::kDnsQueryType] = DnsTypeToString(queryType);
        }

        /* Query status */
        uint32_t queryStatus = 0;
        if (TryGetPropertyUInt32(rec, L"QueryStatus", queryStatus))
            ev.fields[field::kDnsQueryStatus] = std::to_string(queryStatus);

        std::string queryResults = GetPropertyString(rec, L"QueryResults");
        if (!queryResults.empty())
            ev.fields[field::kDnsAnswers] = queryResults;

        /* Process info */
        std::string image = GetProcessImageName(ev.pid);
        if (!image.empty()) ev.fields[field::kImage] = image;

        ev.fields[field::kType] = "DNS_QUERY";
        m_bus->Push(ev);
    }

    void OnDnsResponse(EVENT_RECORD* rec) {
        Event ev;
        ev.type = EDR_EVT_DNS_QUERY;
        ev.ts100ns = rec->EventHeader.TimeStamp.QuadPart;
        ev.pid = rec->EventHeader.ProcessId;
        ev.source = "dns_etw";

        std::string queryName = GetPropertyString(rec, L"QueryName");
        if (!queryName.empty()) {
            ev.fields[field::kDnsQueryName] = queryName;
        }

        std::string serverIp = GetPropertyString(rec, L"DNSServerAddress");
        if (!serverIp.empty())
            ev.fields[field::kDnsServerIp] = serverIp;

        std::string localAddress = GetPropertyString(rec, L"LocalAddress");
        if (!localAddress.empty())
            ev.fields[field::kSrcIp] = localAddress;

        uint32_t clientPid = 0;
        if (TryGetPropertyUInt32(rec, L"ClientPID", clientPid) &&
            clientPid != 0)
            ev.fields[field::kSourcePid] = std::to_string(clientPid);

        std::string image = GetProcessImageName(ev.pid);
        if (!image.empty()) ev.fields[field::kImage] = image;

        ev.fields[field::kType] = "DNS_RESPONSE";
        m_bus->Push(ev);
    }

    static std::string DnsTypeToString(uint32_t type) {
        switch (type) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 255: return "ANY";
        default: return std::to_string(type);
        }
    }

    std::string WideToUtf8(const wchar_t* wide, size_t len = (size_t)-1) {
        if (!wide) return "";
        if (len == (size_t)-1) len = wcslen(wide);
        int needed = WideCharToMultiByte(CP_UTF8, 0, wide, (int)len, nullptr, 0, nullptr, nullptr);
        if (needed <= 0) return "";
        std::string result(needed, '\0');
        WideCharToMultiByte(CP_UTF8, 0, wide, (int)len, &result[0], needed, nullptr, nullptr);
        return result;
    }

    std::string GetProcessImageName(uint32_t pid) {
        std::string image;
        HANDLE hProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (hProcess) {
            char buffer[MAX_PATH * 2];
            DWORD size = sizeof(buffer);
            if (QueryFullProcessImageNameA(hProcess, 0, buffer, &size)) {
                image = buffer;
            }
            CloseHandle(hProcess);
        }
        return image;
    }

    EventBus* m_bus = nullptr;
    TRACEHANDLE m_sessionHandle = 0;
    TRACEHANDLE m_traceHandle = 0;
    std::wstring m_sessionName;
    std::thread m_thread;
    std::atomic<bool> m_stop{false};
};

ICollector* CreateDnsEtwCollector() {
    return new DnsEtwCollector();
}

} // namespace edr
