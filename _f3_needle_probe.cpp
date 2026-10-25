// _f3_needle_probe.cpp — standalone needle matrix probe for the P0 word-start
// boundary fix in llmnr_poison_detector.cpp. Includes the detector TU directly
// (single-TU harness, no link to the full agent). Each case uses a fresh
// detector instance so dedup state never interferes.
#include <cstdio>
#include <string>

#include "llmnr_poison_detector.cpp"

using namespace edr;

namespace {

struct Case {
    const char* text;
    bool expectHit;
    const char* expectSignal; /* when expectHit */
};

constexpr uint64_t kTs = 10000000ULL;

bool RunCase(const Case& c) {
    LlmnrPoisonDetector detector(true, 55, 0, 1024);
    Event event;
    event.type = EDR_EVT_PROCESS_START;
    event.ts100ns = kTs;
    event.fields[field::kType] = "PROCESS_START";
    event.fields[field::kImage] = "C:\\Windows\\System32\\cmd.exe";
    event.fields[field::kCommandLine] = c.text;
    detector.Enrich(event);
    auto it = event.fields.find(field::kLlmnrPoisonScore);
    const bool hit = it != event.fields.end();
    bool ok;
    if (c.expectHit) {
        ok = hit &&
             event.fields.at(field::kLlmnrPoisonSignals) == c.expectSignal;
    } else {
        ok = !hit;
    }
    std::printf("%-6s exp=%-18s got=%s | %s\n",
                ok ? "PASS" : "FAIL",
                c.expectHit ? c.expectSignal : "(silent)",
                hit ? event.fields.at(field::kLlmnrPoisonSignals).c_str()
                    : "(silent)",
                c.text);
    return ok;
}

} // namespace

int main() {
    const Case cases[] = {
        /* --- mitm6 (80 tier) --- */
        {"C:\\tools\\limitm6xx.exe --version", false, ""},          /* new silent */
        {"submitm6 job run", false, ""},                            /* new silent */
        {"python.exe mitm6.py -d corp.local -v", true, "poison_tool_mitm6"},
        {"C:\\Tools\\mitm6\\mitm6.exe", true, "poison_tool_mitm6"},
        {"mitm6 --install", true, "poison_tool_mitm6"},             /* pos 0 */
        /* --- inveigh (75) --- */
        {"Import-Module .\\Inveigh.psd1; Invoke-Inveigh -ConsoleOutput Y",
         true, "poison_tool_inveigh"},
        /* --- responder (75) --- */
        {"Get-Service ResponderService", false, ""},                /* kept */
        {"C:\\tools\\responder --version", false, ""},              /* kept */
        {"python.exe responder.py -I eth0", true, "poison_tool_responder"},
        {"C:\\resp\\Responder.exe -i 192.0.2.5", true, "poison_tool_responder"},
        {"\"C:\\Program Files\\Vendor\\DnsResponder.exe\" --service",
         false, ""},                                                /* new silent */
        {"mdnsresponder.exe -f", false, ""},                        /* new silent */
        {"\"responder.exe\" -i 192.0.2.5", true, "poison_tool_responder"},
        {"mynbns_spoof /help", false, ""},                          /* new silent */
        /* --- nbns family (75) --- */
        {"nbns_spoof.exe 192.0.2.1", true, "poison_tool_nbns_spoof"},
        {".\\nbns-poison -ip 192.0.2.9", true, "poison_tool_nbns_spoof"},
        {"nbns-spoof --iface eth0", true, "poison_tool_nbns_spoof"},
    };
    int fails = 0;
    for (const Case& c : cases) {
        if (!RunCase(c)) ++fails;
    }
    std::printf("cases=%zu fails=%d -> %s\n", sizeof(cases) / sizeof(cases[0]),
                fails, fails == 0 ? "MATRIX_OK" : "MATRIX_FAIL");
    return fails == 0 ? 0 : 1;
}
