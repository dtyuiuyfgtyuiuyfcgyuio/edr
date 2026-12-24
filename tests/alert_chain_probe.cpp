/* Real Alerter writer/restart boundary for the Node cross-language regression. */
#include "alerter.h"
#include "edr_event.h"

#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>

int main(int argc, char** argv) {
    try {
        if (argc < 3 || (std::string(argv[1]) != "append" &&
                         std::string(argv[1]) != "open" &&
                         std::string(argv[1]) != "open-callback"))
            throw std::runtime_error("usage: alert_chain_probe append|open|open-callback PATH [UINT64...]");
        edr::Alerter::AppendFunction appendBoundary;
        if (std::string(argv[1]) == "open-callback") {
            appendBoundary = [](const std::string&, std::string&) -> bool {
                throw std::runtime_error("open-only probe must not append");
            };
        }
        edr::Alerter writer(argv[2], false, false, appendBoundary);
        if (!writer.Open()) {
            std::cerr << writer.GetWriteStatus().lastError << '\n';
            return 2;
        }
        if (std::string(argv[1]) == "append") {
            for (int i = 3; i < argc; ++i) {
                const std::string ticks(argv[i]);
                if (ticks.empty() || ticks.find_first_not_of("0123456789") != std::string::npos)
                    throw std::runtime_error("timestamp must be an unsigned decimal integer");
                size_t end = 0;
                edr::Event event;
                event.ts100ns = std::stoull(ticks, &end);
                if (end != ticks.size()) throw std::runtime_error("invalid timestamp");
                event.type = EDR_EVT_PROCESS_START;
                event.pid = 4242;
                event.processStartTime100ns = 134000000000000001ULL;
                event.fields["text"] = u8"中文 \U0001F680 \"quoted\" \\ \b\f\n\r\t\x01";
                event.fields["exact_ticks"] = ticks;
                edr::Alert alert;
                alert.ruleId = "AC28-01";
                alert.severity = "high";
                alert.action = "alert";
                alert.event = &event;
                alert.mitreAttack = {"T1059.001"};
                writer.OnAlert(alert);
                const auto status = writer.GetWriteStatus();
                if (!status.writable || status.writeFailures != 0)
                    throw std::runtime_error(status.lastError);
            }
        }
        std::cout << writer.GetWriteStatus().chainSequence << '\n';
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
