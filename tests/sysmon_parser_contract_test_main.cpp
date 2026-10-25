#include <cstdio>
#include <exception>

int RunSysmonParserContractTests();

int main() {
    try {
        return RunSysmonParserContractTests();
    } catch (const std::exception& error) {
        std::fprintf(stderr, "Sysmon parser contract test exception: %s\n", error.what());
    } catch (...) {
        std::fprintf(stderr, "Sysmon parser contract test unknown exception\n");
    }
    return 1;
}
