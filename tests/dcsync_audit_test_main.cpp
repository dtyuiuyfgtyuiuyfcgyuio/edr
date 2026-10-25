#include <cstdio>
#include <exception>

void RunDcsyncAuditTests();

int main() {
    try { RunDcsyncAuditTests(); }
    catch (const std::exception& error) {
        std::fprintf(stderr, "%s\n", error.what());
        return 1;
    }
    return 0;
}
