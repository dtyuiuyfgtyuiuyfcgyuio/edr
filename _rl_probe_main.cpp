/* Focused probe: correlation suite after the alias-entity fix. */
#include <cstdio>
#include <stdexcept>

void RunCorrelationEngineTests();

int main() {
    try {
        RunCorrelationEngineTests();
        std::fprintf(stderr, "[probe] correlation all passed\n");
        return 0;
    } catch (const std::exception& e) {
        std::fprintf(stderr, "[probe] correlation FAILED: %s\n", e.what());
        return 1;
    }
}
