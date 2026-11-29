#include "preaction_snapshot_tests.h"

#include <exception>
#include <iostream>

int main() {
    try {
        RunPreactionSnapshotTests();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    std::cout << "preaction snapshot tests passed\n";
    return 0;
}
