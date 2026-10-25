#include "ioc_sweep_tests.h"

#include <exception>
#include <iostream>

int main() {
    try {
        RunIocSweepTests();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    std::cout << "IOC sweep tests passed\n";
    return 0;
}
