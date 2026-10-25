#include "response_triage_tests.h"

#include <exception>
#include <iostream>

int main() {
    try {
        RunResponseTriageTests();
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    std::cout << "response triage tests passed\n";
    return 0;
}
