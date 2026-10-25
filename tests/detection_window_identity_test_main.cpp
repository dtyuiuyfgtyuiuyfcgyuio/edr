#include "port_scan_detector_tests.h"
#include "powershell_download_execute_detector_tests.h"

#include <exception>
#include <iostream>
#include <string>

int main(int argc, char** argv) {
    try {
        const std::string mode = argc > 1 ? argv[1] : "all";
        if (mode != "all" && mode != "--port-scan" && mode != "--powershell") {
            std::cerr << "Unknown suite: " << mode << '\n';
            return 2;
        }
        if (mode != "--powershell") RunPortScanDetectorTests();
        if (mode != "--port-scan") RunPowerShellDownloadExecuteDetectorTests();
        std::cout << "PASS detection window/identity suite: " << mode << '\n';
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL " << error.what() << '\n';
        return 1;
    }
}
