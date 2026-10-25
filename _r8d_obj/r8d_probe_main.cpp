#include <cstdio>
#include <exception>
#include "arp_poison_detector_tests.h"
#include "cloud_metadata_detector_tests.h"
#include "account_op_detector_tests.h"
#include "gpp_password_detector_tests.h"
#include "control_panel_proxy_detector_tests.h"
#include "hidden_user_account_detector_tests.h"
#include "password_policy_discovery_detector_tests.h"
#include "msi_package_install_detector_tests.h"
#include "log_enumeration_detector_tests.h"
int main() {
    try {
        RunArpPoisonDetectorTests();
        RunCloudMetadataDetectorTests();
        RunAccountOpDetectorTests();
        RunGppPasswordDetectorTests();
        RunControlPanelProxyDetectorTests();
        RunHiddenUserAccountDetectorTests();
        RunPasswordPolicyDiscoveryDetectorTests();
        RunMsiPackageInstallDetectorTests();
        RunLogEnumerationDetectorTests();
    } catch (const std::exception& e) {
        std::fprintf(stderr, "PROBE_FAIL: %s\n", e.what());
        return 1;
    }
    std::fprintf(stderr, "PROBE_OK\n");
    return 0;
}
