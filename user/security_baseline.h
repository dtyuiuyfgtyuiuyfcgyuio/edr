/*
 * security_baseline.h - Host security configuration baseline check.
 *
 * Reads a set of security-relevant system configurations (Defender status,
 * firewall, UAC, LSA protection, etc.) and prints a human-readable report.
 */
#ifndef EDR_SECURITY_BASELINE_H
#define EDR_SECURITY_BASELINE_H

namespace edr {

/* Run all baseline checks and print the report to stdout. Returns only the
 * number of FAIL items; zero means no FAIL items, not that every check passed.
 * SKIP items remain unverified and are listed in the report. */
int RunSecurityBaseline();

} // namespace edr

#endif /* EDR_SECURITY_BASELINE_H */
