// Compile the actual VM smoke test against the production wire contract.
// This translation unit is never run and cannot operate a driver.
#define main edr_ktest_contract_only_main
#include "../user/edr_ktest.cpp"
#undef main

static_assert(((IOCTL_EDR_SET_POLICY >> 14) & 3) == FILE_WRITE_ACCESS,
              "VM smoke test must use the write-gated policy IOCTL");
static_assert(sizeof(EDR_POLICY_V1) == EDR_POLICY_SIZE,
              "VM smoke test must use the production policy layout");
static_assert(sizeof(EDR_EVENT_HEADER) == 36,
              "VM smoke test must use the production event layout");
