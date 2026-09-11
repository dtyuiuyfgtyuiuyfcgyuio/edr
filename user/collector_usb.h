/*
 * collector_usb.h - USB storage device monitoring collector.
 *
 * Polls removable logical drives and emits USB_DEVICE events on insert /
 * removal. Detects removable media propagation (MITRE T1091) and the early
 * stage of exfiltration via USB storage.
 */
#ifndef EDR_COLLECTOR_USB_H
#define EDR_COLLECTOR_USB_H

#include <cstdint>

namespace edr {

class ICollector;

ICollector* CreateUsbCollector(uint32_t pollMs, uint64_t dedupWindowMs);

} // namespace edr

#endif /* EDR_COLLECTOR_USB_H */
