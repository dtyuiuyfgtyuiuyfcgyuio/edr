# EDR Implementation Plan

## Task Classification: **MEDIUM** (multiple new collectors, service mode, rules)

---

## 1. Registry Monitoring via RegNotifyChangeKeyValue (EDR-004)

### Objective
Implement a user-mode collector that uses `RegNotifyChangeKeyValue` to monitor registry keys for persistence (`Run`, `RunOnce`) in real-time, replacing/supplementing the polling-based `RegBaselineCollector`.

### Files to Create/Modify
- **New**: `user/collector_reg_watch.cpp` - Real-time registry watcher using `RegNotifyChangeKeyValue`
- **Modify**: `user/config.h` - Add `enableRegWatch` config option
- **Modify**: `user/config.cpp` - Parse new config
- **Modify**: `user/main.cpp` - Register new collector
- **Modify**: `CMakeLists.txt` - Add new source file

### Implementation Details

#### `collector_reg_watch.cpp`
- Watch these keys (both HKLM and HKCU):
  - `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
  - `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- Use `RegNotifyChangeKeyValue` with `REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_NAME`
- On notification, enumerate the key and emit `REG_WRITE` events for new/changed values
- Use overlapped I/O with event for async notification
- Handle key not existing gracefully (some keys may not exist on all systems)

#### Event Format (matches existing EDR-registry callback in `reg_notify.c`)
```cpp
Event ev;
ev.type = EDR_EVT_REG_WRITE;
ev.fields["type"] = "REG_WRITE";
ev.fields["reg_key"] = full_key_path;
ev.fields["reg_value"] = value_name;
```

---

## 2. ETW-based Process Monitoring (Replace Polling)

### Objective
Replace `ProcPollCollector` with an ETW-based collector that subscribes to `Microsoft-Windows-Kernel-Process` provider for real-time process create/exit events.

### Files to Create/Modify
- **New**: `user/collector_proc_etw.cpp` - ETW process event collector
- **Modify**: `user/config.h` - Add `enableProcEtw` config (default true)
- **Modify**: `user/config.cpp` - Parse new config
- **Modify**: `user/main.cpp` - Register new collector, disable poll when ETW enabled
- **Modify**: `CMakeLists.txt` - Add new source file

### Implementation Details

#### `collector_proc_etw.cpp`
- Use `StartTrace` / `EnableTraceEx2` / `OpenTrace` / `ProcessTrace` APIs
- Provider: `Microsoft-Windows-Kernel-Process` (GUID: `{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}`)
- Events of interest:
  - Process Start (Event ID 1) - `PROCESS_START_KEY` = 0x10
  - Process End (Event ID 2) - `PROCESS_END_KEY` = 0x20
- Parse event data using `TdhGetEventInformation` / `TdhFormatProperty`
- Extract: PID, PPID, ImageName, CommandLine (if available), SessionID
- Fall back to polling if ETW unavailable (permission issues, etc.)

#### Key Structures (from ETW)
```cpp
// Process Start (Event ID 1)
typedef struct {
    ULONG  ProcessId;
    ULONG  ParentId;
    ULONG  SessionId;
    LONG   ExitStatus;
    ULONG  DirectoryTableBase;
    // ... followed by ImageFileName (Unicode string)
} PROCESS_TRACE_START;
```

---

## 3. --service Mode (Windows Service Registration)

### Objective
Complete the `--service` skeleton in `main.cpp` to properly register and run as a Windows service.

### Files to Modify
- **Modify**: `user/main.cpp` - Complete service implementation
- **Modify**: `user/config.h` - Ensure service config options are complete

### Implementation Details

#### Service Installation
- Support `edr.exe --install-service` to register with SCM
- Support `edr.exe --uninstall-service` to remove
- Service name: "EDR Agent"
- Start type: AUTO_START
- Binary path: full path to edr.exe with `--service` flag

#### Service Control Handler
- Handle `SERVICE_CONTROL_STOP`, `SERVICE_CONTROL_SHUTDOWN`
- Report status via `SetServiceStatus`
- Graceful shutdown via existing `g_quit` atomic

#### Service Main
- Already has skeleton in `ServiceMain` / `ServiceCtrlHandler`
- Need to ensure proper working directory, error logging to Event Log

---

## 4. Additional Detection Rules

### Objective
Expand `rules/rules.json` with more detection rules covering common attack techniques.

### New Rules to Add

| ID | Severity | Technique | Description |
|----|----------|-----------|-------------|
| EDR-006 | high | T1055.001 | Process Injection - `WriteProcessMemory` + `CreateRemoteThread` pattern |
| EDR-007 | high | T1055.012 | Process Hollowing - suspended process + memory modification |
| EDR-008 | medium | T1003.001 | LSASS Memory Access - `OpenProcess` + `PROCESS_VM_READ` on lsass.exe |
| EDR-009 | high | T1059.001 | PowerShell Download Cradle - `IEX (New-Object Net.WebClient)` |
| EDR-010 | medium | T1027 | Obfuscated PowerShell - `-enc` / `-encodedcommand` with suspicious entropy |
| EDR-011 | high | T1548.002 | UAC Bypass - `fodhelper.exe`, `eventvwr.exe`, `computerdefaults.exe` |
| EDR-012 | medium | T1106 | Native API - direct `NtCreateThreadEx`, `NtAllocateVirtualMemory` calls |
| EDR-013 | high | T1562.001 | Disable Security Tools - registry modifications to Defender |
| EDR-014 | medium | T1547.001 | Registry Run Keys - already covered by EDR-004, add specific values |
| EDR-015 | high | T1059.003 | Windows Script Host - `wscript.exe` / `cscript.exe` with remote scripts |

### Rule Format
Follow existing JSON structure with `eq`, `contains`, `regex`, `not_regex` predicates.

---

## 5. Cloud Console & User UI (Future Phase)

### Note
These are significant undertakings requiring:
- Backend: REST API server (Go/Node.js/Python) + Database (PostgreSQL/SQLite)
- Frontend: Web dashboard (React/Vue) or native app (C#/Electron)
- Auth: JWT/OAuth2, multi-tenancy

### Recommendation
Defer to separate project/repo. Focus on core agent functionality first.

---

## Implementation Order

1. **Registry Watch Collector** (independent, low risk)
2. **ETW Process Collector** (depends on ETW APIs, medium risk)
3. **Service Mode** (depends on main.cpp changes)
4. **Additional Rules** (data only, no code changes)
5. **Config/Build integration** (throughout)
6. **Cloud/UI** - separate project

---

## Build & Test Commands

```bash
# Configure
cmake -B build -S .

# Build user-mode agent
cmake --build build --target edr --config Release

# Build driver (requires WDK)
cmake --build build --target edrdrv --config Release

# Run tests
ctest --test-dir build --output-on-failure
```

---

## Risk Assessment

| Component | Risk | Mitigation |
|-----------|------|------------|
| Registry Watcher | Low | Well-documented API, similar to existing baseline |
| ETW Collector | Medium | Complex parsing, requires admin, fallback to poll |
| Service Mode | Low | Windows APIs well documented |
| Rules | None | JSON only |

---

## Pre-Work Review Required

Per light-rip reminder: Must spawn a reviewer subagent for pre-work review before implementation.