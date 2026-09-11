# SilverFox detection

The agent evaluates SilverFox evidence before the normal JSON rules. It combines
short-lived per-process state with exact, sourced indicators.

## Detection coverage

- fake installer or archive extraction spawning a script host or signed loader;
- system-process-name masquerading outside Windows system directories;
- untrusted DLL loading from a user-writable directory;
- suspicious Defender preference changes with prior process evidence;
- scheduled-task or Run-key persistence with prior process evidence;
- cross-process memory modification followed by network activity;
- exact SHA-256, signer-certificate SHA-256, domain, and IPv4 indicators.

The detector does not treat Process Hacker, Wireshark, debuggers, or virtual
machine tools as malware evidence.

## Telemetry requirements

Basic process-chain and network correlation works with the default ETW and
fallback collectors. For the full detection surface, enable Sysmon collection:

~~~json
{
  "enable_sysmon": true,
  "enable_sysmon_image_load": true,
  "enable_sysmon_process_access": true,
  "file_reputation": {
    "enable": true,
    "max_file_bytes": 67108864,
    "cache_only_trust": true
  }
}
~~~

Sysmon image-load and process-access channels are intentionally opt-in because
they can be noisy. File reputation stays cache-only and never performs online
trust lookups.

## IOC provenance

The operational feed is silverfox_ioc.v2.json. An active indicator must have:

- a unique id;
- type sha256, certificate_sha256, domain, or ipv4;
- confidence medium or high;
- status active;
- an HTTP(S) source_url;
- a non-empty observed_at value.

Example:

~~~json
{
  "id": "KAFAN-THREAD-ID-SHA256-01",
  "type": "sha256",
  "value": "<64 lowercase hex characters>",
  "confidence": "high",
  "status": "active",
  "source_url": "https://bbs.kafan.cn/<thread-url>",
  "observed_at": "YYYY-MM-DD"
}
~~~

For Kafan research, search public pages for fakeapp, silverfox, and
\u94f6\u72d0. Record the thread URL, post date, attachment filename, SHA-256,
signer subject, signer-certificate SHA-256, contacted domains/IPs, dropped
paths, and observed behavior. Do not execute an attachment on the EDR host.

The legacy silverfox_ioc.json values have no sample-level provenance and are
not loaded. Similar legacy values are retained only under research_candidates
in the v2 file; the detector ignores that section.

## Behavioral signals (2026-08-26)

In addition to exact IOCs, the detector scores SilverFox-lineage behavior:

- **BYOVD_DRIVER_ARTIFACT (60)**: loading, dropping, or referencing a
  known-abused vulnerable driver (rtcore64.sys, dbutil_2_3.sys, gmer.sys,
  procexp152.sys, msiosd64.sys, iqvw64e.sys) on the IMAGE_LOAD,
  FILE_CREATE, PROCESS_START, or SERVICE_INSTALL faces. Correlated with
  prior suspicious context for +25.
- **SECURITY_SOFTWARE_TAMPER_ACCESS (65)**: opening an AV/EDR process
  (MsMpEng, 360 family, Huorong, Tencent PC Manager, Kingsoft, Baidu)
  with create-thread / VM-write / VM-read rights ahead of a termination
  or blinding attempt.
- **MASQUERADED_SYSTEM_BINARY extension**: wudfhost.exe, winlogon.exe,
  lsass.exe, and services.exe outside the system directories now count
  as masquerading (55), matching public reporting.

## Response actions

- SF-001 (high confidence) and SF-011 (BYOVD artifact) carry action
  `terminate`: the auto-responder kills the offending process through an
  escalation ladder - SeDebugPrivilege re-open, thread-freeze retry,
  kill-on-close job object, and finally a kernel-assisted termination
  via the EDR's own signed driver (IOCTL_EDR_KILL_PROCESS). Enable it
  with `auto_response.enable=true` in edr.config.json.
- SF-012 (security-software tamper access) alerts for triage.
