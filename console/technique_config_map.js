'use strict';

/**
 * technique -> {configKey, detector} static mapping.
 * Covers REFERENCE_TECHNIQUES where a detector exists; entries without a
 * detector are explicitly null with a comment.
 * configKey corresponds to the top-level key in config/edr.config.json
 * (enable_* or nested detector segment) that an operator can flip.
 * detector is the filename under user/ implementing the detection.
 */
const TECHNIQUE_CONFIG_MAP = Object.freeze({
  'T1003': { configKey: 'credential_dumping', detector: 'credential_dumping_detector.cpp' },
  'T1003.001': { configKey: 'lsass_dump', detector: 'lsass_dump_detector.cpp' },
  // T1005 - Data from Local System: no dedicated detector
  'T1005': { configKey: null, detector: null },
  // T1007 - System Service Discovery: no dedicated detector
  'T1007': { configKey: null, detector: null },
  // T1012 - Query Registry: no dedicated detector
  'T1012': { configKey: null, detector: null },
  // T1016 - System Network Configuration Discovery: no dedicated detector
  'T1016': { configKey: null, detector: null },
  // T1018 - Remote System Discovery: no dedicated detector
  'T1018': { configKey: null, detector: null },
  'T1021.001': { configKey: 'lateral_move', detector: 'lateral_movement_detector.cpp' },
  'T1021.002': { configKey: 'lateral_move', detector: 'lateral_movement_detector.cpp' },
  'T1021.003': { configKey: 'lateral_move', detector: 'lateral_movement_detector.cpp' },
  'T1021.006': { configKey: 'winrm_abuse', detector: 'winrm_abuse_detector.cpp' },
  'T1027': { configKey: 'obfuscation', detector: 'obfuscation_detector.cpp' },
  'T1036': { configKey: 'masquerade', detector: 'masquerade_detector.cpp' },
  'T1041': { configKey: 'data_exfiltration', detector: 'data_exfiltration_detector.cpp' },
  'T1046': { configKey: 'port_scan', detector: 'port_scan_detector.cpp' },
  // T1047 - Windows Management Instrumentation: no dedicated detector (covered by WMI collectors but not a detector)
  'T1047': { configKey: null, detector: null },
  'T1053.005': { configKey: 'task_abuse', detector: 'task_abuse_detector.cpp' },
  'T1055': { configKey: 'api_hook', detector: 'api_hook_detector.cpp' },
  'T1055.001': { configKey: 'process_hollowing', detector: 'process_hollowing_detector.cpp' },
  'T1057': { configKey: 'discovery_recon', detector: 'discovery_recon_detector.cpp' },
  'T1059.001': { configKey: 'fileless_attack', detector: 'fileless_attack_detector.cpp' },
  'T1059.003': { configKey: 'fileless_attack', detector: 'fileless_attack_detector.cpp' },
  'T1059.007': { configKey: 'fileless_attack', detector: 'fileless_attack_detector.cpp' },
  // T1068 - Exploitation for Privilege Escalation: no dedicated detector
  'T1068': { configKey: null, detector: null },
  // T1069.002 - Domain Groups: no dedicated detector
  'T1069.002': { configKey: null, detector: null },
  'T1070.004': { configKey: 'anti_forensics', detector: 'anti_forensics_detector.cpp' },
  'T1078': { configKey: 'account_op', detector: 'account_op_detector.cpp' },
  'T1082': { configKey: 'discovery_recon', detector: 'discovery_recon_detector.cpp' },
  'T1083': { configKey: 'discovery_recon', detector: 'discovery_recon_detector.cpp' },
  // T1087.002 - Domain Account: no dedicated detector
  'T1087.002': { configKey: null, detector: null },
  'T1090.001': { configKey: 'tunnel_tool', detector: 'tunnel_tool_detector.cpp' },
  'T1090.003': { configKey: 'tunnel_tool', detector: 'tunnel_tool_detector.cpp' },
  'T1098': { configKey: 'ssh_key_persistence', detector: 'ssh_key_persistence_detector.cpp' },
  'T1105': { configKey: 'bits_abuse', detector: 'bits_abuse_detector.cpp' },
  'T1110': { configKey: 'logon_brute_force', detector: 'logon_brute_force_detector.cpp' },
  // T1112 - Modify Registry: no dedicated detector (reg persistence covers other sub-techniques)
  'T1112': { configKey: null, detector: null },
  'T1113': { configKey: 'surveillance', detector: 'surveillance_detector.cpp' },
  'T1115': { configKey: 'clipboard_theft', detector: 'clipboard_theft_detector.cpp' },
  'T1134': { configKey: 'token_impersonation', detector: 'token_impersonation_detector.cpp' },
  'T1136.001': { configKey: 'local_account', detector: 'local_account_detector.cpp' },
  'T1486': { configKey: 'ransom_burst', detector: 'ransom_burst_detector.cpp' },
  'T1490': { configKey: 'shadow_copy', detector: 'shadow_copy_detector.cpp' },
  'T1497': { configKey: 'anti_analysis', detector: 'anti_analysis_detector.cpp' },
  'T1543.003': { configKey: 'service_dll_hijack', detector: 'service_dll_hijack_detector.cpp' },
  // T1546.005 - WMI Event Subscription: covered by wmi_persistence detector and persist_burst (EDR-407)
  'T1546.005': { configKey: 'persist_burst', detector: 'persistence_burst_detector.cpp' },
  'T1547.001': { configKey: 'registry_persistence', detector: 'registry_persistence_detector.cpp' },
  // T1558.004 - Steal or Forge Kerberos Tickets: AS-REP Roasting: as_rep_roast detector (EDR-406)
  'T1558.004': { configKey: 'as_rep_roast', detector: 'as_rep_roast_detector.cpp' },
  // T1003.003 - OS Credential Dumping: NTDS: ntds_dit detector (EDR-379)
  'T1003.003': { configKey: 'ntds_dit', detector: 'ntds_dit_detector.cpp' },
  'T1562.001': { configKey: 'av_tamper', detector: 'av_tamper_detector.cpp' },
  'T1562.004': { configKey: 'firewall_rule', detector: 'firewall_rule_detector.cpp' },
  // T1570 - Lateral Tool Transfer: no dedicated detector
  'T1570': { configKey: null, detector: null },
});

module.exports = { TECHNIQUE_CONFIG_MAP };
