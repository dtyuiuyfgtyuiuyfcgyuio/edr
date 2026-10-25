// _r8_groups.js - run each edr_native_tests group flag and report pass/fail.
const { spawnSync } = require('child_process');
const path = require('path');
const ROOT = 'C:\\Users\\111\\edr';
const BIN = path.join(ROOT, 'build-rules-closeout-0926', 'Release', 'edr_native_tests.exe');
const CWD = path.join(ROOT, 'build-rules-closeout-0926');
const groups = ['browser-extension', 'startup-watch',
  'credential-detectors', 'clipboard-theft', 'named-pipe-abuse',
  'telemetry-metrics', 'auto-response', 'gap-only', 'detection-rules',
  'powershell'];
for (const g of groups) {
  const r = spawnSync(BIN, ['--' + g], { cwd: CWD, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024, timeout: 120000 });
  const out = ((r.stdout || '') + (r.stderr || '')).trim().split(/\r?\n/).pop();
  const st = r.status === 0 ? 'PASS' : (r.status === null ? 'TIMEOUT' : 'FAIL');
  console.log(`--${g.padEnd(20)} ${st}  ${out || ''}`);
}
