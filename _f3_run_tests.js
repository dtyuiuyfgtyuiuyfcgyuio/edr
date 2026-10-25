// _f3_run_tests.js — runs edr_native_tests from the VS17 tree (cwd = tree root).
// Usage: node _f3_run_tests.js
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const TREE = path.join(ROOT, 'build-rules-closeout-0926');
const EXE = path.join(TREE, 'Release', 'edr_native_tests.exe');

function run(label, args, logFile) {
  const t0 = Date.now();
  const r = spawnSync(EXE, args, { cwd: TREE, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const dur = ((Date.now() - t0) / 1000).toFixed(1);
  const out = (r.stdout || '') + (r.stderr || '');
  fs.writeFileSync(path.join(ROOT, logFile), out, 'utf8');
  console.log(`[${label}] exit=${r.status} secs=${dur} log=${logFile} bytes=${out.length}`);
  if (r.error) console.log(`[${label}] spawn error: ${r.error.message}`);
  return r.status;
}

const exitRules = run('detection-rules', ['--detection-rules'], '_f3_tests_detection_rules.log');
const exitFull = run('full', [], '_f3_tests_full.log');

// Prove the new suites/cases really ran in this round's logs.
function countSuite(logFile, needle) {
  const text = fs.readFileSync(path.join(ROOT, logFile), 'utf8');
  const lines = text.split(/\r?\n/).filter((l) => l.includes(needle));
  return lines.length;
}
const markers = [
  ['[llmnr_poison] TestWordBoundaryNegatives', '_f3_tests_full.log'],
  ['[netprovider] TestProviderPathSystem32PrefixSpoofFlagged', '_f3_tests_full.log'],
  ['[netprovider] TestProviderPathDoublePercentUnexpandedSilent', '_f3_tests_full.log'],
  ['[mailbox_rule] TestForwardToFolderNotValueSource', '_f3_tests_full.log'],
];
for (const [m, f] of markers) {
  console.log(`[marker] "${m}" in ${f}: ${countSuite(f, m)}`);
}
const allPassed = countSuite('_f3_tests_full.log', 'native tests passed');
console.log(`[marker] "native tests passed" occurrences: ${allPassed}`);
console.log(`EXIT detection-rules=${exitRules} full=${exitFull}`);
console.log(exitRules === 0 && exitFull === 0 && allPassed >= 1 ? 'TESTS_OK' : 'TESTS_FAIL');
process.exit(exitRules === 0 && exitFull === 0 && allPassed >= 1 ? 0 : 1);
