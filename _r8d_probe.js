// _r8d_probe.js - focused harness for the round-8 detector suites.
// Self-contained: writes its own main TU, copies the needed objects locally,
// compiles and links, then runs. The full edr_native_tests run is blocked by
// a pre-existing environment failure in TestResponseDeleteFilePathPolicy
// (RemoveDirectoryW on a directory symlink) that also reproduces with the
// untouched Oct-2 binary.
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const OBJDIR = path.join(ROOT, 'build-rules-closeout-0926', 'edr_native_tests.dir', 'Release');
const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDKV = '10.0.22621.0';
const OUT = path.join(ROOT, '_r8d_obj');
if (!fs.existsSync(OUT)) fs.mkdirSync(OUT);

const SUITES = [
  ['arp_poison_detector_tests.h', 'RunArpPoisonDetectorTests'],
  ['cloud_metadata_detector_tests.h', 'RunCloudMetadataDetectorTests'],
  ['account_op_detector_tests.h', 'RunAccountOpDetectorTests'],
  ['gpp_password_detector_tests.h', 'RunGppPasswordDetectorTests'],
  ['control_panel_proxy_detector_tests.h', 'RunControlPanelProxyDetectorTests'],
  ['hidden_user_account_detector_tests.h', 'RunHiddenUserAccountDetectorTests'],
  ['password_policy_discovery_detector_tests.h', 'RunPasswordPolicyDiscoveryDetectorTests'],
  ['msi_package_install_detector_tests.h', 'RunMsiPackageInstallDetectorTests'],
  ['log_enumeration_detector_tests.h', 'RunLogEnumerationDetectorTests'],
];

const MAIN = path.join(OUT, 'r8d_probe_main.cpp');
const lines = ['#include <cstdio>', '#include <exception>'];
for (const [h] of SUITES) lines.push(`#include "${h}"`);
lines.push('int main() {', '    try {');
for (const [, fn] of SUITES) lines.push(`        ${fn}();`);
lines.push('    } catch (const std::exception& e) {',
  '        std::fprintf(stderr, "PROBE_FAIL: %s\\n", e.what());',
  '        return 1;', '    }',
  '    std::fprintf(stderr, "PROBE_OK\\n");', '    return 0;', '}', '');
fs.writeFileSync(MAIN, lines.join('\n'), 'utf8');

function makeEnv() {
  const env = Object.assign({}, process.env);
  env.INCLUDE = [
    path.join(MSVC, 'include'), path.join(MSVC, 'atlmfc', 'include'),
    path.join(KIT, 'Include', SDKV, 'ucrt'), path.join(KIT, 'Include', SDKV, 'shared'),
    path.join(KIT, 'Include', SDKV, 'um'),
  ].join(';');
  env.LIB = [
    path.join(MSVC, 'lib', 'x64'), path.join(KIT, 'Lib', SDKV, 'ucrt', 'x64'),
    path.join(KIT, 'Lib', SDKV, 'um', 'x64'),
  ].join(';');
  env.LIBPATH = env.LIB;
  env.PATH = path.join(MSVC, 'bin', 'Hostx64', 'x64') + ';' + (env.PATH || env.Path || '');
  return env;
}

const CL = path.join(MSVC, 'bin', 'Hostx64', 'x64', 'cl.exe');
const env = makeEnv();
const includes = ['/I', path.join(ROOT, 'user'), '/I', path.join(ROOT, 'common'),
                  '/I', path.join(ROOT, 'tests')];

const names = [];
for (const [h] of SUITES) {
  const base = h.replace('_tests.h', '');
  names.push(base + '_tests.obj', base + '.obj');
}
names.push('rule_engine.obj');

const local = [];
for (const f of names) {
  const src = path.join(OBJDIR, f);
  if (!fs.existsSync(src)) { console.log('MISSING OBJECT: ' + src); process.exit(2); }
  const dst = path.join(OUT, f);
  try { fs.copyFileSync(src, dst); } catch (e) {
    console.log('COPY FAILED: ' + src + ' -> ' + e.message); process.exit(2);
  }
  local.push(dst);
}
const exe = path.join(OUT, 'r8d_probe.exe');

const args = ['/nologo', '/std:c++17', '/EHsc', '/O2', '/utf-8', '/MD',
  ...includes, MAIN, ...local, '/Fe:' + exe, '/link', '/SUBSYSTEM:CONSOLE',
  'kernel32.lib', 'user32.lib', 'advapi32.lib', 'shell32.lib', 'ole32.lib',
  'oleaut32.lib', 'ws2_32.lib', 'bcrypt.lib'];
const r = spawnSync(CL, args, { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
if (r.status !== 0) {
  console.log('compile/link exit=' + r.status);
  console.log(((r.stdout || '') + (r.stderr || '')).split(/\r?\n/)
    .filter(l => /error|unresolved/i.test(l)).slice(0, 30).join('\n'));
  process.exit(1);
}

const run = spawnSync(exe, [], { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
const runOut = (run.stdout || '') + (run.stderr || '');
fs.writeFileSync(path.join(ROOT, '_r8d_probe.log'), runOut, 'utf8');
console.log('run exit=' + run.status);
console.log(runOut.split(/\r?\n/).filter(l => /all passed|PROBE_|FAIL/.test(l)).join('\n'));
process.exit(run.status === 0 ? 0 : 1);
