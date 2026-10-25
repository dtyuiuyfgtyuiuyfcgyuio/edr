// _r8c_probe.js - focused harness for the round-8 detector suites.
// Self-contained: writes its own main TU, compiles and links it against the
// already-built objects (copied locally), then runs it. The full
// edr_native_tests run is blocked by a pre-existing environment failure in
// TestResponseDeleteFilePathPolicy (RemoveDirectoryW on a directory symlink)
// that also reproduces with the untouched Oct-2 binary.
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const OBJDIR = path.join(ROOT, 'build-rules-closeout-0926', 'edr_native_tests.dir', 'Release');
const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDKV = '10.0.22621.0';
const OUT = path.join(ROOT, '_r8c_obj');
if (!fs.existsSync(OUT)) fs.mkdirSync(OUT);

const MAIN = path.join(OUT, 'r8c_probe_main.cpp');
fs.writeFileSync(MAIN, [
  '#include <cstdio>',
  '#include <exception>',
  '#include "arp_poison_detector_tests.h"',
  '#include "cloud_metadata_detector_tests.h"',
  '#include "account_op_detector_tests.h"',
  '#include "gpp_password_detector_tests.h"',
  '#include "control_panel_proxy_detector_tests.h"',
  '#include "hidden_user_account_detector_tests.h"',
  '#include "password_policy_discovery_detector_tests.h"',
  'int main() {',
  '    try {',
  '        RunArpPoisonDetectorTests();',
  '        RunCloudMetadataDetectorTests();',
  '        RunAccountOpDetectorTests();',
  '        RunGppPasswordDetectorTests();',
  '        RunControlPanelProxyDetectorTests();',
  '        RunHiddenUserAccountDetectorTests();',
  '        RunPasswordPolicyDiscoveryDetectorTests();',
  '    } catch (const std::exception& e) {',
  '        std::fprintf(stderr, "PROBE_FAIL: %s\\n", e.what());',
  '        return 1;',
  '    }',
  '    std::fprintf(stderr, "PROBE_OK\\n");',
  '    return 0;',
  '}',
  ''
].join('\n'), 'utf8');

function makeEnv() {
  const env = Object.assign({}, process.env);
  env.INCLUDE = [
    path.join(MSVC, 'include'),
    path.join(MSVC, 'atlmfc', 'include'),
    path.join(KIT, 'Include', SDKV, 'ucrt'),
    path.join(KIT, 'Include', SDKV, 'shared'),
    path.join(KIT, 'Include', SDKV, 'um'),
  ].join(';');
  env.LIB = [
    path.join(MSVC, 'lib', 'x64'),
    path.join(KIT, 'Lib', SDKV, 'ucrt', 'x64'),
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
const names = ['arp_poison_detector_tests.obj', 'cloud_metadata_detector_tests.obj',
               'account_op_detector_tests.obj', 'gpp_password_detector_tests.obj',
               'control_panel_proxy_detector_tests.obj',
               'hidden_user_account_detector_tests.obj',
               'password_policy_discovery_detector_tests.obj',
               'arp_poison_detector.obj', 'cloud_metadata_detector.obj',
               'account_op_detector.obj', 'gpp_password_detector.obj',
               'control_panel_proxy_detector.obj',
               'hidden_user_account_detector.obj',
               'password_policy_discovery_detector.obj', 'rule_engine.obj'];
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
const exe = path.join(OUT, 'r8c_probe.exe');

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
fs.writeFileSync(path.join(ROOT, '_r8c_probe.log'), runOut, 'utf8');
console.log('run exit=' + run.status);
console.log(runOut.split(/\r?\n/).filter(l => /all passed|PROBE_|FAIL/.test(l)).join('\n'));
process.exit(run.status === 0 ? 0 : 1);
