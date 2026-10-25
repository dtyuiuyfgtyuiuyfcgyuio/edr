// _r8_probe.js - focused harness for the arp_poison / cloud_metadata suites.
// The full edr_native_tests run is blocked by a pre-existing, environment
// dependent failure in TestResponseDeleteFilePathPolicy (RemoveDirectoryW on
// a directory symlink) that also reproduces with the untouched Oct-2 binary.
// This links only the two new suites plus rule_engine and runs them.
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const OBJDIR = path.join(ROOT, 'build-rules-closeout-0926', 'edr_native_tests.dir', 'Release');
const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDKV = '10.0.22621.0';
const OUT = path.join(ROOT, '_r8_obj');
if (!fs.existsSync(OUT)) fs.mkdirSync(OUT);

const MAIN = path.join(ROOT, '_r8_probe_main.cpp');
fs.writeFileSync(MAIN, [
  '#include <cstdio>',
  '#include <exception>',
  '#include "arp_poison_detector_tests.h"',
  '#include "cloud_metadata_detector_tests.h"',
  'int main() {',
  '    try {',
  '        RunArpPoisonDetectorTests();',
  '        RunCloudMetadataDetectorTests();',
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
                  '/I', path.join(ROOT, 'tests'), '/I', path.join(ROOT, 'vendor')];
const objs = ['arp_poison_detector_tests.obj', 'cloud_metadata_detector_tests.obj',
              'account_op_detector_tests.obj',
              'gpp_password_detector_tests.obj',
              'control_panel_proxy_detector_tests.obj',
              'arp_poison_detector.obj', 'cloud_metadata_detector.obj',
              'account_op_detector.obj',
              'gpp_password_detector.obj',
              'control_panel_proxy_detector.obj',
              'rule_engine.obj'].map(f => path.join(OBJDIR, f));
const exe = path.join(OUT, 'r8_probe.exe');

const args = ['/nologo', '/std:c++17', '/EHsc', '/O2', '/utf-8', '/MD',
  ...includes, MAIN, ...objs,
  '/Fe:' + exe, '/link', '/SUBSYSTEM:CONSOLE',
  'kernel32.lib', 'user32.lib', 'advapi32.lib', 'shell32.lib', 'ole32.lib', 'oleaut32.lib', 'ws2_32.lib', 'bcrypt.lib'];
const r = spawnSync(CL, args, { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 128 * 1024 * 1024 });
const out = (r.stdout || '') + (r.stderr || '');
console.log('compile/link exit=' + r.status);
if (r.status !== 0) {
  console.log(out.split(/\r?\n/).filter(l => /error|unresolved/i.test(l)).slice(0, 40).join('\n'));
  process.exit(1);
}

const run = spawnSync(exe, [], { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 128 * 1024 * 1024 });
const runOut = (run.stdout || '') + (run.stderr || '');
fs.writeFileSync(path.join(ROOT, '_r8_probe.log'), runOut, 'utf8');
console.log('run exit=' + run.status);
console.log(runOut.split(/\r?\n/).slice(-25).join('\n'));
process.exit(run.status === 0 ? 0 : 1);
