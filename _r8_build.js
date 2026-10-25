// _r8_build.js - build gate for the ARP-poison / account-removal round.
// Usage: node _r8_build.js [target ...]
// Default targets: edr edr_native_tests
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const TREE = path.join(ROOT, 'build-rules-closeout-0926');
const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDKV = '10.0.22621.0';
const CMAKE = 'C:\\Program Files\\CMake\\bin\\cmake.exe';

function makeEnv() {
  const env = Object.assign({}, process.env);
  env.INCLUDE = [
    path.join(MSVC, 'include'),
    path.join(MSVC, 'atlmfc', 'include'),
    path.join(KIT, 'Include', SDKV, 'ucrt'),
    path.join(KIT, 'Include', SDKV, 'shared'),
    path.join(KIT, 'Include', SDKV, 'um'),
    path.join(KIT, 'Include', SDKV, 'winrt'),
    path.join(KIT, 'Include', SDKV, 'cppwinrt'),
  ].join(';');
  env.LIB = [
    path.join(MSVC, 'lib', 'x64'),
    path.join(MSVC, 'atlmfc', 'lib', 'x64'),
    path.join(KIT, 'Lib', SDKV, 'ucrt', 'x64'),
    path.join(KIT, 'Lib', SDKV, 'um', 'x64'),
  ].join(';');
  env.LIBPATH = env.LIB;
  const prepend = [
    path.join(MSVC, 'bin', 'Hostx64', 'x64'),
    'C:\\Program Files\\CMake\\bin',
  ];
  env.PATH = prepend.join(';') + ';' + (env.PATH || env.Path || '');
  return env;
}

function run(label, target, logFile, parallel) {
  const args = ['--build', TREE, '--config', 'Release', '--target', target,
                '--', `/m:${parallel}`];
  const t0 = Date.now();
  const r = spawnSync(CMAKE, args, {
    cwd: ROOT, env: makeEnv(), encoding: 'utf8',
    maxBuffer: 512 * 1024 * 1024,
  });
  const dur = ((Date.now() - t0) / 1000).toFixed(1);
  const out = (r.stdout || '') + (r.stderr || '');
  fs.writeFileSync(path.join(ROOT, logFile), out, 'utf8');
  const warn = (out.match(/warning C\d+/g) || []).length;
  const errC = (out.match(/error C\d+/g) || []).length;
  const lnkErr = (out.match(/LNK\d{4}/g) || []).length;
  console.log(`[${label}] target=${target} exit=${r.status} secs=${dur} warnC=${warn} errC=${errC} lnkErr=${lnkErr} log=${logFile}`);
  if (r.error) console.log(`[${label}] spawn error: ${r.error.message}`);
  if (r.status !== 0) {
    const lines = out.split(/\r?\n/).filter(l => /error C\d+|error LNK|error MSB|: error /.test(l));
    console.log(lines.slice(0, 25).join('\n'));
  }
  return r.status === 0;
}

const targets = process.argv.slice(2);
const list = targets.length ? targets : ['edr', 'edr_native_tests'];
let ok = true;
for (const t of list) {
  ok = run(t, t, `_r8_build_${t}.log`, 4) && ok;
}
console.log(ok ? 'GATE_BUILD_OK' : 'GATE_BUILD_FAIL');
process.exit(ok ? 0 : 1);
