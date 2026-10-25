// _f2_verify_build.js — edr-build-verifier gate build (2026-10-02 round)
// Usage: node _f2_verify_build.js clean|edr|tests|all
// Injects MSVC/SDK(10.0.22621.0) INCLUDE/LIB/PATH and drives cmake via spawnSync.
// Reuses the verified VS17-2022 tree build-rules-closeout-0926 (SDK pinned 22621 in cache).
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

function run(label, target, logFile) {
  const args = ['--build', TREE, '--config', 'Release', '--target', target];
  const t0 = Date.now();
  const r = spawnSync(CMAKE, args, { cwd: ROOT, env: makeEnv(), encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
  const dur = ((Date.now() - t0) / 1000).toFixed(1);
  const out = (r.stdout || '') + (r.stderr || '');
  fs.writeFileSync(path.join(ROOT, logFile), out, 'utf8');
  const warn = (out.match(/warning C\d+/g) || []).length;
  const errC = (out.match(/error C\d+/g) || []).length;
  const lnkErr = (out.match(/LNK\d{4}/g) || []).length;
  console.log(`[${label}] target=${target} exit=${r.status} secs=${dur} warnC=${warn} errC=${errC} lnkErr=${lnkErr} log=${logFile}`);
  if (r.error) console.log(`[${label}] spawn error: ${r.error.message}`);
  return r.status === 0;
}

const step = process.argv[2] || 'all';
let ok = true;
if (step === 'clean' || step === 'all') ok = run('clean', 'clean', '_f2_build_clean.log') && ok;
if (step === 'edr' || step === 'all') ok = run('edr', 'edr', '_f2_build_edr.log') && ok;
if (step === 'tests' || step === 'all') ok = run('tests', 'edr_native_tests', '_f2_build_tests.log') && ok;
console.log(ok ? 'GATE_BUILD_OK' : 'GATE_BUILD_FAIL');
process.exit(ok ? 0 : 1);
