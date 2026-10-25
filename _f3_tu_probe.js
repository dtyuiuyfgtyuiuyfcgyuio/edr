// _f3_tu_probe.js — single-TU compile probe for the 2026-10-02 closeout fixes.
// Compiles each changed TU standalone with cl /c (no link) and reports errors.
// Usage: node _f3_tu_probe.js
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDKV = '10.0.22621.0';
const OUTDIR = path.join(ROOT, '_f3_obj');

const TUS = [
  'user\\llmnr_poison_detector.cpp',
  'user\\netprovider_persist_detector.cpp',
  'user\\mailbox_rule_detector.cpp',
  'tests\\llmnr_poison_detector_tests.cpp',
  'tests\\netprovider_persist_detector_tests.cpp',
  'tests\\mailbox_rule_detector_tests.cpp',
];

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

fs.rmSync(OUTDIR, { recursive: true, force: true });
fs.mkdirSync(OUTDIR, { recursive: true });

const env = makeEnv();
const cl = path.join(MSVC, 'bin', 'Hostx64', 'x64', 'cl.exe');
let allOk = true;
const logLines = [];

for (const tu of TUS) {
  const base = path.basename(tu, '.cpp');
  const args = [
    '/c', '/std:c++17', '/EHsc',
    '/I', path.join(ROOT, 'user'),
    '/I', path.join(ROOT, 'common'),
    path.join(ROOT, tu),
    `/Fo${path.join(OUTDIR, base + '.obj')}`,
  ];
  const r = spawnSync(cl, args, { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const out = (r.stdout || '') + (r.stderr || '');
  logLines.push(`===== ${tu} (exit=${r.status}) =====\n${out}`);
  const errC = (out.match(/error C\d+/g) || []).length;
  const ok = r.status === 0 && errC === 0;
  allOk = allOk && ok;
  console.log(`[probe] ${tu} exit=${r.status} errC=${errC} ${ok ? 'OK' : 'FAIL'}`);
  if (!ok) console.log(out.slice(0, 4000));
}

fs.writeFileSync(path.join(ROOT, '_f3_tu_probe.log'), logLines.join('\n'), 'utf8');
console.log(allOk ? 'PROBE_OK' : 'PROBE_FAIL');
process.exit(allOk ? 0 : 1);
