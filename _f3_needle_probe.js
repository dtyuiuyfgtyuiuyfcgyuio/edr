// _f3_needle_probe.js — compile+run the standalone needle matrix probe.
// Usage: node _f3_needle_probe.js
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = 'C:\\Users\\111\\edr';
const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDKV = '10.0.22621.0';
const OUTDIR = path.join(ROOT, '_f3_obj');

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
  env.PATH = path.join(MSVC, 'bin', 'Hostx64', 'x64') + ';C:\\Program Files\\CMake\\bin;' + (env.PATH || env.Path || '');
  return env;
}

const cl = path.join(MSVC, 'bin', 'Hostx64', 'x64', 'cl.exe');
const exe = path.join(OUTDIR, 'needle_probe.exe');
const args = [
  '/nologo', '/EHsc', '/std:c++17',
  '/I', path.join(ROOT, 'user'),
  '/I', path.join(ROOT, 'common'),
  path.join(ROOT, '_f3_needle_probe.cpp'),
  `/Fo${path.join(OUTDIR, 'needle_probe.obj')}`,
  `/Fe${exe}`,
];
const r = spawnSync(cl, args, { cwd: ROOT, env: makeEnv(), encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
const buildOut = (r.stdout || '') + (r.stderr || '');
if (r.status !== 0) {
  console.log('BUILD_FAIL\n' + buildOut.slice(0, 4000));
  process.exit(1);
}
const run = spawnSync(exe, [], { cwd: OUTDIR, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
const out = (run.stdout || '') + (run.stderr || '');
fs.writeFileSync(path.join(ROOT, '_f3_needle_matrix.log'), buildOut + '\n===== RUN =====\n' + out, 'utf8');
console.log(out);
console.log(`run exit=${run.status}`);
process.exit(run.status === 0 ? 0 : 1);
