/*
 * Single-TU probe for the integration-wirer closeout (temporary, deleted
 * after use). Compiles alerter.cpp / config.cpp / main.cpp independently
 * with cl (MSVC 14.44.35207 + SDK 10.0.22621.0), hand-injecting INCLUDE /
 * LIB / PATH because vcvarsall.bat cannot run in this sandbox.
 */
const { spawnSync } = require('child_process');
const path = require('path');
const fs = require('fs');

const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const SDK = '10.0.22621.0';

const include = [
  path.join(MSVC, 'include'),
  path.join(MSVC, 'atlmfc', 'include'),
  path.join(KIT, 'Include', SDK, 'ucrt'),
  path.join(KIT, 'Include', SDK, 'shared'),
  path.join(KIT, 'Include', SDK, 'um'),
  path.join(KIT, 'Include', SDK, 'winrt'),
  path.join(KIT, 'Include', SDK, 'cppwinrt'),
].join(';');

const lib = [
  path.join(MSVC, 'lib', 'x64'),
  path.join(MSVC, 'atlmfc', 'lib', 'x64'),
  path.join(KIT, 'Lib', SDK, 'ucrt', 'x64'),
  path.join(KIT, 'Lib', SDK, 'um', 'x64'),
].join(';');

const env = { ...process.env, INCLUDE: include, LIB: lib };
env.PATH = path.join(MSVC, 'bin', 'Hostx64', 'x64') + path.delimiter + env.PATH;

const outDir = path.join(__dirname, '_wb_wirer_probe_out');
if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });

const tus = process.argv.slice(2);
let failed = false;
for (const tu of tus) {
  const obj = path.join(outDir, path.basename(tu).replace(/\.cpp$/, '.obj'));
  const res = spawnSync(
    path.join(MSVC, 'bin', 'Hostx64', 'x64', 'cl.exe'),
    ['/c', '/std:c++17', '/EHsc',
     '/DNOMINMAX', '/DUNICODE', '/D_UNICODE', '/D_CRT_SECURE_NO_WARNINGS',
     '/I', 'user', '/I', 'common', tu, `/Fo${obj}`],
    { cwd: __dirname, env, encoding: 'utf8' }
  );
  const out = ((res.stdout || '') + (res.stderr || '')).trim();
  const errors = out.split('\n').filter((l) => /error/i.test(l));
  console.log(`--- ${tu}: exit=${res.status} errors=${errors.length}`);
  if (errors.length) {
    failed = true;
    console.log(errors.slice(0, 20).join('\n'));
  } else if (res.status !== 0) {
    failed = true;
    console.log(out.slice(-2000));
  }
}
console.log(failed ? 'PROBE FAILED' : 'PROBE OK');
process.exit(failed ? 1 : 0);
