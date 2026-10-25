// _rf_run.js — build-verifier round (rf): spawnSync runner with MSVC/SDK env injection.
// Same as _g3_run.js but adds Windows SDK bin (rc.exe/mt.exe) to PATH, required for
// fresh NMake configure try-compiles (CMAKE_MT-NOTFOUND fix).
// Usage: node _rf_run.js <logfile> <exe> [args...]
const { spawnSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const MSVC = 'C:\\Program Files (x86)\\Microsoft Visual Studio\\2022\\BuildTools\\VC\\Tools\\MSVC\\14.44.35207';
const KIT = 'C:\\Program Files (x86)\\Windows Kits\\10';
const VER = '10.0.22621.0';
const CMAKE_BIN = 'C:\\Program Files\\CMake\\bin';

const INCLUDE = [
  `${MSVC}\\include`,
  `${MSVC}\\atlmfc\\include`,
  `${KIT}\\Include\\${VER}\\ucrt`,
  `${KIT}\\Include\\${VER}\\shared`,
  `${KIT}\\Include\\${VER}\\um`,
  `${KIT}\\Include\\${VER}\\winrt`,
  `${KIT}\\Include\\${VER}\\cppwinrt`,
].join(';');
const LIB = [
  `${MSVC}\\lib\\x64`,
  `${MSVC}\\atlmfc\\lib\\x64`,
  `${KIT}\\Lib\\${VER}\\ucrt\\x64`,
  `${KIT}\\Lib\\${VER}\\um\\x64`,
].join(';');
const PATH_PRE = [
  `${MSVC}\\bin\\Hostx64\\x64`,
  `${KIT}\\bin\\${VER}\\x64`,
  CMAKE_BIN,
].join(';');

const logFile = process.argv[2];
const exe = process.argv[3];
const args = process.argv.slice(4);
if (!logFile || !exe) {
  console.error('usage: node _rf_run.js <logfile> <exe> [args...]');
  process.exit(2);
}

const env = Object.assign({}, process.env, { INCLUDE, LIB, PATH: `${PATH_PRE};${process.env.PATH || ''}` });

const t0 = Date.now();
const r = spawnSync(exe, args, { cwd: 'C:\\Users\\111\\edr', env, encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 });
const dur = ((Date.now() - t0) / 1000).toFixed(1);

let out = '';
out += `# _rf_run.js\n# cmd: ${exe} ${args.join(' ')}\n`;
if (r.error) out += `# spawn error: ${r.error.stack || r.error}\n`;
out += `# exit: ${r.status === null ? 'null(signal ' + r.signal + ')' : r.status}\n# duration: ${dur}s\n`;
out += '--- stdout ---\n' + (r.stdout || '') + '\n--- stderr ---\n' + (r.stderr || '') + '\n';
fs.writeFileSync(path.join('C:\\Users\\111\\edr', logFile), out, 'utf8');

const tail = ((r.stdout || '') + (r.stderr || '')).split(/\r?\n/).filter(Boolean).slice(-15).join('\n');
console.log(`exit=${r.status === null ? 'null(' + r.signal + ')' : r.status} dur=${dur}s log=${logFile}`);
console.log(tail);
process.exit(r.status === 0 ? 0 : 1);
