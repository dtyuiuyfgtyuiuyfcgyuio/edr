// _r8c_diag.js - print the raw fields PasswordPolicyDiscoveryDetector stamps.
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
const MAIN = path.join(OUT, 'diag_main.cpp');
fs.writeFileSync(MAIN, [
  '#include <cstdio>',
  '#include <string>',
  '#include "edr_event.h"',
  '#include "event_bus.h"',
  '#include "password_policy_discovery_detector.h"',
  'static void Feed(const char* text) {',
  '    edr::PasswordPolicyDiscoveryDetector d(true, 55, 300, 1024);',
  '    edr::Event e;',
  '    e.type = EDR_EVT_POWERSHELL_SCRIPT;',
  '    e.ts100ns = 1000ULL * 10000000ULL;',
  '    e.fields[edr::field::kType] = "POWERSHELL_SCRIPT";',
  '    e.fields[edr::field::kScriptBlockText] = text;',
  '    d.Enrich(e);',
  '    std::printf("IN=[%s]\\n", text);',
  '    for (const auto& kv : e.fields) std::printf("   %s = %s\\n", kv.first.c_str(), kv.second.c_str());',
  '}',
  'int main() {',
  '    Feed("Get-ADDefaultDomainPasswordPolicy");',
  '    Feed("Get-ADFineGrainedPasswordPolicy -Filter *");',
  '    Feed("Get-ADUserResultantPasswordPolicy -Identity admin");',
  '    Feed("Get-DomainPolicy");',
  '    Feed("net accounts /domain");',
  '    Feed("net accounts");',
  '    Feed("secedit /export /cfg C:\\\\Users\\\\Public\\\\secpol.inf");',
  '    return 0;',
  '}',
  ''
].join('\n'), 'utf8');
function makeEnv() {
  const env = Object.assign({}, process.env);
  env.INCLUDE = [path.join(MSVC, 'include'), path.join(MSVC, 'atlmfc', 'include'),
    path.join(KIT, 'Include', SDKV, 'ucrt'), path.join(KIT, 'Include', SDKV, 'shared'),
    path.join(KIT, 'Include', SDKV, 'um')].join(';');
  env.LIB = [path.join(MSVC, 'lib', 'x64'), path.join(KIT, 'Lib', SDKV, 'ucrt', 'x64'),
    path.join(KIT, 'Lib', SDKV, 'um', 'x64')].join(';');
  env.LIBPATH = env.LIB;
  env.PATH = path.join(MSVC, 'bin', 'Hostx64', 'x64') + ';' + (env.PATH || env.Path || '');
  return env;
}
const CL = path.join(MSVC, 'bin', 'Hostx64', 'x64', 'cl.exe');
const env = makeEnv();
const need = ['password_policy_discovery_detector.obj'];
const local = [];
for (const f of need) {
  const src = path.join(OBJDIR, f);
  const dst = path.join(OUT, f);
  fs.copyFileSync(src, dst);
  local.push(dst);
}
const exe = path.join(OUT, 'diag.exe');
const args = ['/nologo', '/std:c++17', '/EHsc', '/O2', '/utf-8', '/MD',
  '/I', path.join(ROOT, 'user'), '/I', path.join(ROOT, 'common'),
  MAIN, ...local, '/Fe:' + exe, '/link', '/SUBSYSTEM:CONSOLE', 'kernel32.lib'];
const r = spawnSync(CL, args, { cwd: ROOT, env, encoding: 'utf8', maxBuffer: 128 * 1024 * 1024 });
if (r.status !== 0) {
  console.log('compile exit=' + r.status);
  console.log(((r.stdout || '') + (r.stderr || '')).split(/\r?\n/).filter(l => /error/i.test(l)).slice(0, 20).join('\n'));
  process.exit(1);
}
const run = spawnSync(exe, [], { cwd: ROOT, env, encoding: 'utf8' });
console.log((run.stdout || '') + (run.stderr || ''));
