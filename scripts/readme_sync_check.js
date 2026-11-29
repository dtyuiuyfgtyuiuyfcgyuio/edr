#!/usr/bin/env node
/*
 * readme_sync_check.js — README.md 与源码一致性门禁
 *
 * 用途：任何 AI Agent 或人在改动本仓库后，收尾必须跑一次本脚本（见 AGENTS.md 规则 1）。
 * 它重新扫描源码事实，核对 README.md 中的声明，并检查 README 是否比源码更旧。
 *
 *   node scripts\readme_sync_check.js          # 检查，不一致则退出码 1
 *   node scripts\readme_sync_check.js --fix    # 自动重写 README 的事实快照块后再检查
 *   node scripts\readme_sync_check.js --json   # 机器可读输出
 *
 * 本脚本只读源码、只写 README 的快照块，不碰其他文件。
 */

const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const ROOT = path.resolve(__dirname, "..");
const README = path.join(ROOT, "README.md");
const BEGIN =
  "<!-- readme-sync:begin (由 scripts/readme_sync_check.js 生成，勿手改) -->";
const END = "<!-- readme-sync:end -->";

const argv = process.argv.slice(2);
const FIX = argv.includes("--fix");
const AS_JSON = argv.includes("--json");

/* ---------- 工具 ---------- */

function read(p) {
  return fs.readFileSync(p, "utf8").replace(/^\uFEFF/, "");
}

function listFiles(dir, re) {
  const out = [];
  let entries;
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return out;
  }
  for (const e of entries) {
    if (e.isFile() && re.test(e.name)) out.push(path.join(dir, e.name));
  }
  return out.sort();
}

function uniq(a) {
  return [...new Set(a)];
}

/* ---------- 源码事实扫描 ---------- */

function scanRules() {
  const p = path.join(ROOT, "rules", "rules.json");
  let doc;
  try {
    doc = JSON.parse(read(p));
  } catch (e) {
    throw new Error(
      "rules.json parse failed: " + (e && e.message ? e.message : e),
    );
  }
  const rules = Array.isArray(doc) ? doc : doc.rules;
  const ids = rules.map((r) => r.id).filter(Boolean);
  const counts = new Map();
  for (const id of ids) counts.set(id, (counts.get(id) || 0) + 1);
  const duplicates = [...counts.entries()]
    .filter(([, n]) => n > 1)
    .map(([id]) => id)
    .sort();

  const nums = ids
    .map((id) => /^EDR-(\d+)$/.exec(id))
    .filter(Boolean)
    .map((m) => Number(m[1]));
  /* SF-* SilverFox rules are first-class rule IDs (rule_lint accepts
   * ^(?:EDR|SF)-\d{3}$); only genuinely malformed IDs are flagged here.
   * EDR-003-KILL / EDR-314B are documented historical compatibility IDs
   * (E30-13 rule hygiene follow-up), not drift. */
  const malformed = ids
    .filter((id) => !/^(?:EDR|SF)-\d+$/.test(id))
    .filter((id) => !["EDR-003-KILL", "EDR-314B"].includes(id))
    .sort();

  const tactics = new Map();
  const techniques = new Set();
  const severities = new Map();
  const actions = new Map();
  for (const r of rules) {
    for (const t of r.mitre_tactic || [])
      tactics.set(t, (tactics.get(t) || 0) + 1);
    for (const t of r.mitre_attack || []) techniques.add(t);
    severities.set(r.severity, (severities.get(r.severity) || 0) + 1);
    actions.set(r.action || "log", (actions.get(r.action || "log") || 0) + 1);
  }

  return {
    objects: rules.length,
    uniqueIds: new Set(ids).size,
    duplicates,
    malformed,
    minId: "EDR-" + String(Math.min(...nums)).padStart(3, "0"),
    maxId: "EDR-" + String(Math.max(...nums)).padStart(3, "0"),
    techniques: techniques.size,
    tactics: [...tactics.entries()].sort((a, b) => b[1] - a[1]),
    severities: [...severities.entries()].sort((a, b) => b[1] - a[1]),
    actions: [...actions.entries()].sort((a, b) => b[1] - a[1]),
  };
}

function scanSources() {
  const user = path.join(ROOT, "user");
  const collectors = listFiles(user, /^collector_.*\.cpp$/).map((f) =>
    path.basename(f),
  );
  const detectors = listFiles(user, /_detector\.cpp$/).map((f) =>
    path.basename(f),
  );
  const parsers = listFiles(user, /_parser\.cpp$/).map((f) => path.basename(f));
  const tests = listFiles(path.join(ROOT, "tests"), /_tests\.cpp$/).map((f) =>
    path.basename(f),
  );
  return { collectors, detectors, parsers, tests };
}

/* main.cpp 里 `arg == "--x"` 形式的命令行参数 */
function scanCliFlags() {
  const src = read(path.join(ROOT, "user", "main.cpp"));
  const flags = uniq(
    [...src.matchAll(/arg\s*==\s*"(--?[a-z0-9=|.-]+)"/g)].map((m) => m[1]),
  );
  return flags.sort();
}

/* native_tests.cpp 的分组参数 */
function scanTestGroups() {
  const src = read(path.join(ROOT, "tests", "native_tests.cpp"));
  const flags = uniq(
    [...src.matchAll(/argv\[1\],\s*"(--[a-z-]+)"/g)].map((m) => m[1]),
  );
  return flags.sort();
}

/* CMake 缓存选项 */
function scanCmakeOptions() {
  const src = read(path.join(ROOT, "CMakeLists.txt"));
  const opts = uniq([
    ...[...src.matchAll(/^\s*option\s*\(\s*([A-Z0-9_]+)/gm)].map((m) => m[1]),
    ...[
      ...src.matchAll(
        /^\s*set\s*\(\s*([A-Z0-9_]+)[^)]*CACHE\s+(?:STRING|BOOL)/gm,
      ),
    ].map((m) => m[1]),
  ]);
  return opts.filter((o) => o !== "CMAKE_BUILD_TYPE").sort();
}

/* ctest 注册的测试目标 */
function scanCtestTargets() {
  const src = read(path.join(ROOT, "CMakeLists.txt"));
  return uniq(
    [...src.matchAll(/add_test\s*\(\s*NAME\s+([A-Za-z0-9_]+)/g)].map(
      (m) => m[1],
    ),
  ).sort();
}

/* 配置文件顶层键 + 嵌套段名 */
function scanConfigKeys() {
  let cfg;
  try {
    cfg = JSON.parse(read(path.join(ROOT, "config", "edr.config.json")));
  } catch (e) {
    throw new Error(
      "edr.config.json parse failed: " + (e && e.message ? e.message : e),
    );
  }
  const sections = [];
  const flat = [];
  for (const [k, v] of Object.entries(cfg)) {
    if (v && typeof v === "object" && !Array.isArray(v)) sections.push(k);
    else flat.push(k);
  }
  return {
    sections: sections.sort(),
    flat: flat.sort(),
    total: Object.keys(cfg).length,
  };
}

/* console 的 HTTP 路由与鉴权角色 */
function scanConsoleRoutes() {
  const src = read(path.join(ROOT, "console", "server.js"));
  const routes = [
    ...src.matchAll(
      /app\.(get|post|put|delete|patch)\(\s*'([^']+)'(?:\s*,\s*auth\('(\w+)'\))?/g,
    ),
  ].map((m) => ({
    method: m[1].toUpperCase(),
    route: m[2],
    role: m[3] || "public",
  }));
  const deployment = read(path.join(ROOT, "console", "deployment_security.js"));
  const envVars = uniq(
    [...(src + "\n" + deployment).matchAll(/\b(?:process\.env|env)\.(EDR_[A-Z0-9_]+|PORT)/g)].map((m) => m[1]),
  ).sort();
  return { routes, envVars };
}

/* 驱动源与变体 */
function scanDriver() {
  const files = listFiles(path.join(ROOT, "driver"), /\.c$/).map((f) =>
    path.basename(f),
  );
  const cmake = read(path.join(ROOT, "CMakeLists.txt"));
  const choices = cmake.match(/set_property\(\s*CACHE\s+EDR_DRIVER_FEATURES\s+PROPERTY\s+STRINGS\s+([^)]*)\)/i);
  if (!choices) throw new Error("CMake does not declare EDR_DRIVER_FEATURES choices");
  const variants = uniq(choices[1].trim().toLowerCase().split(/\s+/)).sort();
  return { files, variants };
}

/* Agent adapter parity is verified by the Python checker using tomllib. */
function scanAgents() {
  const checker = path.join(ROOT, "scripts", "agent_config_check.py");
  const attempts = process.platform === "win32"
    ? [["py", ["-3.12"]], ["py", ["-3.14"]]]
    : [["python3", []], ["python", []]];
  const errors = [];
  for (const [command, prefix] of attempts) {
    if (process.platform !== "win32") {
      const version = spawnSync(command, ["--version"], { encoding: "utf8" });
      const match = /Python (\d+)\.(\d+)/.exec((version.stdout || "") + (version.stderr || ""));
      if (version.error || version.status !== 0 || !match || Number(match[1]) < 3 || (Number(match[1]) === 3 && Number(match[2]) < 12)) {
        errors.push(`${command} is unavailable or older than Python 3.12`);
        continue;
      }
    }
    const run = spawnSync(command, [...prefix, checker, "--json"], { cwd: ROOT, encoding: "utf8" });
    if (run.error) {
      errors.push(`${command}: ${run.error.message}`);
      continue;
    }
    let result;
    try { result = JSON.parse(run.stdout); }
    catch { errors.push(`${command}: checker produced invalid JSON (${(run.stderr || run.stdout).trim()})`); continue; }
    if (run.status !== 0) errors.push(`${command}: agent configuration contains issues`);
    return result;
  }
  throw new Error(`Agent configuration check requires Python 3.12+ with tomllib: ${errors.join("; ")}`);
}

/* README 与源码的新旧关系 */
function scanStaleness() {
  const tracked = [
    ...listFiles(path.join(ROOT, "user"), /\.(cpp|h)$/),
    ...listFiles(path.join(ROOT, "driver"), /\.(c|h|inf|bat)$/),
    ...listFiles(path.join(ROOT, "common"), /\.h$/),
    ...listFiles(path.join(ROOT, "tests"), /\.(cpp|h)$/),
    ...listFiles(path.join(ROOT, "rules"), /\.json$/),
    ...listFiles(path.join(ROOT, "config"), /\.json$/),
    path.join(ROOT, "CMakeLists.txt"),
    path.join(ROOT, "console", "server.js"),
  ];
  let newest = { file: null, mtime: 0 };
  for (const f of tracked) {
    let st;
    try {
      st = fs.statSync(f);
    } catch {
      continue;
    }
    if (st.mtimeMs > newest.mtime)
      newest = { file: path.relative(ROOT, f), mtime: st.mtimeMs };
  }
  const readmeMtime = fs.statSync(README).mtimeMs;
  return {
    newestSource: newest.file,
    newestSourceMtime: new Date(newest.mtime).toISOString(),
    readmeMtime: new Date(readmeMtime).toISOString(),
    readmeIsOlder: readmeMtime + 1000 < newest.mtime,
  };
}

/* ---------- 快照块渲染 ---------- */

function renderSnapshot(f) {
  const today = new Date();
  const stamp = `${today.getFullYear()}-${String(today.getMonth() + 1).padStart(2, "0")}-${String(
    today.getDate(),
  ).padStart(2, "0")}`;
  const lines = [];
  lines.push(BEGIN);
  lines.push("");
  lines.push("### 事实快照");
  lines.push("");
  lines.push(
    `最后核对：${stamp}（由 \`node scripts\\readme_sync_check.js --fix\` 生成）`,
  );
  lines.push("");
  lines.push("| 项目 | 实际值 |");
  lines.push("| ---- | ------ |");
  lines.push(
    `| 检测规则条数 | ${f.rules.objects}（唯一 ID ${f.rules.uniqueIds} 个） |`,
  );
  lines.push(`| 规则 ID 区间 | ${f.rules.minId} ~ ${f.rules.maxId} |`);
  lines.push(`| 覆盖 ATT&CK 技术 | ${f.rules.techniques} 个 |`);
  lines.push(`| 覆盖 ATT&CK 战术 | ${f.rules.tactics.length} 个 |`);
  lines.push(
    `| 采集器实现文件 | ${f.sources.collectors.length} 个（\`user/collector_*.cpp\`） |`,
  );
  lines.push(
    `| 检测器实现文件 | ${f.sources.detectors.length} 个（\`user/*_detector.cpp\`） |`,
  );
  lines.push(
    `| 日志/遥测解析器 | ${f.sources.parsers.length} 个（\`user/*_parser.cpp\`） |`,
  );
  lines.push(
    `| 单元测试套件文件 | ${f.sources.tests.length} 个（\`tests/*_tests.cpp\`） |`,
  );
  lines.push(
    `| CTest 注册目标 | ${f.ctest.length} 个：${f.ctest.map((t) => "`" + t + "`").join("、")} |`,
  );
  lines.push(
    `| 配置顶层键 | ${f.config.total} 个（其中嵌套配置段 ${f.config.sections.length} 个） |`,
  );
  lines.push(`| 控制台 HTTP 路由 | ${f.console.routes.length} 条 |`);
  lines.push(
    `| 驱动源文件 | ${f.driver.files.length} 个，变体 ${f.driver.variants.join(" / ")} |`,
  );
  lines.push(
    `| Agent 配置 | Cursor ${f.agents.cursorCount} 个 / Codex ${f.agents.codexCount} 个；缺失镜像 ${f.agents.missingInCodex.length + f.agents.missingInCursor.length}，元数据差异 ${f.agents.metadataDrift.length}，模型/effort 问题 ${f.agents.modelEffortIssues.length}，解析错误 ${f.agents.parseErrors.length} |`,
  );
  lines.push(
    `| 代理命令行参数 | ${f.cli.map((x) => "`" + x + "`").join("、")} |`,
  );
  lines.push(
    `| 测试分组参数 | ${f.testGroups.map((x) => "`" + x + "`").join("、")} |`,
  );
  lines.push(
    `| CMake 选项 | ${f.cmake.map((x) => "`" + x + "`").join("、")} |`,
  );
  if (f.rules.duplicates.length) {
    lines.push(
      `| ⚠ 重复规则 ID | ${f.rules.duplicates.map((x) => "`" + x + "`").join("、")} |`,
    );
  }
  lines.push("");
  lines.push(
    "规则严重级分布：" +
      f.rules.severities.map(([k, v]) => `${k} ${v}`).join(" / "),
  );
  lines.push("");
  lines.push(
    "规则动作分布：" + f.rules.actions.map(([k, v]) => `${k} ${v}`).join(" / "),
  );
  lines.push("");
  lines.push(
    "战术分布：" + f.rules.tactics.map(([k, v]) => `${k} ${v}`).join("、"),
  );
  lines.push("");

  lines.push("<details>");
  lines.push(
    `<summary>配置段完整索引（${f.config.sections.length} 个嵌套段 + ${f.config.flat.length} 个标量键）</summary>`,
  );
  lines.push("");
  lines.push(
    '嵌套配置段（`"段名": { ... }`，检测器段通常含 `enable` / `min_score` / `dedup_window_seconds` / `state_capacity`）：',
  );
  lines.push("");
  lines.push(f.config.sections.map((s) => "`" + s + "`").join("、"));
  lines.push("");
  lines.push("顶层标量 / 数组键：");
  lines.push("");
  lines.push(f.config.flat.map((s) => "`" + s + "`").join("、"));
  lines.push("");
  lines.push("</details>");
  lines.push("");

  lines.push("<details>");
  lines.push(
    `<summary>控制台 HTTP 路由清单（${f.console.routes.length} 条，按鉴权角色分组）</summary>`,
  );
  lines.push("");
  lines.push("| 角色 | 方法 | 路由 |");
  lines.push("| ---- | ---- | ---- |");
  const roleOrder = { public: 0, ingest: 1, read: 2, admin: 3 };
  const sortedRoutes = [...f.console.routes].sort(
    (a, b) =>
      (roleOrder[a.role] ?? 9) - (roleOrder[b.role] ?? 9) ||
      a.route.localeCompare(b.route),
  );
  for (const r of sortedRoutes) {
    lines.push(`| ${r.role} | ${r.method} | \`${r.route}\` |`);
  }
  lines.push("");
  lines.push(
    "鉴权环境变量：" + f.console.envVars.map((e) => "`" + e + "`").join("、"),
  );
  lines.push("");
  lines.push("</details>");
  lines.push("");

  lines.push("<details>");
  lines.push(`<summary>驱动源文件（${f.driver.files.length} 个）</summary>`);
  lines.push("");
  lines.push(f.driver.files.map((s) => "`" + s + "`").join("、"));
  lines.push("");
  lines.push("</details>");
  lines.push("");
  lines.push(END);
  return lines.join("\n");
}

/* ---------- 检查 ---------- */

function main() {
  const facts = {
    rules: scanRules(),
    sources: scanSources(),
    cli: scanCliFlags(),
    testGroups: scanTestGroups(),
    cmake: scanCmakeOptions(),
    ctest: scanCtestTargets(),
    config: scanConfigKeys(),
    console: scanConsoleRoutes(),
    driver: scanDriver(),
    agents: scanAgents(),
    staleness: scanStaleness(),
  };

  let readme = read(README);
  const snapshot = renderSnapshot(facts);

  /* 快照块同步 */
  const hasBlock = readme.includes(BEGIN) && readme.includes(END);
  const blockRe = new RegExp(
    BEGIN.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") +
      "[\\s\\S]*?" +
      END.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"),
  );
  const currentBlock = hasBlock ? blockRe.exec(readme)[0] : null;
  /* 比较时忽略"最后核对"日期行，避免每天都判不一致 */
  const strip = (s) => s.replace(/\r/g, "").replace(/^最后核对：.*$/m, "").trim();
  const blockStale = !hasBlock || strip(currentBlock) !== strip(snapshot);

  if (FIX) {
    if (hasBlock) {
      readme = readme.replace(blockRe, snapshot);
    } else {
      /* 插到"许可证"节之前，没有则追加到末尾 */
      const anchor = readme.indexOf("\n## 许可证");
      readme =
        anchor >= 0
          ? readme.slice(0, anchor) +
            "\n" +
            snapshot +
            "\n" +
            readme.slice(anchor)
          : readme.trimEnd() + "\n\n" + snapshot + "\n";
    }
    fs.writeFileSync(README, readme, "utf8");
  }

  const problems = [];
  const warnings = [];

  for (const key of ["missingInCodex", "missingInCursor", "modelEffortIssues", "metadataDrift", "parseErrors"]) {
    if (facts.agents[key].length) {
      problems.push(`Agent 配置 ${key} 存在 ${facts.agents[key].length} 项；运行 'py -3.12 scripts/agent_config_check.py --json' 查看详情。`);
    }
  }

  if (blockStale && !FIX) {
    problems.push(
      hasBlock
        ? "README 的事实快照块与源码不一致，跑 `node scripts\\readme_sync_check.js --fix` 重生成。"
        : "README 缺少事实快照块，跑 `node scripts\\readme_sync_check.js --fix` 生成。",
    );
  }

  const body = FIX ? read(README) : readme;

  /* 命令行参数必须在 README 出现 */
  for (const flag of facts.cli) {
    if (flag === "-h") continue;
    const needle = flag.split("=")[0];
    if (!body.includes(needle)) {
      problems.push(
        `README 未记录代理命令行参数 \`${flag}\`（见 user/main.cpp）。`,
      );
    }
  }

  /* 测试分组参数必须在 README 出现 */
  for (const flag of facts.testGroups) {
    if (!body.includes(flag)) {
      problems.push(
        `README 未记录测试分组参数 \`${flag}\`（见 tests/native_tests.cpp）。`,
      );
    }
  }

  /* CMake 选项必须在 README 出现 */
  for (const opt of facts.cmake) {
    if (!body.includes(opt)) {
      problems.push(`README 未记录 CMake 选项 \`${opt}\`。`);
    }
  }

  /* CTest 目标必须在 README 出现（快照块已含，这里兜底提示正文） */
  for (const t of facts.ctest) {
    if (!body.includes(t)) {
      warnings.push(`README 正文未提到 CTest 目标 \`${t}\`。`);
    }
  }

  /* 配置段必须在 README 配置说明中出现 */
  for (const sec of facts.config.sections) {
    if (!body.includes(sec)) {
      problems.push(
        `README 配置说明缺少配置段 \`${sec}\`（见 config/edr.config.json）。`,
      );
    }
  }

  /* 控制台鉴权环境变量 */
  for (const env of facts.console.envVars.filter((e) => /API_KEY/.test(e))) {
    if (!body.includes(env)) {
      problems.push(`README 未记录控制台环境变量 \`${env}\`。`);
    }
  }

  /*
   * 正文里的数量声明必须与实际相符。
   * 写成 "N+" 的模糊声明只要不超过实际就放过；写成确切的 "N 个" 则要求相等（否则新增实现后旧数字会悄无声息变陈）。
   */
  function checkCount(label, re, actual) {
    for (const m of body.matchAll(re)) {
      const claimed = Number(m[1]);
      const fuzzy = m[0].includes("+");
      if (fuzzy ? claimed > actual : claimed !== actual) {
        problems.push(
          "README 声明的" +
            label +
            "数量 " +
            m[0].trim() +
            " 与实际 " +
            actual +
            " 不符。",
        );
      }
    }
  }

  const re = (pat) => new RegExp(pat, "g");
  checkCount("Cursor 子代理", re("Cursor\\s+(\\d+)\\s*个"), facts.agents.cursorCount);
  checkCount("Codex 子代理", re("Codex\\s+(\\d+)\\s*个"), facts.agents.codexCount);
  checkCount(
    "采集器",
    re("(\\d+)\\s*\\+?\\s*个?采集器"),
    facts.sources.collectors.length,
  );
  checkCount(
    "检测器",
    re("(\\d+)\\s*个\\s*检测器"),
    facts.sources.detectors.length,
  );
  checkCount(
    "解析器",
    re("(\\d+)\\s*\\+?\\s*个?日志\\s*/\\s*遥测解析器"),
    facts.sources.parsers.length,
  );
  checkCount(
    "测试套件",
    re("(\\d+)\\s*\\+?\\s*个\\s*\\*_tests\\.cpp"),
    facts.sources.tests.length,
  );
  checkCount(
    "顶层配置键",
    re("(\\d+)\\s*\\+?\\s*个顶层键"),
    facts.config.total,
  );
  checkCount(
    "配置段",
    re("(\\d+)\\s*\\+?\\s*个配置段"),
    facts.config.sections.length,
  );
  checkCount(
    "控制台路由",
    re("(\\d+)\\s*\\+?\\s*条\\s*HTTP\\s*路由"),
    facts.console.routes.length,
  );
  checkCount(
    "CTest 目标",
    re("CTest\\s*注册的\\s*(\\d+)\\s*个目标"),
    facts.ctest.length,
  );
  checkCount(
    "驱动源文件",
    re("(\\d+)\\s*\\+?\\s*个\\s*\\.c\\s*源文件"),
    facts.driver.files.length,
  );

  /* 规则条数 / ID 区间：正文若写了别的数字要提示 */
  const ruleCountMentions = uniq(
    [...body.matchAll(/(\d{2,4})\s*条(?:规则|，EDR)/g)].map((m) =>
      Number(m[1]),
    ),
  ).filter((n) => n !== facts.rules.objects && n !== facts.rules.uniqueIds);
  if (ruleCountMentions.length) {
    problems.push(
      `README 中的规则条数 ${ruleCountMentions.join("/")} 与实际 ${facts.rules.objects} 条不符。`,
    );
  }
  if (!body.includes(facts.rules.maxId)) {
    problems.push(`README 未反映当前最大规则 ID ${facts.rules.maxId}。`);
  }

  /* 源码本身的问题（不是 README 的错，但必须暴露） */
  if (facts.rules.duplicates.length) {
    warnings.push(
      `rules.json 存在重复规则 ID：${facts.rules.duplicates.join("、")}（规则引擎不去重，后者会被当作独立规则重复告警）。`,
    );
  }
  if (facts.rules.malformed.length) {
    warnings.push(
      `rules.json 存在不符合 EDR-XXX 编号的 ID：${facts.rules.malformed.join("、")}。`,
    );
  }

  /* 新旧关系 */
  if (facts.staleness.readmeIsOlder && !FIX) {
    problems.push(
      `README.md（${facts.staleness.readmeMtime}）比最新源码 ${facts.staleness.newestSource}（${facts.staleness.newestSourceMtime}）更旧，请按 AGENTS.md 规则 1 更新后再收尾。`,
    );
  }

  if (AS_JSON) {
    console.log(
      JSON.stringify(
        { facts, problems, warnings, ok: problems.length === 0 },
        null,
        2,
      ),
    );
  } else {
    if (FIX) console.log("已重写 README 事实快照块。");
    console.log("--- 源码事实 ---");
    console.log(
      `规则：${facts.rules.objects} 条 / 唯一 ID ${facts.rules.uniqueIds} 个 / ${facts.rules.minId}~${facts.rules.maxId} / ${facts.rules.techniques} 个技术`,
    );
    console.log(
      `实现：采集器 ${facts.sources.collectors.length}、检测器 ${facts.sources.detectors.length}、解析器 ${facts.sources.parsers.length}、测试套件 ${facts.sources.tests.length}`,
    );
    console.log(
      `配置：${facts.config.total} 个顶层键（${facts.config.sections.length} 个配置段）`,
    );
    console.log(`控制台：${facts.console.routes.length} 条路由`);
    console.log(`Agents：Cursor ${facts.agents.cursorCount} / Codex ${facts.agents.codexCount}`);
    console.log("");
    if (warnings.length) {
      console.log("--- 警告（不阻塞） ---");
      for (const w of warnings) console.log("  ! " + w);
      console.log("");
    }
    if (problems.length) {
      console.log("--- README 不一致（必须修） ---");
      for (const p of problems) console.log("  x " + p);
      console.log("");
      console.log(
        `FAIL：${problems.length} 项待修。按 AGENTS.md 规则 1 更新 README.md 后重跑本脚本。`,
      );
    } else {
      console.log("PASS：README.md 与源码一致。");
    }
  }

  process.exit(problems.length ? 1 : 0);
}

try {
  main();
} catch (err) {
  console.error(
    "readme_sync_check 执行失败：" + (err && err.stack ? err.stack : err),
  );
  process.exit(2);
}
