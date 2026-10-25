# 未完成任务收尾验收

验收日期：2026-10-24。恢复上次中断的 EDR 交付收尾，保留当前脏工作区及其他已完成的功能增量。证据目录为 `build-edr-auth-network-20261022/completion-20261024/`；10 月 23 日的功能交付快照仍保留在[原交付记录](EDR_AUTH_NETWORK_2026-10-23.md)。

## 已闭环工作

- [x] 完成测试证书库接入。已有 `package.json`/lockfile 将开发依赖锁定为 `selfsigned@5.5.0`，本轮将 `selfsigned_cert_gen.js` 的手写 DER/ASN.1 实现替换为该库，保留异步 `{cert, key}` 接口。HTTPS 测试在回调内等待生成，使用新 RSA-2048/SHA-256 身份、localhost/127.0.0.1 SAN 和约一天有效期，临时 PEM 在结束后清理。
- [x] 复验已落地的 VM 登录修复。可打印 ASCII 密码以一个原样参数交给 `keyboardputstring`；不支持字符在发送 Ctrl+Alt+Del 前拒绝。失败终止流程，诊断不回显密码或子进程输出。导入脚本不产生进程调用。
- [x] 复验已落地的 VM 探针修复。两个脚本都向来宾查询实际 `%TEMP%`，拒绝缺失、重复、相对路径或未展开变量；写入和复制使用同一目录。查询、写入或复制失败时停止，不读取旧的主机探针文件。
- [x] 执行当前 Release 构建、完整 CTest、生产规则产品矩阵、控制台及 MCP 回归，并完成独立代码复核、README 同步和源码变更边界核对。

历史 `continuation-20261024/console-result.json` 记录过 205 通过、1 失败的证书错误。本轮改动前，当前文件的五项 TLS/证书测试已全部通过（`tls-before.log`），因此本轮交付的是完成成熟库接入和续验，不将历史错误描述为本轮仍可复现的问题。VM 实现及两份 Python 回归测试在进入本轮前已存在，本轮核对并验证，没有重写。

## 实际验证

所有命令从仓库根执行，控制台测试通过 npm 的 `--prefix` 定位工作目录，不向 `node --test` 传入目录参数。日志由 `_rf_run.js` 记录子进程退出码；原生增量构建使用已有 MSVC 14.44/SDK 10.0.22621.0 的 Release 构建树。

| 检查 | 命令或场景 | 实际结果 | 本轮证据 |
| --- | --- | --- | --- |
| Release 增量构建 | `cmake --build build-edr-auth-network-20261022 --config Release --parallel 2` | 退出 0，Ninja 无需重编译 | `build.log` |
| 完整 CTest | `ctest --test-dir build-edr-auth-network-20261022 -C Release --output-on-failure` | 81 通过、1 权限跳过、0 失败 | `ctest.log` |
| 生产产品矩阵 | 现有 `product-matrix-20261024.cjs` | disabled/security/defender/both 四组通过 | `product.log`、`product-results.json` |
| 控制台全量 | `npm test --prefix console` | 213 通过、0 失败、0 跳过 | `console-tests.log` |
| TLS/证书专项 | `node --test console/selfsigned_cert_gen.test.js console/deployment_security_live.test.js` | 5 通过；签名、SAN、密钥匹配、新身份及真实 HTTPS 验证 | `tls-before.log`、`tls-after.log` |
| 只读 MCP | `npm test --prefix console/mcp` | 29 通过、0 失败 | `mcp-tests.log` |
| VM 登录/探针 | `py -3.12 tests/vm_login_tests.py`、`py -3.12 tests/vm_probe_tests.py` | 8 + 4 通过，进程与等待均模拟 | `vm-login-tests.log`、`vm-probe-tests.log` |
| 角色配置 | `scripts/agent_config_check.py`、`tests/agent_config_check_tests.py` | Cursor/Codex 各 38，差异为空；9 项回归通过 | `agent-config.log`、`agent-config-tests.log` |
| 依赖与语法 | `npm ls --prefix console --all`、HTML 检查、Python 编译及 PowerShell 解析 | 全部退出 0；未执行签名脚本 | `dependencies.log`、`html-check.log`、`python-syntax.log`、`script-syntax.log` |
| 文档与空白 | `node scripts/readme_sync_check.js`、`git diff --check` | 退出 0 | `readme.log`、`whitespace.log` |
| 代码复核与变更边界 | 独立只读复核，SHA-256 快照前后比较 | 无阻断发现；无计划外源码变化 | `review.md`、`source-stability.json` |

产品矩阵仍验证启用 Security 时 EDR-539 恰好两次、启用 Defender 时 EDR-540/541 各一次，关闭来源为零；原 EDR-001/004 记录继续存在，调用 PID 与提供方 PID 分离。当前源码事实由同步脚本重新扫描：534 条规则、36 个采集器、167 个检测器、10 个解析器、244 个测试源。这里的测试源数量不等于 CTest 注册数量。

## 验证边界

`edr_quarantine_restore_native_tests` 为权限跳过，不计入 81 项通过。没有操作真实虚拟机、安装服务/驱动、调整审计/Defender 策略、现场触发事件或执行真实响应；未提交、推送或发布版本。VM 脚本回归验证到进程调用边界，不证明真实 VirtualBox/来宾执行成功。现有默认关闭开关和 dry-run 门控保留。

README 门禁继续显示历史规则 ID 的非阻断提示；`npm ls` 显示 ws 的两个可选本地加速模块未安装；本机 Python 3.12 打印 `<prefix>` 定位提示但各命令退出 0。上述信息保留在日志中，不表述为零警告。
