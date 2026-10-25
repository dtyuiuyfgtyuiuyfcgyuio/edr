# Windows x64 安装包交付（2026-10-18）

本轮按用户选择生成代理、本地 Web 控制台、离线运行依赖与可选内核驱动的一体安装包；保留原有 dirty checkout，未提交或推送。

## 产物

- `dist/EDR-Setup-1.0.2026.1018-x64.exe`：33,893,580 字节，约 32.3 MiB。
- SHA-256：`32f5c4fcccb0e84a3f4b665f7fbff6248811100252b932f867594617ec1fdeb7`。
- 同目录提供 `.exe.sha256`、`EDR-INSTALL.txt`、`EDR-payload-manifest.json` 和公开证书 `EDR-driver-test-signing.cer`。
- 默认组件为 agent、console；驱动默认不选中。目标机不需要另装 Node/npm 或 Visual Studio。

可复用构建与生命周期脚本见 [packaging/windows/README.md](../packaging/windows/README.md)，操作步骤见 [中文安装说明](../packaging/windows/INSTALL.txt)。正常安装要求 Windows 10 2004 / Windows 11 x64 和管理员权限。

## 实现与依赖

代理沿用 `build-edr-expansion-20261011` 的 Release MSVC 14.44/Ninja/SDK 22621 构建，`EDR_IMONITOR=OFF`。驱动从当前源码在独立 `build-edr-installer-driver-20261018` 中用 WDK 26100 编译 ALL 变体；没有改动驱动源码。通过现有本地测试证书签署复制出的驱动，未修改主机证书信任、启动安全或加载驱动。

安装器由 Inno Setup 6.7.3 编译，使用签名验证为 Pyrsys B.V. 的便携编译器。打包 Node.js v24.18.0 x64、其 LICENSE、VC143 应用本地 CRT 和 lockfile 固定的 69 个生产 npm 包。DLL 依赖检查分别保存在 `agent-dependencies.log`、`node-dependencies.log`。

控制台只监听 `127.0.0.1:8080`。安装时生成独立随机 ingest/read/admin 密钥，正常数据目录仅授权 SYSTEM 与管理员；配置模板清除原有凭据和外部 webhook 地址，真实响应默认关闭。修复保留用户配置与密钥；卸载保留数据。驱动添加失败的回归测试覆盖既有服务依赖和组依赖恢复，也覆盖原本没有依赖的恢复。

## 已执行验证

日志根目录为 `.omo/installer-20261018/`。

| 验证 | 结果与证据 |
| --- | --- |
| 当前代理增量构建 | 退出 0；`build-agent.log`，重新编译 DNS 检测器、main 及相关测试并链接 |
| 独立驱动 ALL 构建与签名 | 均退出 0；`configure-driver.log`、`build-driver.log`、`sign-driver.log` |
| 正式安装器与文件验证安装器编译 | 退出 0；`package-build-final.log`、`build-result.json` |
| 安装逻辑回归 | 通过；`installer-unit-packaged.log`，包括安全默认值、配置迁移、密钥保留、外来目录/服务拒绝、路径与驱动拒绝、故障事务依赖回滚 |
| 默认组件 | `default-selection.ini` 实测为 `Components=agent,console`，驱动文件未安装 |
| 打包载荷运行 | `installed-payload-final-test.log`：核对 676 个默认载荷文件 SHA-256，打包 Node 启动成功，未认证请求 401，认证与规则目录读取成功，真实代理自测产生 13 条告警，控制台优雅退出成功 |
| 文件安装、同路径修复、卸载 | `lifecycle-result.json`、`lifecycle-install.log`、`lifecycle-repair.log`、`lifecycle-uninstall.log`：全部退出 0；程序移除，原配置/密钥哈希与历史保留样例保持不变 |
| CTest | `ctest.log`：57 项，56 通过、1 权限跳过、0 失败；跳过项 `edr_quarantine_restore_native_tests` |
| 控制台测试 | `console-full.log`：182/182 通过，无跳过 |
| README 同步 | `readme-gate.log`：实际运行普通同步检查并通过；非标准历史规则 ID 警告保留 |
| 编译依赖与源码稳定性 | `main-dependencies.log`：Ninja 主程序对象依赖有效并包含当前公共协议、配置与 DNS 检测头；`source-before.json` / `source-after.json`：验收末段 1,035 个源文件哈希一致 |
| 空白检查 | `whitespace-tracked.log`、`whitespace-added.log`：已有 tracked diff 与本轮 10 个新增文件均通过 |

安装逻辑中针对失败回滚先记录失败的 `dependency-rollback-red.log`，修正后 `dependency-rollback-green.log` 通过。最终审查未发现新增 Critical/Important 问题。

## 验收边界

本机以同一载荷和脚本编译的 `StagingTest` 安装器实测文件生命周期，强制 `StageOnly`，不注册 SCM 服务、SYSTEM 任务或驱动。其 AppId 与正式包不同，未随正式包发布。**管理员安装、SYSTEM 开机启动、真实驱动加载及 Driver Verifier 尚未实测**，文件验收不替代这些验收。

安装 EXE 尚未做发布代码签名。驱动仅有测试签名，签名证书 thumbprint 为 `2907FA496FF566017D5908D653DCB24E31FFD072`；只能在事先准备好证书信任和测试签名的测试虚拟机选择安装，仍受 Windows 代码完整性策略校验。包内没有 PFX、私钥或目标机运行密钥。安装器不会自动导入证书、修改 Secure Boot 或开启测试签名。
