# Windows x64 安装包

`edr.iss` 使用 Inno Setup 6.7.3 构建独立离线安装器。用户态代理和本地控制台默认选中；测试签名驱动默认关闭。要求 Windows 10 2004 / Windows 11 x64；驱动为 ALL 变体，实际加载必须在准备好的测试 VM 验证。

## 构建

先通过 `scripts\ci_windows.ps1` 取得 Release 构建清单，保留独立驱动构建目录中的原始 SYS。用 `scripts\sign_driver.ps1` 指定 SignTool、两个构建目录、构建清单、当前用户证书存储里的受信测试签名指纹和新输出目录。打包接收签名副本、公开 CER 与 `driver-signing.json`，重新验证签名前后摘要、证书和构建来源。安装器当前未做发布代码签名。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File packaging\windows\build_installer.ps1 `
  -BuildDir build-release `
  -DriverBuildDir build-release-driver `
  -BuildManifest build-release\acceptance-EXAMPLE\build-manifest.json `
  -Version 1.3.2026.1020 `
  -OutputDir dist\1.3.2026.1020 `
  -IsccPath C:\Tools\InnoSetup\ISCC.exe `
  -DriverPath C:\Build\signed\edrdrv.sys `
  -DriverCertificate C:\Build\signed\edr-test-signing.cer `
  -DriverSigningReceipt C:\Build\signed\driver-signing.json `
  -NodeLicense C:\Tools\node-LICENSE.txt `
  -CrtDirectory 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Redist\MSVC\14.44.35112\x64\Microsoft.VC143.CRT' `
  -BuildVerificationInstaller
```

需要 x64 Node.js/npm、Inno 编译器、VC143 可再发行 CRT 目录及对应 Node 版本的 LICENSE。npm 根据 lockfile 执行 `ci --omit=dev --ignore-scripts`；目标机不需要安装 Node/npm/Visual Studio。未注册的 Visual Studio 环境须显式传 `CrtDirectory`。

`dist/` 输出安装 EXE、SHA-256、公开驱动证书、载荷 manifest 和中文说明。每个载荷文件记录 SHA-256；配置模板清除原有凭据，三角色密钥在目标机首次安装时生成。临时目录和验证安装器位于 `.omo/installer-20261018/`，不随正式包发布。

## 生命周期与权限

- 正常安装限于受保护的 Program Files，数据在 `%ProgramData%\EDRAgent`，只授予 SYSTEM/Administrators。拒绝 UNC、重解析路径、外来数据目录及不属于本安装的同名服务/任务。
- 复用代理 `--install-service/--uninstall-service` 注册 `edr` 自动启动服务，并以独立 `edr_guard.exe --install-service/--uninstall-service` 注册 `EDR-Guard` 服务监控 `edr`；控制台通过 SYSTEM 启动任务运行。每次修复/升级都调用 `edr_guard.exe --configure-recovery` 幂等配置并核验两个服务的 SCM recovery actions；guard 在目标此前运行后异常停止时才参与限频恢复。勾选驱动时，`edrdrv` 独立设为 `system` 启动；`edr` 不依赖它，升级时移除此旧依赖并保留其他服务/组依赖，避免驱动启动失败阻断用户态检测；升级事务失败时恢复既有驱动启动类型与依赖。代码和依赖位于 Program Files，任务参数绑定该安装的 launcher 与数据目录。
- 控制台 launcher 调用现有 `createRuntime`，指定数据目录、`127.0.0.1:8080` 和随机 ingest/read/admin 密钥。agent 原始告警与 console 导入告警分开；native incident 与 console 读取同一个 `console/incidents.jsonl`。
- 修复保留用户配置和密钥；添加组件只迁移必要设置。已有组件须保留选中，不隐式卸载。需要删除时使用卸载入口。
- 安装启动检查控制台带密钥的 HTTP 访问、代理服务和 guard 服务状态；先确认代理运行，再启动 guard。升级/卸载先停止 guard，再停止其监控的代理，避免服务恢复与维护操作竞争。系统集成失败返回非零，显示错误，保留文件用于修复/卸载；只尝试撤销本次新建的系统对象。
- 驱动要求 Authenticode 有效、签名 thumbprint 与构建期值一致，运行中的 Code Integrity 报告 test-signing。没有自动导入证书、修改启动安全或重启；内核仍执行其后续校验。
- 卸载先停止本安装消费者；驱动忙时拒绝继续。程序文件移除，配置/密钥/账本保留。卸载不修改证书信任或启动设置。

## 验证

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tests\installer_package_tests.ps1 -PayloadDir <构建输出的payload目录>
node tests\installer_smoke_test.js '<验证安装后的目录>'
```

`BuildVerificationInstaller` 以同一脚本/载荷编译 `StagingTest` 版本：当前用户安装，数据目录 `{app}\TestData`，强制 `StageOnly` 跳过 SCM、SYSTEM 任务和驱动注册。用它实测文件安装、修复、卸载与数据保留；smoke 核对文件 hash、打包 Node 启动、鉴权/规则读取、真实代理 selftest 和控制台优雅退出。

安装版 launcher 接受 `<绝对状态目录> [port]`，省略端口时仍为 `8080`；显式 `0` 让系统分配端口，仅绑定 `127.0.0.1`。验证脚本通过子进程 IPC 取得实际监听端口后执行 HTTP 检查，并验证非法端口立即失败，因此无需占用正式实例或其他程序的 8080。常规安装的服务/任务参数不传端口，保持默认配置。

上述证据不替代管理员安装、SYSTEM 启动或驱动加载验收；权限 CTest skip 单列。构建者的本地日志写入 `.omo/installer-20261018/`，不随源码分发；本版验收摘要见 [Release 说明](../../docs/RELEASE_1.3.2026.1020.md) 和 Release 中的验证清单。

接口依据：[Inno 组件](https://jrsoftware.org/ishelp/topic_componentssection.htm)、[生命周期与退出码](https://jrsoftware.org/ishelp/topic_scriptevents.htm)、[x64 驱动架构限制](https://jrsoftware.org/ishelp/topic_setup_architecturesallowed.htm)。
