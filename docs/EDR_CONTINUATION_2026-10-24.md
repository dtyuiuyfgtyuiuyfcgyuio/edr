# EDR 遗留收尾与当前工作区验收（2026-10-24）

## 范围

先核对会话交接、10/22 与 10/23 的实现计划、交付记录及源码哈希。Security 4662、Sysmon WMI、bookmark 分类、Security 4648 和 Defender 1125/1126 已完成，不重复实施。10/23 验收后的控制台与脚本有变动，历史控制台 203/203 不作为当前工作区的验收结果。本次只修复实际复现的测试及辅助脚本问题，并纠正 10/23 交付记录仍写“待填写”的状态矛盾。

实现和审查分配给 GPT-6 Luna，主代理负责依赖选择、交叉复核、共享文档及最终验收。中途额度中断后先检查已有文件再续接；未回退原工作区的其他改动。

## 修复与行为证据

### TLS 测试证书

初始完整控制台测试为 205 通过、1 失败：手写 DER 生成的证书被 OpenSSL 拒绝，错误为 `ERR_OSSL_ASN1_WRONG_TAG`。现由精确锁定的开发依赖 `@peculiar/x509@1.13.0` 负责 X.509 及扩展编码；密钥复用 Node WebCrypto RSA-2048 / SHA-256。`selfsigned_cert_gen.js` 保持异步接口，每次生成短期新身份，SAN 包含 localhost 和 127.0.0.1。生产部署不使用此测试身份。

回归覆盖签名与有效期、SAN 正反例、证书与私钥匹配、不同调用产生不同身份，以及真实环回 HTTPS 握手、可信 CA、错误凭据和未受信任证书的拒绝。Node 24 与 Node 18.20.8 的 TLS 专项均为 5/5；保留原 Node 18+ 契约，不通过降级证书验证来让测试通过。最终锁文件不含 selfsigned/node-forge；`npm ci`、`npm ls --all` 与审计结果分开保存。

### VM 登录密码

`vm_login.py` 删除自写扫描码字符表，复用 VBoxManage `keyboardputstring`，将密码作为单一参数原样传递。原代码对 `Ab9` 的小写转换已用原文件备份复现为失败回归。空值、控制字符和非 ASCII 在首次子进程调用前被拒绝；可打印 ASCII 大小写与标点保持不变。子进程非零、超时、启动失败和会话未激活均明确停止，输出不回显密码或子进程错误内容。导入模块不触发 VM 操作。

此键盘接口按 VirtualBox 的 en-US 扫描码映射工作；来宾布局和 Caps Lock 等实际键盘状态仍需现场验证。密码仅从 `EDR_VM_PASS` 读取，VM 名称沿用 `EDR_VM_NAME`。

### VM 探针路径与结果新鲜度

`vm_probe.py` 和 `vm_start_test.py` 不再固定 `C:\Users\vboxuser`，使用来宾 CMD 的 `set TEMP` 查询实际目录。`/d /v:off` 禁用 AutoRun 与延迟展开；带空格、`&` 的路径有本机真实 CMD 回归。写入采用前置重定向，避免把 `echo` 的尾空格写入标记文件。

保留异步 `guestcontrol start` 探针目的。每次生成 UUID 文件名和内容标记，在独立的主机临时目录回拷后严格核对本次标记；旧内容、空内容、路径查询错误、启动或拷回失败均报错，不读旧主机文件，也不自动重试。异步进程在既定观察时间内未产出文件时，探针会明确失败；启动成功不等于写入完成。

## 验收与日志

本次证据位于 `build-edr-auth-network-20261022/continuation-20261024/`，10/23 的原日志保持为历史证据。

| 检查 | 结果 | 本次证据 |
| --- | --- | --- |
| Release 增量构建 | 退出 0，Ninja 无待构建项 | `build.log` |
| 完整 CTest | 82 项：81 通过、1 权限跳过、0 失败，退出 0 | `ctest.log` |
| 产品开关矩阵 | disabled/security/defender/both 四组通过，退出 0 | `product.log`、`product-results.json` |
| 控制台完整回归 | 213/213 通过、0 失败、0 跳过，退出 0；初始失败和最终运行分开保留 | `console-tests.log`、`console-final.log`、`validation-summary.json` |
| TLS 兼容性与依赖 | Node 24 / Node 18.20.8 各 5/5；依赖审计 0 vulnerabilities | `tls-compat-tests.log`、`tls-compat-node18-tests.log`、`tls-compat-audit.json` |
| VM 脚本 | 16/16 通过（登录 9、探针 7），含本机 CMD 边界；无真实 VM 调用 | `vm-final.log`、`vm-login-red.log`、`vm-probe-review-red.log`、`vm-probe-cmd-red.log`、`vm-probe-path-red.log` |
| Agent 配置 | Cursor/Codex 38/38 一致，Python 回归 9/9 通过 | `agent-config.log`、`agent-config-tests.log` |
| 文档、空白及源码边界 | 命令与退出码见汇总；比较本次起始及最终源码哈希 | `readme.log`、`whitespace.log`、`source-stability.json`、`validation-summary.json` |

本次没有新增检测规则、采集器、生产配置键或处置能力；原生代码与规则相对本次起始快照保持不变，因此修复辅助脚本及测试依赖后无需重复构建相同原生产物。最终规则为 534 条，最高 EDR-541；实际扫描事实由 README 同步门禁核对。

早间 1,175 路径快照与恢复执行时有差异。其中 `.gitignore`、`CLAUDE.md`、`console/server.js`、`console/server.test.js`、`scripts/deploy_driver_vm.py` 的其他变动发生在本次 16:48 恢复之前，分别记录修改时间与摘要，保留且不归功于本轮修复。当前控制台全量回归针对恢复后的文件运行；未执行该部署脚本。最终验证窗口扫描 1,179 个路径，产品源码无变化，文档收尾单独列出。交叉复核未留未处理发现，静态复核与实际测试范围见 `review.md`。

## 验证边界

`edr_quarantine_restore_native_tests` 的权限跳过单独计数。未运行 VBoxManage/真实 VM、修改系统审计或 Defender 策略、安装服务或驱动、执行真实响应、提交或发布版本。VM 脚本测试在子进程边界替换外部 VM 调用；CMD 集成测试只在主机自有临时目录执行查询与 echo。域控、Sysmon、Defender 现场事件与管理员响应仍属于既有环境验证边界。外部可信锚点 F20 沿用用户已暂缓状态。

来源：[X.509 库](https://github.com/PeculiarVentures/x509)、[VirtualBox 官方手册](https://download.virtualbox.org/virtualbox/7.1.2/UserManual.pdf)、[CTest 跳过语义](https://cmake.org/cmake/help/latest/prop_test/SKIP_RETURN_CODE.html)。库的确切安装版本及完整性值见 `console/package-lock.json`；原生阶段记录见 [10/23 交付](EDR_AUTH_NETWORK_2026-10-23.md)。
