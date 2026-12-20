# tailscale-vps-manager v0.2.0 最终交付报告（本地收敛，未发布）

> 导入说明（2026-12-13）：下文是随源码提供的外部交付快照，原样保留其日期、路径、提交哈希与测试记录；其中 2026-12-20 的日期及 287 个待推送提交等描述不代表当前仓库实况，也未经本次操作复核。当前仓库是在 `ee74d5b` 基线上接收工作区改动，不含报告所述的 287 个本地提交；本次推送按用户明确要求执行，不受文末旧交付“不推送”说明限制。当前签名配置见 `docs/维护者签名.md`，当前测试结论以对应推送的 GitHub CI 为准，不将本报告的历史结果视为当前提交已验证。

> 日期：2026-12-20（Asia/Shanghai）
> 仓库：`~/workspace/projects/tvm-review-fresh/`
> HEAD：`9fac23f`（`9fac23f7aa14495ad7e8a533e5e20479a381c8f7`），VERSION `0.2.0`
> 判定：白名单定向再审计 0 高 0 中，本地收敛（2 条低危不阻断，见 §7）。**本地收敛 ≠ 已发布 ≠ 真机验证通过。** 未推送、未打 tag、未发 Release。

## 1. 交付物

- 主交付 zip：`~/workspace/your_files/tailscale-vps-manager-v0.2.0.zip`（909406 字节，sha256 `9110133b8f38168f02f715e8d16eea0d8b86e4ac748aa1c54c503703f145b151`）。由 `git archive HEAD` 生成，前缀目录 `tailscale-vps-manager-v0.2.0/`，85 个条目（76 个跟踪文件 + 目录条目），排除 `.git`。zip 内已核对：`VERSION` 内容为 `0.2.0`；菜单实现 `scripts/tvm-manager.sh` 在内且含 `01 · 查看` / `02 · 完整配置向导` / `[08] 一键完整配置` / `03 · 锁网流程` / `04 · 维护` / `[00] 退出`。
- 本报告：`~/workspace/your_files/tailscale-vps-manager-v0.2.0-report.md`。
- 既有命名覆盖：旧交付 `tailscale-vps-manager-v0.0.0.zip` / `tailscale-vps-manager-v0.0.0-report.md` 已覆盖更新为同一 HEAD 内容（与 v0.2.0 文件同字节），不再留旧内容；新文件以 VERSION 命名，避免 v0.0.0 名与 0.2.0 内容不一致。日常使用认 v0.2.0 两个文件。

## 2. 仓库状态（实测）

- HEAD `9fac23f`，提交总数 292；相对 upstream `ee74d5b` 未推送 287 个提交（`git rev-list --count ee74d5b..HEAD` 实测；分支状态 `main...origin/main [ahead 287]`）。`aa49480` 之后新增 2 个一行级小修提交（见 §7 交付对账小修记录）。
- 未推送 287 个提交全部为本地占位作者、未签名（`git log --format=%G?` 全为 `N`；作者均为 `tvm-* (local, unsigned)` / `tvm-fix` 占位身份）。作者重写与逐提交签名是 OT 后续步骤，未做（见 §10）。
- 工作树：干净（`git status --porcelain` 无输出；分支 ahead 287）。本次小修只改测试夹具一行字面量引号与三处文档版本字样，未改产品代码逻辑。
- 跟踪文件 76 个；zip 排除 `.git`，含 VERSION（0.2.0）与菜单实现 `scripts/tvm-manager.sh`（已在 zip 内核对，见 §1）。

## 3. 菜单重组结构（OT 指定形态）

```
01 · 查看（只读）
  [01] 综合状态体检            [02] 公网监听审计
  [03] Tailscale 状态          [04] Cloudflare Tunnel 状态
  [05] WebDAV 状态 / 部署计划  [06] vhm 联动校验（只读）
  [07] 签名自更新状态
02 · 完整配置向导
  [08] 一键完整配置（绑管理面→锁网→Tunnel→审计）
  [09] Tailscale 安装/登录/配置
  [10] SSH 绑定 tailnet        [11] 1Panel 绑定 tailnet
  [12] Cloudflare Tunnel 安装/配置
  [13] 公开应用接入（ingress）
03 · 锁网流程（变更防火墙）
  [14] 锁网（仅 tailnet 入站，带回滚确认）
  [15] 确认锁网生效（须 tailnet 新连接）
  [16] 解锁（恢复快照）
04 · 维护
  [17] 修复开机 unit / 漂移规则（repair）
  [18] 卸载（先 unlock）
[00] 退出
```

单项 [09]–[13] 与一键向导 [08] 共用同一实现，不是另设入口；只有输入 0 退出，步骤内出错停留在当前步给出原因/下一步并可重试，不踢回主菜单。

## 4. 审计循环历程概要

- 第 43 轮全量审计（v0.2.0 首版 `6e84f5a`）：0 高 9 中，判定未收敛——白名单读路径未校验且不在完整性推导内、防锁死未核实际 sshd/面板端口、SSH 端口变更砖 confirm/repair、向导假完成（skipped=done 且退出码恒 0）、SSH 绑定凭用户 yes 无实时复核、无 Ctrl-C 回滚 trap、ingress 硬拦截不覆盖既有管理路由、ShellCheck 告警会红 CI 等；旧锁网证据链与注入拒绝完好。
- 第 44–60 轮：逐形态枚举修复。每轮修复后复审仍有残余中危，残余几乎全是手写 panel/ingress YAML 形态解析（flow/锚点/别名/标签/合并键/显式键/block scalar/引号/注释状态机等整类形态一再被审计重新发明）——逐样本打补丁无法收敛。
- OT 拍板改策略（第 60 轮后）：白名单语法。tvm 只接受自己生成形态 + Cloudflare 文档标准形态，识别不了的 fail-closed 拒绝并指出行号与改法，不再逐形态追赶。
- 白名单定向审计：发现 2 中——M1 官方 originRequest 平标量子键 `matchSNItoHost` 缺失误拒（子键 16→17，逐键核对官方 Origin parameters 页）；M2 `tunnel status` report 对白名单内管理路由假干净（面板/SSH 端口路由标 `[正常]` rc=0）。两项已修复并配回归。
- 再审计判定：0 高 0 中，本地收敛；2 条低危不阻断（§7）。

## 5. 白名单文法与限制

适用口径：tvm 自动改/审计 cloudflared 配置的全部入口——`tunnel ingress-add`/`ingress-remove`/`ingress-list`/`tunnel status`、面板交叉核对、向导回读——全门一致拒绝，拒绝时不改文件，错误含**行号与改法**（如「第 N 行：不支持 flow 写法，请改成一行一项的 `- hostname:` / `service:` 形式」）。

文法要点：

- 纯文本 UTF-8、LF 换行、无 tab/控制字符/BOM；空行、注释行、行尾注释允许。
- 顶层键列 0、一行一个、无重复、大小写精确，只允许 `tunnel`、`credentials-file`（平标量或同行简单引号值）、`ingress`、`originRequest`、`warp-routing`。未知顶层键拒绝——包括 `logfile`、`url`、`token` 等 cloudflared 合法键。
- `warp-routing` 子块恰 `  enabled: true/false`；`originRequest`（顶层 2 空格、条目内 6 空格）只允许官方平标量子键 17 个：`connectTimeout`/`tlsTimeout`/`tcpKeepAlive`/`noHappyEyeballs`/`keepAliveConnections`/`keepAliveTimeout`/`httpHostHeader`/`originServerName`/`matchSNItoHost`/`caPool`/`noTLSVerify`/`disableChunkedEncoding`/`bastionMode`/`proxyAddress`/`proxyPort`/`proxyType`/`http2Origin`，无重复；`access`/`ipRules` 等嵌套子块不在白名单。
- `ingress` 条目 2 空格 `  - hostname: <域名>` 起项，字段 4 空格 `service`（必填）/`path`/`originRequest`（可选），无重复字段；末项恰为 catch-all `  - service: http_status:404` 且其后无条目/字段；同 hostname+path 重复拒绝，同 hostname 不同 `path` 允许，add/remove 无损保留 `path`/`originRequest`——「无损」限定路由语义，不保留 ingress 段内注释，顶层块顺序规范化。
- 值只许无空格平标量（字符集受限）或同行闭合简单单/双引号（无反斜杠转义、无单引号双写）；冒号后恰一个空格，行尾无空格；布尔/时长/整数字键只许平标量标准写法。
- 一律拒绝：flow `{}`/`[]`、锚点/别名/标签、合并键 `<<`、显式键 `?`、block scalar `|`/`>`、引号键/转义键值、重复键、tab 缩进、未知键、多行标量、缩进不一致、文档标记/多文档、尾随垃圾等一切白名单外形态。既有 exotic 形态检测保留作纵深（管理路由提取/模式判定），白名单解析器在入口统一拒绝。

**限制只限 tvm 自动改/审计，cloudflared 本身不受影响**：保留白名单外形态的配置 cloudflared 照常可读、可运行，只是不要用 tvm 自动改 ingress——手动编辑，或按行号提示转换成标准形态（展开 flow/锚点/合并键、block 改同行平标量、引号键改裸键、未知顶层键删去/移走、缩进统一为顶层列 0/条目 2 空格/字段 4 空格/条目 originRequest 子键 6 空格、末尾补 catch-all）后再用 tvm；改完跑 `tvm tunnel status` 复核无白名单拒绝。tvm 生成的标准配置 cloudflared 可读。面板（1Panel）配置扫描不在白名单改造范围，保持既有「只认生成器形态、不可信整文件不采信」口径。

## 6. 管理面硬拦截

白名单内仍硬拦截管理面，命中一律拒绝自动改写/不报干净：

- 拦截集 = 22 + `TSM_SSH_PORT` + sshd 实际监听端口（ssh.socket/`sshd -T`/实际监听三源）+ 1Panel 已知端口（实际监听 + 停机配置可信键）+ `TSM_VW_PORTS`；管理域名 token（my-panel/manage/console/1-panel 及 panel1/admin2 等数字后缀）；Vaultwarden 域名/端口。
- 面板有安装证据但端口未核实（known 集为空或任一配置不可信）时，常见端口 10086/9999/8888/9090 fail-closed 硬拦（80/443 不入常见集，靠实际监听/配置端口命中）；无面板证据不拦常见端口，避免误伤普通应用。
- ssh.socket 解析失败（rc=2，实际 SSH 端口未核实）时 ingress/白名单/lock 三处 fail-closed，不静默少一源。
- 模式拦截：`proxyType: socks`、`bastionMode: true`、`warp-routing enabled: true`、service `bastion`/`socks-proxy`。
- 既有管理路由同样拦截：add/remove/status report 对配置里已存在的管理路由同口径判定，report 逐条标 `[警告]`（ssh.socket 未核实类标 `[未核实]`）且退出码非零，不标 `[正常]`；删该管理路由本身放行。
- 未配 `TSM_VW_PORTS` 时 8080/8000 不硬拦、改强确认身份（通用应用端口取舍）。

## 7. 已知低危（2 条，不阻断收敛）

1. **面板常见端口 report 标签**：`tunnel status` report 对面板常见端口（10086/9999/8888/9090）在面板端口未核实场景下未同 add 门 fail-closed 口径打警告标签——add/remove 硬拦截已覆盖，report 展示口径未完全对齐。后续小修对齐 report 标签即可，不影响自动改写的拦截结论。
2. **无端口 tcp scheme 默认端口未验**：service 无显式端口时只按 http/ws=80、https/wss=443 补默认端口参与管理面判定；`tcp://`/`ssh://` 等无端口形态不补（代码明说 tcp/ssh 无默认端口不补），cloudflared 对无端口 `ssh://` 的实际拨号语义（是否默认 22）未真机验证。若 cloudflared 实际按 22 拨号，`ssh://localhost` 无端口路由的管理面判定存在理论缺口；验证前不要把无端口 ssh/tcp service 指向本机管理面，显式写端口。

### 交付对账小修记录（2 项必修，已修并重打包）

`aa49480` 交付对账发现 2 项一行级必修，已逐项提交（占位作者 `tvm-whitelist (local, unsigned)`、未签名、未推送）：

1. **ShellCheck SC2100**（提交 `427ae70`）：`tests/test-firewall-guard.sh:57` 的 `gen=gen-fixture` 改为 `gen='gen-fixture'`，纯字面量赋值、语义不变。此前该文件全文件 ShellCheck 在本机 6GB 内存下 OOM，这条 warning 被 OOM 遮住。小修后以 ShellCheck 0.10.0、CI 参数（`-x --source-path=scripts --severity=warning`）按顶层边界切 3 段（1–2110 / 2111–4504 / 4505–6344 行，后两段补原文件头 source 段并对切分引入的跨段变量禁用 SC2154/SC2034）复核：三段全 rc=0，SC2100 消除；`bash -n` 通过；该测试文件单跑 rc=0、ok 1462 / FAIL 0（约 17 分 25 秒，与全套逐文件数一致）。
2. **SECURITY.md 版本不一致**（提交 `9fac23f`）：支持表「最新发布版（当前为 0.1.0…）」改为 0.2.0，与 VERSION 一致。全仓 grep `0.1.0` 逐处判定后，另有两处当前版本宣称同批改齐：`docs/维护者签名.md` 首发清单签名 tag `v0.1.0`→`v0.2.0`、`docs/安全与影响说明.md`「已知限制（当前版本，含 v0.1.0 未发布框架）」→ v0.2.0。其余 `0.1.0` 字样均为历史记录（CHANGELOG 各轮条目、README 中英「0.1.0 未发布即并入 0.2.0」说明）或测试样本（test-round27/test-round29 的 tag/版本解析夹具），保留不改。CI version consistency 逻辑（ci.yml 该步：VERSION 恰一行/格式、README 中英状态行、SECURITY 支持表、CHANGELOG 顶部标题锚定检查）本地等价执行通过（输出「版本一致性通过：0.2.0」，rc=0）；`tests/test-whitelist.sh`（含文档断言）单跑 rc=0、ok 1206 / FAIL 0（约 2 分 41 秒，与全套逐文件数一致）。

两项均为一行级、无安全语义变化；小修后未重跑全套（全套 14615 条为 `aa49480` 实测，见 §8），受影响项（ShellCheck 分段、版本一致性、test-whitelist、test-firewall-guard）已逐项复核，断言数沿用 14615。本报告与 zip 已按新 HEAD `9fac23f` 重打包（zip sha256/大小见 §1）。

## 8. 全套对账（本次实测）

### 全套测试 `bash tests/check.sh`（完整一次，`aa49480` 时点）

注：下述全套结果为小修前 HEAD `aa49480` 的完整实测；`427ae70`/`9fac23f` 两项一行级小修后**未重跑全套**，受影响项已逐项复核（见 §7 小修记录），断言数沿用 14615。

- 结果：**42 个测试文件全部通过，断言 ok 14615 / FAIL 0 / skip 2，退出码 rc=0**。
- 耗时：3535 秒（58 分 55 秒），2026-12-20 18:07:29–19:06:24 CST 本机实测。注：此前一次全套运行在约 40 分钟时因 VM 重启被 SIGTERM、日志丢失，未计入；上数为重启后完整重跑的结果。
- 2 条 skip 均为环境性：本机有 tailscale 跳过无地址断言；root 下 chmod 000 仍可读跳过不可读断言（均在 test-config-parse.sh，check.sh skip 上限 2 内）。
- 逐文件 ok 数（FAIL 均为 0）：test-audit-fixes 64、test-audit-parse 660、test-cli-naming 19、test-cli-smoke 52、test-config-parse 1076（skip 2）、test-firewall-guard 1462、test-round25 47、26: 83、27: 171、28: 56、29: 47、31: 187、33: 318、34: 70、35: 97、36: 38、37: 39、38: 24、39: 9、40: 99、41: 38、42: 18、43: 32、44: 81、45: 110、46: 148、47: 391、48: 332、49: 396、50: 263、51: 415、52: 901、53: 784、54: 613、55: 591、56: 647、57: 527、58: 1039、59: 1023、60: 419、test-trust-gating 23、test-whitelist 1206。

### ShellCheck 0.10.0（CI 参数，分块全覆盖）

CI 参数：`-x --source-path=scripts --severity=warning`，文件集与 ci.yml 一致：`run.sh scripts/*-manager.sh scripts/tvm-common.sh scripts/lib/*.sh tests/*.sh .github/scripts/*.sh`，共 59 个文件。本机 6GB 内存上限下分 11 块顺序检查：

| 分块 | 文件数 | rc | 耗时 |
|---|---|---|---|
| entry（run.sh + *-manager.sh + tvm-common.sh + .github/scripts） | 6 | 0 | 5s |
| lib audit/firewall/guard | 3 | 0 | 19s |
| lib setup/tunnel | 2 | 0 | 8s |
| lib 其余（status/trust/update/vhm-link/webdav） | 5 | 0 | 2s |
| test-firewall-guard.sh（全文件） | 1 | **137 OOM** | 55s |
| test-audit-parse.sh | 1 | 0 | 10s |
| test-config-parse.sh | 1 | 0 | 11s |
| test-whitelist.sh + check.sh | 2 | 0 | 3s |
| tests round52–60 | 9 | 0 | 20s |
| tests round44–51 | 8 | 0 | 18s |
| tests 其余 | 21 | 0 | 35s |

- `tests/test-firewall-guard.sh`（6344 行）全文件 ShellCheck 在 6GB 下两次 OOM（rc=137，约 47–55 秒被杀）；改按顶层边界切 3 段（1–2110 / 2111–4504 / 4505–6344 行，后两段补原文件头 source 段并对切分引入的跨段变量禁用 SC2154/SC2034）以同 CI 参数逐段检查：`aa49480` 时 part1 rc=1（1 条 SC2100，第 57 行 `gen=gen-fixture`）、part2/part3 rc=0；小修 `427ae70` 后三段复核全 rc=0（part1 约 28s、part2 约 6s、part3 约 5s），SC2100 消除，见 §7 小修记录 1。全文件形态在本机仍未验（OOM），CI runner 内存更大时全文件结果以 CI 为准。
- 其余 58 个文件分块全 rc=0、无 warning（`aa49480` 时点，小修未触及这些文件）。

## 9. 真机未验清单（本地全绿不替代）

以下均只有 stub fixture / 假执行器 / 固定样本证据，**未在真实机器验证**，首次锁网务必在有救援控制台的机器上按迁移顺序逐步操作：

- 真实 Tailscale 安装/浏览器授权登录、key-expiry/reauth 实际行为；
- 锁网后经 tailnet **新连接** confirm（sshd/sshd-session 启动时刻、tailscaled 连接基线核对在真实 ss 输出下的判定）；
- 锁网 confirm 全流程（pending 窗口、超时自动回滚实际触发）；
- systemd timer 实际触发、transient unit 捕获、开机 unit 重应用；
- 重启后规则重应用 / pending 过期回滚、ssh.socket 重绑定；
- 防火墙真实 verdict（iptables/nftables 实际 DROP/放行）+ Docker 重启后规则持久化、Docker 发布端口转发锁定；
- cloudflared 真实加载白名单配置、`ingress validate` 通过、Tunnel 真实连通与 DNS 路由；
- 1Panel 真实安装形态（监听进程/配置路径/端口读取、绑定 tailnet 后回读）；
- 外部端口扫描确认管理面（SSH+1Panel）公网不可见、公开应用经 Tunnel 可达；
- `ssh://` 无端口 service 的 cloudflared 实际拨号语义（见低危 2）；
- 文本渲染 comment 原样输出前提下 nft JSON 交叉校验（旧 nft/python3 缺失时 fail-closed 口径）。

## 10. OT 后续步骤（均未做）

1. 生成 tvm 维护者签名 key，注册到 GitHub Signing Key，`docs/maintainer-allowed-signers` 落盘，profile 公钥指纹更新；
2. 作者重写：287 个本地占位作者未签名提交改 OT 身份并逐提交签名（首个签名提交哈希填 `TSM_UPDATE_CUTOVER`）；
3. 推送 main（CI 首绿：签名门禁、版本一致性、ShellCheck、全套测试）；
4. 开启分支保护、私密漏洞报告（Security Advisories）、仓库 topics/description；
5. 打签名 tag `v0.2.0` 并单独推送，Release 先 draft、补齐 notes 后手动发布为 pre-release（附件由 release.yml 构建并回下载校验；已发布 tag 不移动）；
6. poison 配置 confirm 出口维持 A（披露/拒绝）首版口径，如改 B 另行拍板；
7. 真机验收（§9 清单逐项），验收结果记入 Release notes，不动 tag/附件；
8. git 历史中主机名等痕迹是否接受，发布前确认。

以上步骤全部未执行；本地工作到此为止，不推送。
