# 贡献指南

欢迎 issue 与 PR。本项目以 root 改防火墙，第一原则是**绝不把维护者锁在门外**；所有改动都按这个标准审查。安全漏洞不要开公开 issue，见 [SECURITY.md](SECURITY.md)。

## 开发环境

- Linux（测试依赖 bash、coreutils、util-linux、grep/sed/awk/findutils、iproute2 的 `ss`/`ip`；iptables/nftables 工具用于审计与集成样本，缺失时相关断言会按脚本逻辑跳过或报无法判定）。
- bash、git、ShellCheck 0.10.0（CI 固定此版本，本地请用同版本，避免告警口径漂移）。
- python3（nft JSON 交叉校验与部分解析样本需要）。
- 不需要在真机上跑测试：测试套件使用假执行器与固定样本，不改宿主防火墙。**不要在生产 VPS 上为了测试而真实 lock**；真机验证只在有救援控制台的测试机上按 README 迁移顺序做。

克隆后无需安装步骤，直接跑测试即可。

## 跑测试

```bash
bash tests/check.sh
bash tests/check.sh --full
TVM_JOBS=1 bash tests/check.sh --full
TVM_REPORT_DIR=test-results bash tests/check.sh --full
```

无参数与 `--quick` 只运行 5 个冒烟文件：CLI 命名、CLI 行为、菜单/安装交互、调度器、测试模式信任门控。提交前、CI 和发布验收用 `--full`，覆盖防火墙、回滚、配置解析与 Tunnel 白名单。

同组 YAML 样本都检查分类，首个命中白名单外的样本再验证各下游入口。白名单专项逐例检查拒绝、行号和修复提示，23 个结构类别代表再覆盖分类器、各下游入口、改写拒绝和文件不变，避免每种拼写都重复整个调用链。新增样本若涉及新的拒绝分支或不同的下游路径，应增加对应的入口代表。所有模式检查退出码、失败行和逐文件下限。全套另核对文件登记、总量与跳过数。

白名单专项在同一台 1C/1G Linux 测试机串行前后对照：全部 76 个非法输入不变，断言由 1206 条降至 623 条，耗时由 319 秒降至 162 秒，两次均为退出 0、失败 0、跳过 0。这是一次专项观测，不代表完整套件或 GitHub CI 的提速比例。

测试需 Bash 5.1+。默认并发 `min(nproc, 8)`，可设置 `TVM_JOBS=1` 串行或指定 1–256 的并发上限。CI 和发布流程用 4 并发。中断会终止测试进程组。终端按文件汇总通过数并保留错误详情。

每个文件开始时立即显示名称，每 30 秒输出完成文件数、累计通过断言数和已用时间；结束时报告逐文件耗时。设置 `TVM_REPORT_DIR` 可保留独立运行目录中的逐文件日志和 `results.tsv`，默认临时日志自动清理。CI 与发布流程保留报告 7 天，并把逐文件耗时和结果写入 GitHub Actions Summary；同一 PR 的新运行会取消旧运行，main 推送的签名检查逐次保留。报告可能包含测试环境输出，分享前先脱敏。

全套须运行全部 44 个登记文件并通过至少 9638 条断言，每个文件还须达到 `tests/check.sh` 中各自的下限。`TVM_MIN_OK` 和 `TVM_MAX_SKIP` 只能收紧要求。

断言数随环境变化。普通用户不允许跳过。root 可能仍能读取权限为 `000` 的文件或遍历权限为 `000` 的目录，因此仅允许 `test-config-parse.sh` 中对应的两个样本各跳过一次。新增测试文件时请登记下限，报告时注明执行身份、逐文件退出码、失败和跳过原因。

只改文档时可不跑全套，但 PR 里要明说未跑及原因；改了 `scripts/` 或 `tests/` 必须跑全套并贴结果（通过/失败/跳过数）。

## ShellCheck

测试模式不等于宿主命令沙箱。卸载用例须加载 `tests/uninstall-fixture.sh`，通过命令模拟隔离 `systemctl`；新增服务变更用例也必须提供模拟，不能依赖 CI 容器未运行 systemd 来避免宿主操作。

与 CI 相同命令（warning 级，零告警才算通过）：

```bash
lint_failed=0
for script in run.sh scripts/*-manager.sh scripts/tvm-common.sh scripts/lib/*.sh tests/*.sh .github/scripts/*.sh; do
  shellcheck -x --source-path=scripts --severity=warning "$script" || lint_failed=1
done
test "$lint_failed" -eq 0
```

逐文件检查与 CI 一致，降低 ShellCheck 峰值内存且保留全部文件覆盖；逐文件结果任一失败，汇总即失败。不要把未完成的检查报成全绿。

## 提交纪律

- 一个提交只做一件事；提交信息说明「改了什么 + 为什么」，修复类注明对应的问题类别（高/中/低危或 issue 号）。
- 不改版本号、不打 tag、不动已发布 tag；发版由维护者按 `docs/维护者签名.md` 的发布清单操作。
- 不提交真实 IP、tailnet 名称、主机名、token、密钥或真实服务器的规则集/日志；样本一律伪造并脱敏。
- 文档与代码同步：改了行为就同步 README / CHANGELOG / `docs/` 中对应口径，尤其不能让文档声称已验证而实际未验证。

### 签名与合并（维护者纪律，贡献者须知）

- 贡献者 PR 分支的提交可不签名；签名要求只针对进入 `main` 的提交。
- 维护者**不使用 GitHub 网页 merge / squash / rebase 合并 PR**：网页产生的合并提交不是维护者签名（squash/merge commit 为 GitHub 签名或未签名），会让 CI 签名门禁变红、并使 `UPDATE_REQUIRE_SIGNED` 安装静默断更。合并一律在本地完成（merge 或 cherry-pick），逐提交以维护者钥匙签名后再推 `main`。
- `main` 上每个提交必须可被 `docs/maintainer-allowed-signers` 验证；CI 门禁（`.github/scripts/verify-main-signatures.sh`）验本次 push 引入的全部提交：普通 push 验 `before..HEAD` 区间，强推改写（before 非祖先）验 HEAD 中不属于 before 历史的全部提交。allowed-signers 优先取 push 前提交的树，删文件/换钥匙自拆门禁不生效；历史曾有 allowed-signers 而被删除时门禁直接 fail（不得删文件退役，轮换只能追加/替换行）；push 前树无此文件而当前树有（首次引入）时用当前树，引入提交本身也须能被新钥匙验证。
- 首推（before 全零）时门禁只能验 HEAD 并警告；before 为空/未设置、非零但对象取不到（fetch 后仍不可用）或 before 格式畸形时一律 fail-closed 拒绝（不论 allowed-signers 是否存在），不只验 HEAD，空值不当首推放行。仓库须开分支保护禁止强推（见 `docs/维护者签名.md` 清单），维护者任何强推/首推前必须在本地逐提交验签，不得靠 CI 兜底。
- 钥匙轮换走两步（细节见 `docs/维护者签名.md`「钥匙轮换」）：先用**旧钥匙签名**的提交把新钥匙行加入 allowed-signers 并推送，再改用新钥匙签名；直接用新钥匙签轮换提交会被门禁拒绝（before 树只有旧钥匙），这是有意设计。
- 首个签名版本发布前 allowed-signers 尚不存在且历史从未有过，门禁为 warning；文件一旦引入，删除即红，自动转为硬门禁，无需手动切换。
- 因此 PR 被合并时提交哈希可能变化（本地 cherry-pick + 签名），属正常流程，不是内容被改。

## 改防火墙 / guard 逻辑的要求

改 `scripts/lib/firewall.sh`、`scripts/lib/guard.sh`、审计解析或信任检查时，**必须配攻击/回归样本**：

- 先写能复现问题的样本（伪造的规则集输出、状态文件、systemd unit/drop-in、连接基线等），证明改动前失败、改动后通过；只改代码不加样本的 PR 不合并。
- 样本要覆盖整类形态而非单个字符串：同一绕过手法想想还有哪些等价写法（引号、空白、大小写、续行、别名、符号链接等），能枚举的在样本里枚举。
- 涉及「无法判定 vs 干净」的改动，默认 fail-closed：采集失败、解析不了、证据不足时报无法判定，绝不以失败伪造干净结论。放宽判定（把原来报红/无法判定的形态改成放行）须在 PR 中逐项说明为什么安全，并给出合法形态样本证明不误报。
- 不得削弱测试来让改动通过；测试样本与真实命令输出不一致时，改样本前先核对真实输出形态并在 PR 中说明依据。

## 安全红线（不可谈判）

以下机制不许削弱、绕过或加「方便开关」，相关 PR 直接拒绝：

- **回滚**：先快照、先写 pending 状态、武装回滚计时（systemd timer + 开机兜底）后才应用规则；无快照不锁网；超时自动恢复。
- **确认**：`confirm` 必须证明是锁网后经 tailnet 新建的连接；旧会话、伪造环境变量不算数；poison 场景维持出口 A（拒绝 confirm、试运行到自动回滚），除非维护者明确拍板更改。
- **信任检查**：以 root 执行的脚本/配置/unit 的属主、权限、符号链接检查不许放宽；信任文件放在源码树外。
- **fail-closed**：审计与锁定完整性在证据不足时报无法判定/不完整，不报干净。
- 不新增公网入站放行；DHCP/ICMPv6 必需回包是唯一明示例外，扩大例外须先开 issue 讨论。

## PR 要求

- 说明改动动机、影响范围、验证方式（测试与 ShellCheck 结果，或未跑的原因）。
- 改防火墙/guard/审计/信任逻辑的，附攻击/回归样本说明（见上）。
- 保持改动最小化：不顺手重构无关代码，不批量改格式。
- 维护者为个人 best-effort 审查，无响应时限承诺；请勿在 PR 中催促合并涉及锁网逻辑的改动——这类改动审查慢是故意的。
