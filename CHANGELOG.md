# Changelog

## v0.3.3 — experimental

- 同步中英文 README、出口节点指南与菜单预览，明确 TVM 本机通告、后台批准和各客户端选择的操作位置；保留独立 VPS 手工配置指南并标明适用范围。
- 主菜单 [11] 改为“Tailscale 出口节点”，支持本机通告的启用、停用、状态回读；命令为 `tvm tailscale exit-node status|on|off`。删除原主菜单 1Panel 绑定入口，保留其只读审计、完整向导和命令行接口；[12]–[18] 仍为 Tunnel、公开应用、锁网、确认、解锁、修复、卸载。
- 启用前检查在线、guard 状态与转发白名单，确认后通过 `tailscale set --advertise-exit-node` 修改通告并严格回读双栈默认路由，保留其他选项和子网路由。持久化并回读 IPv4/IPv6 转发；拒绝覆盖已有异类 sysctl 配置或不可信路径。停用通告及后续失败时保留转发设置，避免影响其他路由服务；失败明确报告可能的部分变更。
- 出口通告不代表控制平面批准或客户端上网已验证。Tailscale 网页后台须批准（或 autoApprovers），其他设备在各自客户端选择出口。tailnet TCP 白名单也作用于 FORWARD，存在白名单时拒绝启用通用出口，不静默放宽防火墙。新增隔离测试，收紧至 44 个测试文件；真实业务接管、重启恢复和外部网络验收范围沿用 v0.3.2 的限制。
- 隔离回归样本中的 tailnet 接口地址、Tailscale 命令和更新信任文件，避免测试机已安装并登录 Tailscale、启用更新信任时影响固定样本；断言和发布门禁保持严格。
- dry-run 失败样本显式构造管理通道不合格，向导回执样本隔离宿主防火墙采集并核对退出码，避免已配置合规的测试机使负例变正例、真实规则采集超时掩盖回执；全套下限提高至 9642 条。

## v0.3.2 — experimental

- 修复回滚计时进程在读取 /proc 状态时退出导致的竞态中断；状态不可读时仍保持有界等待，不假报计时器存活。
- 修复首次改绑 SSH 时因缺少 ssh.socket.d 或 sshd_config.d 目录而无法创建备份标记的问题；分隔显示 IPv4 和 IPv6 监听端点。
- 覆盖安装和更新按 Git 历史核对旧程序清单。确认后根据已验签提交重新计算安装计划，检查内容、权限、退役路径和运行数据冲突，直接写入核验过的内容。
- 批量读取 Git 文件对象，减少按文件启动 Git 的开销。旧程序仍保留在相邻备份目录中。
- 收紧 43 个测试文件的通过下限、失败判定与跳过规则。补充清单异常、确认期间变化、写入恢复及测试调度器回归，隔离宿主配置对样本的影响。
- 更新中英文安装说明及菜单预览。测试结果与附件见 [GitHub Release](https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/tag/v0.3.2)。真实 Tailscale 登录与新 SSH 确认、ssh.socket 改绑、systemd 定时触发、重启恢复、Docker 重启规则、真实 cloudflared 和外部网络验收仍未完成。

## v0.3.1 — experimental

签名程序更新与保留数据的覆盖安装版本；继续标记为 experimental/预发布。发布状态与附件以 [GitHub Release](https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/tag/v0.3.1) 为准。

- 新增仅程序覆盖安装：从独立签名源码运行 `bash ./run.sh install <目标目录>`，兼容已有目录、缺少标签或 Git 元数据；保留配置、状态、快照、日志、业务数据和额外文件，备份旧程序，可捕获替换错误时恢复。
- 新增交互启动检查、维护菜单 [07] 与 `tvm update`：校验官方签名标签、VERSION、main/固定切换点祖先关系和完整提交签名链，输入 yes 更新、0 跳过进入菜单；增加 `--check` 与 `status`。不降级，非交互启动及其他子命令不联网检查，断网/验签失败继续使用本地控制台。
- 确认后拿锁重新核验信任与程序；pending/confirmed/损坏 guard 状态拒绝替换。信任文件放在源码树外，首次引导仅使用已公布固定公钥，不自动轮换。
- 增加真实 Git/临时 SSH 钥匙、TTY 交互和程序事务回归测试，菜单预览从当前源码重新生成。公开 v0.3.0 标签保持不变，新能力由 v0.3.1 交付。

- 发布前本地验证：Linux 全量回归加修正后受影响用例重跑，43 个文件、9681 条通过、0 失败、1 跳过（root 可读取 chmod 000 文件）；新更新专项 30/30，ShellCheck 0.10.0 覆盖 64 文件最终全部通过。该结果是合并证据，非单次全量全绿；向导专项首轮两条失败，未改该专项代码和断言，单独重跑通过，原因仍未确认。发布候选还须通过 Ubuntu 22.04/24.04 CI 与 tag 全量发布门禁。
- 真实业务接管、Tailscale 登录与新 SSH 确认、ssh.socket 实际改绑、systemd timer 实际触发、重启恢复、Docker 重启规则、真实 cloudflared 和外部扫描仍未验收。程序替换能处理可捕获错误，不保证掉电或 SIGKILL 时整目录原子性。

## v0.3.0 — experimental

首个公开签名预发布版本。发布状态以 [GitHub Releases](https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/tag/v0.3.0) 为准；保留 experimental/预发布标识，不代表已完成真实业务接管验收。

- 修复 tag 发布时检出步骤将 runner 本地 annotated tag 引用覆盖为 commit、导致 `verify-tag` 拒绝的问题：验签前显式重新抓取远端完整 tag 引用，必须为 annotated tag，且剥离后的提交必须等于已检出 HEAD。抓取失败、轻量 tag、提交不一致均停止，原 tag 验签、逐提交验签、main 祖先检查与附件回下载校验全部保留。此操作只恢复 runner 本地引用，不改写远端标签。
- 复用现有真实 Git/临时 SSH 密钥夹具，覆盖完整标签恢复、实际验签、轻量标签、错提交、缺失或非法版本、无签名标签及离线缓存拒绝；不使用维护者私钥生成测试样本。
- 同步中英文安装命令、主页版本、支持表和真实代码生成的菜单预览；版本回归改为读取 `VERSION`，不再固定上一版本字符串。
- 包含 v0.2.0 候选的菜单分页、安装保留本地 SSH 配置、测试并行与卸载测试隔离修复。v0.2.0 签名标签保留，因发布流程失败未创建对应公开 Release，不移动旧标签重发。
- 验证要求：本版候选须重新通过 Ubuntu 22.04/24.04 完整 CI 和 tag 发布门禁，旧提交的通过记录不替代本版结果。真实 Tailscale 登录与新 SSH 确认、ssh.socket 改绑、systemd timer 触发、重启恢复、Docker 重启规则、真实 cloudflared 与外部扫描仍未验收；签名自更新保持未启用。

## v0.2.0 — experimental

签名发布候选记录，0.1.0 未打 tag 即并入 0.2.0。签名标签已推送，但 runner 本地 tag 引用被检出步骤覆盖，发布流程在验签阶段停止，未创建对应公开 Release。标签保留不动，修复后改发 v0.3.0；以下为该候选累积的变更与验证边界。

- 发布门禁：候选提交须通过 Ubuntu 22.04/24.04 全量 CI；签名 tag 触发的发布流程还会再次执行完整测试，并回下载核对附件集合、SHA256SUMS 和逐字节一致性。
- 最新卸载隔离专项：双机分别以普通用户和 root 运行，第 25、26 轮各 49、86 条通过，均为零失败、零跳过、退出码 0，未回落调用宿主 systemctl；这不等于双机 42 项全量验收。
- 尚未完成：真实 Tailscale 登录与新 SSH 连接确认、ssh.socket 实际改绑、systemd timer 实际触发、重启恢复、Docker 重启后规则、真实 cloudflared 和外部扫描。签名自更新仍未启用；首次锁网须准备救援控制台。

### 卸载测试隔离

- 修复第 25、26 轮卸载用例遗漏 `systemctl` 模拟的问题：运行着 systemd 的主机会进入孤儿计时器清理，即使启用了测试模式也可能触发宿主服务操作或认证提示。改用共用、限定命令的模拟程序，强制覆盖 systemd 可用分支，并检查拒绝卸载时不调用服务清理、允许卸载时没有意外命令。生产防火墙和回滚逻辑不变。
- 两个用例的状态目录固定在 `/tmp` 下，加载后确认测试模式生效，异常即停止；通过退出清理避免中断残留。双机旧全量已中断，不能视为验收通过。

### 签名发布准备

- 将签名切换点固定为引入维护者公钥的首个签名提交 `e5dfd8f667ba248952b53ad8cad0a019511b4774`；已核对其祖先关系与既有签名链，发布流程仍逐提交验签。保留 `TSM_UPDATE_IMPLEMENTED=0`，自更新执行流程尚未实现，用户继续手动升级。

### 面板字节校验稳定性

- 修复面板 UTF-8 预检在 `pipefail` 下因校验器提前退出、上游收到 SIGPIPE 而漏判无效字节的问题：消费完整输入，并将读取或校验异常按不可信处理。增加分段输出、读取失败与校验失败三项回归，不放宽原有合法 UTF-8 样本。
- 防火墙工具缺失夹具只测试主后端，避免另一后端的宿主规则改变预期结果；保留独立的双后端残留与发布审计测试。

### 测试并行执行

- 默认与 `--quick` 执行五文件冒烟；提交前用 `--full`。CI、发布流程和验收清单显式要求全套。调度器自测用小型样本验证并发、失败传播、缺失文件和中断清理。

- 增加测试启动提示、每 30 秒进度、逐文件耗时与可保留的日志/TSV 报告；GitHub Actions Summary 展示结果与慢项，CI/发布流程总是上传已生成报告并保留 7 天。同一 PR 取消过时运行，main 推送保持独立检查；发布超时与 CI 对齐为 90 分钟并补齐 Bash 语法门禁。ShellCheck 逐文件执行并汇总失败，降低峰值内存，所有外部 action 继续固定提交哈希。

- 审查 `tvm-parallel-changed/` 后合入测试并行调度与进程存活窗口调整；默认并发为 `min(nproc, 8)`，`TVM_JOBS=1` 可串行执行，CI 与发布流程固定四并发。逐文件缓冲输出后按文件名汇总，保留退出码、失败行、逐文件断言下限与缺失文件检查，中断时终止运行中的测试进程组并清理日志目录。
- 合并重复菜单测试，共用 Tunnel 测试环境。保留逐例 YAML 分类与白名单专项检查，同类拒绝不再重复走完整改写流程。WebDAV 文件数上限用累计计数和少量真实文件测试边界。
- 白名单专项保留全部 76 个非法输入样本的拒绝、行号与修复提示，23 个结构类别代表检查完整下游拒绝及文件不变；其余同类拼写不再重复昂贵的完整调用链。按实际保留的检查同步调整该文件下限，不通过降低门槛伪造提速。
- 同机串行模拟对照中，该专项从 1206 条断言 / 319 秒降至 623 条 / 162 秒，均为零失败、零跳过；耗时下降约 49%，不是全套 CI 的性能承诺。
- 修复大规则集读取提前退出导致的 SIGPIPE，按 UTC 读取 systemd 定时器，避免 CST 缩写被解释为不同时区。

### 主菜单分页与安装体验

- 交互终端进入主菜单、打开功能及返回时清屏重绘，操作结果按回车后再返回，`0` 可退出；暂停前释放单实例锁，不阻挡另一连接执行 confirm。管道输入和重定向输出不发送清屏控制符、不新增等待，不改变动作退出码。
- 去掉主菜单“下一步”箭头，避免把未锁网误解为尚未安装或必须重新配置；保留 pending 倒计时、确认入口以及损坏/回滚失败状态提示。不修改锁网、确认和回滚安全检查。
- 快速安装命令补齐依赖，使用 ucf/dpkg 的保留旧配置选项处理 SSH 等配置冲突，用 `&&` 串联避免失败后继续，并在安装成功后直接打开菜单；同步中英文说明和真实菜单生成的 SVG 预览。

### CI 测试兼容性

- 缺少依赖的测试夹具统一使用条件谓词，避开 Bash 5.1 对命令替换内函数 `case` 的解析问题（含 Python、iptables/ip6tables 与 nft）；CI 在两个 Ubuntu LTS runner 上先逐文件执行 `bash -n`，汇总全部语法失败，尽早发现版本相关错误。
- 重载 `guard.sh` 后统一恢复 sshd 进程 epoch/starttime 测试夹具，避免虚构连接 PID 被真实 `/proc` 数据判为旧进程；新增两项恢复断言，不改变生产 confirm 的新连接证明要求。
- 贡献指南说明两种入口与 90 分钟 CI 预算；第 37 轮回归改查环境披露与实际超时配置，不再要求过期的耗时注释。保留逐文件断言下限。

### README 菜单预览与主页公钥

- 中英文 README 增加深色终端式主菜单 SVG 预览，由真实 `tsm_menu_render()`、`VERSION` 和运行时版本标签生成；明确标注示例状态，不读取服务器配置、不执行锁网。
- 新增 Python 标准库生成器、`--check` 新鲜度校验与九项回归测试，登记进 `tests/check.sh`；同步原有 README 预览断言，新增测试文件缺失也会触发已登记文件检查。
- 维护者 GitHub 个人主页公布 TVM 专用公钥与指纹，中英文 README、维护者签名说明提供核对链接；不改变签名自更新禁用状态。
- `tailscale-vps-manager-v0.2.0-report.md` 移出 Git 跟踪并精确忽略，保留本地文件；不改写已有提交历史。忽略本地临时工作目录 `.testtmp/`。

### TVM 维护者签名公钥

- 登记 TVM 专用 Ed25519 公钥 `docs/maintainer-signing.pub` 与 Git 验签文件 `docs/maintainer-allowed-signers`，SHA256 指纹见 `docs/维护者签名.md`；私钥仅保存在维护者本机，不进入仓库或发布附件。
- 同步中英文 README、安全说明与维护者签名文档，仓库与维护者主页均已公布公钥和指纹。已核对 GitHub Signing Key 与仓库公钥一致。私钥离线备份仍待确认，签名自更新仍未启用。

### 白名单文法改造（取代逐形态枚举修复）

维护者拍板改策略：tunnel/ingress YAML 解析改**白名单文法**——只接受 tvm 生成形态 + Cloudflare 官方文档标准形态，识别不了的一律 fail-closed 拒绝并指出行号和改法，不再逐形态枚举修复 exotic YAML。子命令接口不变。

- **文法**：纯文本 UTF-8/LF、无 tab/控制字符/BOM，注释/空行允许；顶层键列 0 一行一个无重复、大小写精确，只允许 `tunnel`/`credentials-file`（平标量或同行简单引号）、`ingress`、`originRequest`、`warp-routing`（恰 `enabled: true/false`），未知顶层键（含 `logfile`/`url`/`token` 等 cloudflared 合法键）拒绝；ingress 条目 2 空格 `- hostname:` 起项、字段 4 空格 `service`（必填）/`path`/`originRequest` 无重复、末项恰 catch-all `- service: http_status:404`，同 hostname+path 重复拒绝、同 hostname 不同 path 允许；originRequest（顶层 2 空格/条目内 6 空格）只允许官方平标量子键 connectTimeout/tlsTimeout/tcpKeepAlive/noHappyEyeballs/keepAliveConnections/keepAliveTimeout/httpHostHeader/originServerName/matchSNItoHost/caPool/noTLSVerify/disableChunkedEncoding/bastionMode/proxyAddress/proxyPort/proxyType/http2Origin，`access`/`ipRules` 嵌套不在白名单；值只许无空格平标量或同行闭合简单引号（无反斜杠转义/单引号双写），冒号后恰一空格、行尾无空格；flow `{}`/`[]`、锚点/别名/标签、合并键 `<<`、显式键 `?`、block scalar、引号键/转义、重复键、tab、未知键、多行标量、缩进不一致、文档标记/多文档、尾随垃圾一律拒绝（行号+改法，如「第 N 行：不支持 flow 写法，请改成一行一项的 `- hostname:` / `service:` 形式」）。
- **全门口径**：分类器/no_public/危险门/unsupported/面板交叉/add/remove/状态审计（及 ingress-list）一致拒绝，拒绝不改文件。只限 tvm 自动改/审计口径，cloudflared 本身不受影响；保留白名单外形态时手动改 ingress，或按行号提示手动转换成标准形态（展开 flow/锚点/合并键、block 改同行平标量、引号键改裸键、未知顶层键删去/移走、缩进统一、末尾补 catch-all）。白名单内 `path`/`originRequest`/同域名不同 path 由 add/remove 无损保留（此前 unsupported 拒绝，现可改写；「无损」限定路由语义，不保留 ingress 段内注释、顶层块顺序规范化）；管理路由硬拦截与模式拦截（面板/SSH/Vaultwarden、`proxyType: socks`、`bastionMode: true`、warp enabled、bastion/socks-proxy service）不变。既有 exotic 形态检测保留作纵深（管理路由提取/模式判定），白名单解析器在入口统一拒绝，不留白名单外被任一门放行的路径。面板（1Panel）配置扫描不在本次范围，保持既有口径。
- **审计修复（白名单 M1）**：官方 Origin parameters 平标量子键 `matchSNItoHost` 此前缺失误拒，现纳入布尔集（顶层/条目内 `true`/`false` 平标量干净，引号/`yes`/`True` 仍拒绝），子键清单 16→17 键（官方平标量 16 键 + `bastionMode`；逐键核对官方 Origin parameters 页无其它缺失，`access`/`ipRules` 嵌套保持排除）。
- **审计修复（白名单 M2）**：`tunnel status` report 此前对白名单内管理路由假干净（如面板端口、SSH 端口路由标 `[正常]` rc=0）；现逐条路由并入管理面判定（面板/SSH 实际端口、管理域名 token，与危险门 `tsm_cf_ingress_blocked` 同口径，含无 hostname 条目），命中标 `[警告]`（ssh.socket 未核实类标 `[未核实]`）且 rc 非零，普通公开路由仍 `[正常]`。管理域名 token 判定移至 tunnel.sh 单一口径，setup.sh 转调。
- **已知边界（白名单审计低危，不扩范围）**：`service` 值只做形态/管理面判定，不校验 scheme 语义合法性（如未知 scheme 的本地 service 仍按路由展示，cloudflared 自身校验为准）；配置仅 `tunnel`/`credentials-file` 无 ingress 段时 report 报 `[无法判定]` rc 非零（无路由可核实，不报干净），add 可追加 ingress 段。
- 测试：新增 `tests/test-whitelist.sh`；既有测试中与新口径冲突的期望（exotic 形态曾期望干净可核实、path/originRequest 曾期望 unsupported 拒绝等）更新为白名单口径，逐文件计数见提交记录；check.sh 登记与文件数下限对齐。README 中英、docs/安全与影响说明同步。真机未验（stub fixture）。

### 审计修复（第六十轮）

第 59 轮复审 0 高 2 中（中间列头形藏匿、独立闭合行误杀；`tests/test-round60.sh` 回归，祖先帧栈与闭合行惰性处理修复，check.sh 登记 41 文件）。明细见 README 第六十轮条目与 docs/安全与影响说明第六十轮同步。子命令接口不变。真机未验（stub fixture）。

### 审计修复（第五十九轮）

第 58 轮复审 0 高 2 中，同根于 block 武装上下文判定（先写 `tests/test-round59.sh` 回归，基线 420 ok / 531 FAIL 确认红，修复中对齐 3 形态既有口径：显式键子树无法判定、列 0 裸头 unsupported 非生成器形态、seqkey 兄弟列中间头）。子命令接口不变。

- **M-1 裸头与 prev-key 同列合法形态误杀**：`note:` 换行同列 `|`（内容 `proxyType: socks`）三份 bk_parse 拷贝裸头守卫 `ind <= BK_PREV_KEY` 过严不武装，内容泄漏误报四门拒绝。变体整类：`|1`/`|2` 同列、seqkey 空值后同列 `|2`、`-` 独占后同列 `|2`、锚点/标签独占行后同列、条目 origin 同列、originRequest 值本身列 0 同列（unsupported 按非生成器顶层形态拒绝、其余门干净）、顶层非 origin 同列未闭合引号。修法：守卫改 `ind < BK_PREV_KEY`（三份 bk_parse 同步逐字一致，去缩进比对全等），扫描器顶层/条目 origin 同列裸头准入子树、top_keys 裸头/冒号头作上一空值键值节点（wanted 键 pending 同计存在，`url:` 同列裸头不藏匿）；同列武装后真兄弟键/中间列键/合并键/管理路由仍检出（内容自动缩进>父列、显式数字定列）。
- **M-2 非空标量后更深缩进头形假干净+add 可写**：originRequest 内 `note: foo` 后更深缩进 `my note: |`（平键/空格键/点键/引号键/冒号键/seqkey/`-` 头/`- &a` 头/`- -` 头/裸头/冒号头同类）内容 `proxyType: socks` 此前四门全干净、add rc=0 写入，PyYAML 非法（mapping values not allowed）。修法：三份 bk_parse 同步上下文状态机（prev-kind + ctx kind/col/dash，扫描器顶层/条目 origin 两处保存恢复、整文件剥离/top_keys 整行推进含引号/flow 开启行）——非空 plain/引号标量、flow 闭合、别名、序列非空项、seqkey 非空、裸标量节点、block 头之后更深于合法兄弟列的键头/dash 头不武装，内容保持可见，整文件剥离另打 `block-context` 标记进分类器无法判定，四门同拒绝、add 文件不变（条目字段层/顶层非 origin 同口径）。合法同形不误杀：兄弟同列键头、空值键下嵌套、序列兄弟 dash/seqkey 头、seqkey 兄弟键、plain/引号/flow 多行续行后兄弟头（引号内头形字样不武装不标记）、flow 闭合后兄弟头、dedent 头、同列序列值后顶层键头。联动 A15：plain 续行伪空值键（非空标量后更深空值键形/seqkey 空值/`-` 独占）不置 prev，其后同列裸头不武装，M-1 放宽不转假干净。低危顺手：双锚点/双标签（`&a &b` 独占行、值、键/头前缀）prev 收紧且上下文毒化后续头形不武装，单锚点+单标签两序合法不误杀。面板扫描口径不变（非生成器形态整文件不采信）。
- 测试：新增 `tests/test-round59.sh`（951 ok / 0 FAIL），check.sh 登记下限 850 与文件数下限 39→40，round46–58 文件数钉对齐 40。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、round54 557、round55 553、round56 589、round57 478、round58 915、round59 951、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量 check.sh，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（tunnel、round59+check.sh、round46–49、round50–58、config-parse+cli-smoke、入口、其余 lib，CI 参数）。README 中英、docs/安全与影响说明同步。真机未验（stub fixture）。

### 审计修复（第五十八轮）

第 57 轮复审 0 高 1 中，为误杀同根残余（藏匿面无命中；先写 `tests/test-round58.sh` 回归，基线 444 ok / 464 FAIL 确认红，修复中补 1 形态）。子命令接口不变，藏匿面不削弱。

- **M-1 origin 扫描器 block 武装文法落后 bk_parse**：整文件剥离/top_keys 已认裸头/序列项键/-头/引号键，但 ingress 扫描器 origin 子树武装只认 alnum 键+block 值或裸/-头且父缩进=该行缩进，内容模式字样泄漏进 origin 段集误报 socks-proxy，四门拒绝、add 拒绝。误杀形整类：裸头（`note:` 换行缩进 `|`、|2/|1 显式数字相对父键、条目内、裸头前注释/空行、`&a |`、`note: &a` 后裸头、`-` 独占行后裸头）、序列项键头（`- note: |`、条目 origin/tls 下、`- note: &a |`、`- &a note: |`）、`- &a |`/`- - |`、键形（`"my note": |`、`my.note: |`、`my note: |` 带 unclassified、`a:b: |`）。修法：扫描器 origin 武装改用与 bk_parse 等价头识别（顶层与条目 origin 两处同改）——父缩进=键列（序列项键列含 dash 前缀、-头取 dash 列、双 dash 取末 dash 列、裸头取 prev-key 父列）、显式数字定内容缩进=父+数字、prev-key 跟踪（空值键/-独占行置父列，注释/空行/锚点标签独占行不清除，非空值行清除，无父裸头不武装保持可见 fail-closed），键形认引号空格/点/空格/冒号/flow 指示符中段平键，锚点/标签前缀与 chomping 同认；整文件剥离与 top_keys 两份 bk_parse 同步同文法（-独占行父列、空格/冒号键武装、空值带注释/空格保持 prev），top_keys parse_kv 平键同口径，顶层 `my note:`/`a:b:`/`my.note:` 不再 unclassified。全仓 grep 其它 block 武装点：tunnel 侧仅此三处 bk_parse + 扫描器 origin 两处，已同文法；setup 改写门/config 回读只看列 0 行不武装；面板扫描不做同等对齐：裸头/点键/空格键/冒号键/双 dash/序列空格键等非生成器形态仍按既有口径整文件不采信（fail-closed，端口不作 known），序列项键/-头/-锚点头既有武装保持。防藏匿保持：假头（`|x`/`|0`/`|10`/`|-foo`/`>+-`）后真模式键、缩进边界真键（与父同缩进/介于父与内容缩进之间，含序列项键兄弟列）、block 后真模式键/合并键/管理路由、prev-key 跨非空值误武装、flow 内非法头四门同拒绝、add 文件不变。防误杀矩阵：内容模式字样（proxyType/bastionMode/合并/hostname/未闭合引号）× 全部头形（键值/裸头/序列项键/-头/双 dash/引号键/点键/空格键/冒号键/锚点标签前缀/显式数字/chomping）× 位置（顶层 origin/条目 origin/tls 嵌套）干净，条目 origin 仅 unsupported 按既有 originRequest 字段口径拒绝，顶层 origin 新头形 + 公开路由 add 可行且内容保留。
- 测试：新增 `tests/test-round58.sh`（915 ok / 0 FAIL），check.sh 登记下限 800 与文件数下限 38→39，round46–57 文件数钉对齐 39。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、round54 557、round55 553、round56 589、round57 478、round58 915、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量 check.sh，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（tunnel+setup、round58+check.sh、round46–49、round50–57、config-parse+cli-smoke、入口、其余 lib，CI 参数）。README 中英、docs/安全与影响说明同步。真机未验（stub fixture）。

### 审计修复（第五十七轮）

第 56 轮复审 0 高 1 中，为第 56 轮整段剥离引入的误杀回归（先写 `tests/test-round57.sh` 回归，基线 307 ok / 152 FAIL 确认红，再修复；修复中补 3 形态）。子命令接口不变，藏匿面不削弱。

- **M-1′ block scalar 内容未闭合引号误杀**：originRequest 内 `note: |` 内容行 `key: "unclosed` 此前 keys=[unclassified] 四门拒绝、add 拒绝（顶层 note、单引号未闭合、折叠 `>`、显式缩进 `|2`、内容行 `- key: "unclosed`/`{key: "unclosed`、日志式两行、先配对后未闭合整类同；条目内变体仅 unsupported 按既有额外字段口径拒绝）。根源整段剥离与 top_keys 状态化扫描无 block scalar 感知，内容行冒号+空白置 scalar_start、引号误开永不闭合，顶层行 cont_armed 误报无法归类。修法：剥离/扫描识别 block scalar 头（`|`/`>` 及 chomping `+/-`、显式缩进数字两序、注释尾随、锚点/标签（含 verbatim）前缀、引号键/锚点键/序列项键/裸头/显式冒号行）并按精确内容缩进跳过内容行——显式数字定内容缩进=父缩进+数字，自动形态由首非空内容行（含内容内 `#` 行）定，内容行不参与引号/注释/flow 状态；缩进不足（与父键同缩进或介于父与内容缩进之间）的行是真键/非法行，结束 block 正常判定不藏匿，dedent 注释行同结束。消费点逐个核对：整文件 `_tsm_tunnel_strip_comments`（分类器 whole/tab 检查）与 top_keys `strip_comment` 内容行整行空白化；扫描器段集（分类器 body/模式键 origin/hostname 计数）block 内容已由扫描器剔除，剥离改 segment 口径不再二次按缩进空白化，避免内容剔除后的中间缩进真模式键/下一段 origin 行被误当首内容行藏匿；扫描器主循环 origin/top-origin block 跳过同步精确内容缩进（`block_scalar_digit`），其 strip_comments/balance/split_top 只处理 flow/值片段，flow 内非法 block 头（`{note: |, proxyType: socks}`）不武装、保持可见 fail-closed，不加 block 跳过；setup 面板扫描已有 block 跳过，同步精确内容缩进、序列项键父缩进取键列、序列裸头武装，server 段 block 值既有作废口径不变，面板 flow 切段内 block 头既有作废；setup 改写门顶层扫描只看列 0 行、内容行缩进续行不误判，config 回读同，add 保留顶层/origin block 内容原样写入新路由。防反向藏匿保持：block 内容 `key: "literal` 后接 flow `tls: {note: "a # b", proxyType: socks}` 及 bastion/ingress 9999 变体、block 结束后真模式键/管理路由/合并键、跨段 entry origin 模式键仍检出；假头（`|x`/`|2x`/`|-foo`/`|0`/`|10`/`>+-`/锚点假头）后模式键、缩进不足真键、flow 内非法头四门同拒绝。防误杀对照：配对引号/撇号/行首未闭合引号、模式/合并/hostname 字样、空行/`#` 行/括号/缩进变化内容均干净，正常 note block scalar + 公开路由 add 可行。
- 测试：新增 `tests/test-round57.sh`（478 ok / 0 FAIL），check.sh 登记下限 420 与文件数下限 37→38，round46–56 文件数钉对齐 38。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、round54 557、round55 553、round56 589、round57 478、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量 check.sh，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（tunnel+setup、round57+check.sh、round46–49、round50–56、config-parse+cli-smoke、入口、其余 lib，CI 参数）。README 中英、docs/安全与影响说明同步。真机未验（stub fixture）。

### 审计修复（第五十六轮）

第 55 轮复审 0 高 3 中，同属注释/引号状态机整类（先写 `tests/test-round56.sh` 回归，基线 397 ok / 192 FAIL 确认红，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-1 跨行引号闭合行 `#` 吞模式键**：originRequest 块式子树子键 flow `tls: {note: "a` 换行 ` # b", proxyType: socks}` 此前四门假干净（bastionMode/单引号跨行/caPool/任意嵌套/直属、flow 根同形）。根源模式键检测逐行剥注释每行重置引号状态，闭合行空格+`#` 整行当注释删。修法口径选整段剥离：`_tsm_tunnel_strip_comments` 改对 origin body/分类器段集/hostname 计数整段做引号感知剥离（引号/flow 深度/scalar_start 跨行保持），模式检测不再跳 `#` 开头行、分类器/计数不再预删 `#` 行，扫描器跨行 flow 续行改整段 balance 判深度。闭合行后模式键/合并键/转义键/显式键/引号键、模式键在闭合行前/同行、顶层/条目/flow 条目/ingress flow/flow 根整类四门同拒绝、add 文件不变；正常跨行引号 note 含 `#` 与模式字样但无真模式键、block scalar 内字样仍干净不误杀，顶层跨行 flow/引号值续行不再误判无法归类。
- **M-2 注释-only 值误杀残余**：`ingress: # routes` 此前判段值形态无法判定、条目 `- # route` 换行 service 判条目形态。修法：ingress 段值与条目 item_content 注释-only 按空处理，与 `originRequest: # c` 同口径（引号内 `#` 不剥、锚点+注释仍判段值形态）。顶层各键（tunnel/credentials-file/warp-routing/originRequest）、条目 `-` 后、条目字段值后、flow 内逗号后注释行整类干净可核实；防漏对照：`ingress: # c`/`- # route` 后管理路由面板命中、warp-routing/url 注释后缩进真值、flow 逗号注释后 proxyType 仍检出拒绝。
- **M-3 平标量中段指示符误开引号误杀**：`note: a- "b # , proxyType: socks` 此前误报 socks-proxy（`a{ "b`/`a[ "b`/`a, "b`/`a? "b`/`hello - "x`/`a-"b`/`a:"b`/`?foo`/`-foo` 变体、条目 note 误报合并键同）。根源三处剥离状态机（扫描器 strip_comments、整段 `_tsm_tunnel_strip_comments`、top_keys strip_comment）对任意位置 `- ? : , { [` 无条件置 scalar_start。修法：scalar_start 只在真标量起始位置置位——行首/空白后保持、flow 深度内 `{/[,` 后、键值分隔冒号后（冒号后空白/行尾、flow 内后接 `,}]`、前一显著 token 为闭引号/`}/]` 的 JSON 式）、序列/显式指示符（`-`/`?` 在起始位置且后接空白/行尾，flow 内 `?` 粘连显式键同）、锚点/标签前缀后；块式深度 0 时 `{/[,` 是平标量字面不打开 flow。同族 split_top/balance/strip_quoted/flow 尾随/partial 与 setup 面板 flow 切段、改写门顶层值扫描同口径。防反向藏匿：真起始引号内 `#` 仍不剥、注释内 token 仍不命中、引号反转/平标量中段引号后真 url/token/模式键保持拒绝。
- **低危顺手**：originRequest flow 闭合+注释后缩进 garbage 尾随（顶层/条目/子树子键 flow，含跨行闭合）fail-closed 打标记四门同拒绝；flow 闭合后正常下一键、平标量续行、block scalar 内容不误杀。不扩其它范围。
- 测试：新增 `tests/test-round56.sh`（589 ok / 0 FAIL），check.sh 登记下限 500 与文件数下限 36→37，round46–55 文件数钉对齐 37。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、round54 557、round55 553、round56 589、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量 check.sh，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（tunnel+setup、round56+check.sh、round46–49、round50–55，CI 参数）。README 中英、docs/安全与影响说明同步。真机未验（stub fixture）。

### 审计修复（第五十五轮）

第 54 轮复审 0 高 2 中，同根为跨行 flow 缓冲注释处理（先写 `tests/test-round55.sh` 回归，基线 371 ok / 182 FAIL 确认红，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-1′′ 合并键注释形全门假干净**：`originRequest: {?<< # c` 换行 `: *a}`（defaults 锚点含 proxyType: socks）、`{? << # c`、`{? &b << # c`、`{?<<` 换行 `# c` 换行 `: *a}`、`{? # c` 换行 `<<: *a}` 此前危险门/面板假干净。根源 has_merge_key 注释剥离 `sub(/[[:space:]]#.*$/,"",t)` 作用于多行缓冲删掉首个注释后整段。修法口径：flow 缓冲先做引号感知逐行注释剥离（strip_comments，注释内容整行删、换行保留）再跑三检测——合并/显式分行/转义键 token 间注释（`?` 后、修饰后、修饰间、键后、`<<` 后、冒号前独立行、值前、闭合括号前）× 注释形态（`#` 后无空格/制表符、CRLF 注释行、注释内含引号/括号/冒号字样）× 位置（顶层 origin/嵌套 tls/第二字段/块式子树 tls/条目内/flow 条目/flow 根）整类四门同拒绝、add 文件不变。
- **M-2′′ 显式键分行注释形**：`originRequest: {? # c` 换行 `proxyType` 换行 `: socks}` 及 `? &b # c`/`? !mytag # c`/修饰间注释、bastionMode/普通字段 connectTimeout、转义键 `{? "proxy\u0054ype" # c` 换行 `: socks}`、第二字段/嵌套版同漏。flow_explicit_split/flow_escaped_key 同先剥注释再判，整段无法判定四门同拒绝。值前注释同根：`originRequest: # c` 值在续行（flow/块式/别名，顶层与条目）注释-only 值按空值开启子树，`tls: # c` 换行裸 flow 节点任意层级查间接形态，不再假干净。
- **同根影响面**：grep 全仓 flow 缓冲消费点逐个同口径——split_top/balance/flow_entry/flow_array/flow_root/flow_trailing_garbage 先剥注释（注释内括号/逗号/引号不计数不切段，闭合后注释行之后的垃圾仍判尾随）；分类器段集/hostname 计数/模式键（proxyType/bastionMode）/顶层键扫描的行式 sed/sub 注释剥离改引号感知（note 引号值 `"a # b"` 后跟 proxyType: socks/bastionMode/url 此前截断藏匿假干净，现检出；引号 hostname/service 含 `#` 不再误报引号未闭合）。其余剥离点不受影响并注明：clean_value 引号值先行、只剥平标量行尾注释；setup 面板值分类引号值锚定校验、平标量 ` #` 剥离与 YAML 注释口径一致；ingress 生成器形态检查只认同行闭合 flow、其余形态本就拒绝改写。
- **防误杀**：note 值内 `"a # b"`/`'a # b'`、hostname/service 引号值含 `#`、平标量 URL fragment（`/#frag`、`path#frag`）、正常跨行 origin 子树带行尾注释（`connectTimeout: 30s # 超时` 块式/flow/嵌套 tls）、注释内 `proxyType: socks` 字样、平标量撇号加注释，均干净可核实不打无法判定、不误报模式。
- **低危顺手**：块式子树 `&b ? <<:`/`!tag ? <<:`、顶层 `&b ? originRequest:`/`!tag ? originRequest:`/`&b ? <<:` 等修饰+`?` 非法形（YAML 本不可解析）fail-closed 打标记四门同拒绝。值截断过拒类（`" socks"` 等）是 fail-closed 方向，不改。
- 测试：新增 `tests/test-round55.sh`（553 ok / 0 FAIL），check.sh 登记下限 500 与文件数下限 35→36，round46–54 文件数钉对齐 36。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、round54 557、round55 553、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量 check.sh，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（tunnel、round55+check.sh、round46–49、round50–54，CI 参数）。README 中英、docs/安全与影响说明同步。真机未验（stub fixture）。

### 审计修复（第五十四轮）

第 53 轮复审 0 高 3 中（先写 `tests/test-round54.sh` 回归，基线 344 ok / 209 FAIL 确认红，其中跨行 ingress flow 正向 2 断言对齐既有改写门拒绝口径、bastionMode 单引号双写 1 形态对齐既有非 false 即模式存在口径，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-1′ 合并键显式键粘连 `?<<:` 漏检**：`originRequest: {?<<: *a}`（defaults 锚点含 proxyType: socks）、`?<< :`、条目内同形、分行 `{?<<` 换行 `: *a}`、嵌套 flow、ingress flow 条目 origin、flow 根 `{?<<: *a, ingress: [...]}` 此前四门假干净。has_merge_key 修饰组改为 `?` 后空白可选（锚点/标签后仍须空白，`?&b <<:`/`&b ?<<:` 同认），flow 根显式键前缀剥离同步粘连口径（`?originRequest:` 正确分类、模式键检出），分类器合并键/转义键正则同步，origin 块式子树 `?<<:`/`?proxyType:` 粘连行 fail-closed 整段无法判定；四门同拒绝、add 文件不变。值内 `?<<` 字面不误伤（引号 hostname/service/note、URL query 平标量经 strip_quoted/段首锚定仍可核实），普通标量 `?` 开头值、`?hostname`/`?service` flow 条目正确解析、`?path` unsupported 拒绝口径不变。
- **M-2′ origin flow 显式键分行带修饰漏检**：`originRequest: {? &b proxyType` 换行 `: socks}` 危险门/面板假干净，`? !tag`、`? &b !tag`、`? !tag &b`（verbatim 标签同）× proxyType/bastionMode/普通字段、键后注释 `? proxyType # 注释` 换行 `: socks`、顶层/flow 根/条目 origin 子树同漏。flow_explicit_split 修饰循环与 flow_escaped_key 同口径（锚点/标签任意组合顺序）+ 键后可选注释，整段打无法判定标记四门同拒绝；无 `?` 分行键（`{"proxyType"`/`{proxyType`/`{&b proxyType` 换行 `:`，YAML 本不可解析）顺手同挡。正常 origin 子树不误杀：同行显式/锚点键普通字段、跨行 flow 冒号同行值续行仍干净可核实。
- **M-3′ proxyType 值转义字符串漏检**：`proxyType: "soc\u006bs"`（`\u0073ocks`/`\x`/`\U`、锚点/标签前缀、flow/块式/条目/flow 根同）全门假干净。口径：双引号值含反斜杠转义不做解码、fail-closed 按模式存在（socks-proxy）计，转义 direct 同拒绝并在此披露；单引号值按 `''` 双写解码后精确比较（`'socks'` 检出、`'soc''ks'`=soc'ks 不误杀，引号只剥外层不全删），键前修饰任意组合循环同认。正常值 `proxyType: ""`/`"direct"`/`'direct'`/平标量 direct/锚点 `"direct"` 不误杀，bastionMode 转义值保持已检出、非 false 值按模式存在既有口径不变。
- **低危**：跨行 ingress flow 闭合尾随垃圾 `…}]garbage`（含空格形）此前危险/面板假干净，与第 53 轮 L-2 覆盖面声称有出入——ingress flow 数组/条目 flow 跨行累积整段、闭合时查尾随垃圾打标记四门同拒绝，未闭合 EOF 同标记，尾随注释与正常跨行闭合不误杀（跨行 ingress flow 改写不支持为既有顶层键形态门口径不变）。flow 内 `&b ? proxyType:` 等 YAML 非法形态 origin 相关顺手 fail-closed。他段普通值非法锚点（如 `note: &b.x foo`，不进 origin/ingress 判定）已判定低危不修、口径在此注明，不扩范围；其余 YAML 非法形态假干净若不在 origin/ingress 相关位置仍定低。
- 测试：新增 `tests/test-round54.sh`（557 ok / 0 FAIL），check.sh 登记下限 500 与文件数下限 34→35，round46–53 文件数钉对齐 35。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、round54 557、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（tunnel、round54+check.sh、round46–49、round50–53，CI 参数）。README 中英、docs/安全与影响说明同步。

### 审计修复（第五十三轮）

第 52 轮复审 0 高 2 中 2 低（先写 `tests/test-round53.sh` 回归，基线 380 ok / 364 FAIL 确认红，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-1 flow 条目显式键整类漏检**：flow_entry 剥 `?` 显式键前缀（`?` 后空白可选，锚点/标签/显式修饰任意组合循环剥离）后再做合并/origin 分类——`{? originRequest : *a, ...}`、`{? << : *a, ...}`（ingress flow/flow 根同形）打标记分类器无法判定，no_public/危险门/unsupported/面板交叉四门同拒绝、add 文件不变；unsupported 字段扫描同步认显式键/锚点/标签前缀形态（显式 path/可见 originRequest 拒绝自动改写）。只剥段首，hostname/service 值含 `?`（URL query/引号）不误剥误杀，显式键 hostname/service 正常解析；flow 根显式键、块式条目显式键分行、flow 条目锚点/标签键对照形态保持已挡。
- **M-2 origin 子树模式键显式键分行与转义键漏检**：proxyType/bastionMode 对称、顶层与条目内、块式与 flow 子树同口径 fail-closed——origin 子树内显式键行（`? proxyType` 换行 `: socks`/`*a`/空值，序列项 `- ? <<` 分行同）、转义引号键（`"proxy\u0054ype":`、`"bastion\u004dode":`、`\x` 转义，flow 子树/跨行 flow 续行同）整段打无法判定标记四门同拒绝；正常 origin 子树（proxyType 空/可见值、connectTimeout、引号值内模式字样——模式键检测收为段首锚定）不打标记不误报。对照已挡形（`? proxyType : *a` 同行、`"proxyType": *a`、`&x proxyType:` 空值跨行、转义 originRequest 键本身）保持。
- **L-1 面板控制字符扩集**：字节预检扩到 C1 控制 U+0080–U+009F（含 NEL）、U+FFFE/U+FFFF、LS/PS（U+2028/U+2029，go-yaml 作行分隔、行式扫描口径不一致，fail-closed 拒绝并明说）、无效 UTF-8（`\xff`、裸续字节、overlong、代理区编码、超 U+10FFFF、截断序列）——出现即整文件作废+reason，多文件任一坏整集作废，known 为空常见端口 fail-closed 不关。od 字节流+awk 状态机纯字节口径（不依赖 locale/awk 多字节处理）；文件头/中间 BOM 合法不作废，正常中文/emoji/NBSP/U+FFFD/CRLF 不误杀，样本真实字节构造。
- **L-2 非法锚点名形态假干净**：go-yaml 锚点名只许 `[A-Za-z0-9_-]`，含 `.`/`*`/非 ASCII 的 origin 相关形态（`originRequest: &b.x *a`、单独占值后接可见 proxyType 子树、子树 `&b.x <<: *a`/`&b.x proxyType:`、flow 条目/flow 根/顶层 `&b.x originRequest:` 键前缀）打标记分类器无法判定四门同拒绝，合法锚点 `&b`/`&my-anchor_1` 不误杀；origin 子树序列项显式合并 `- ? <<` 分行同标记，flow 根/ingress flow/flow 条目闭合后尾随垃圾（`{ingress: [...]}garbage`）同 fail-closed，尾随注释合法。
- 测试：新增 `tests/test-round53.sh`（744 ok / 0 FAIL），check.sh 登记下限 680 与文件数下限 33→34，round46–52 文件数钉对齐 34。受影响文件逐个运行全绿（round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、round53 744、config-parse 1076/2 skip、cli-smoke 52，均 0 FAIL；不跑全量，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（setup+tunnel、round53+check.sh、round46–49、round50–52，CI 参数）。README 中英、docs/安全与影响说明同步。

### 审计修复（第五十二轮）

第 51 轮再审计 1 条中危 + 低危（先写 `tests/test-round52.sh` 回归，基线 429 ok / 474 FAIL 确认红，再逐项修复；正向顶层跨行闭合 flow 2 断言对齐既有改写门拒绝口径后删除）。子命令接口不变，证据链只加强不削弱。

- **M originRequest 间接形态**：顶层/条目 originRequest 值为别名/锚点+别名/标签+别名（双前缀/verbatim 同认）、子树含 `<<:` 合并键（块式直属/嵌套/序列项/显式键、flow 任意嵌套、跨行 flow 续行合并）一律经 body 标记进分类器无法判定集，块/flow/flow 根/顶层/条目五处同口径，no_public/危险门/unsupported/面板交叉四门同拒绝，add 不越预检文件不变；锚点定义可见子树、引号/注释/block scalar 内合并字样、他段嵌套 originRequest 惰性不误杀（block scalar 内容不进 origin 扫描）。proxyType 值为空（真值或在续行）、锚点/标签前缀单独占行尾跨行、别名/锚点+别名取值一律按模式存在（socks-proxy）检出，五处同口径四门同拒绝；显式 `""`/null/其他平标量/`"*a"` 字面不误报。
- **低危**：面板文件含 YAML 不可打印控制字符（VT/FF/C0/DEL，tab/LF/CR 除外）字节预检整文件作废不采信端口，引号/注释/block scalar/flow/键侧/行首内同口径，known 为空常见端口 fail-closed 不关，UTF-8 中文/CRLF/tab 引号注释不误杀。顶层 originRequest 未闭合 flow（EOF/吞 ingress/嵌套/引号未闭合/前缀）与粘连 flow（前缀粘连、闭合尾随垃圾、冒号粘连、flow 根未闭合/粘连）打标记分类器无法判定四门同拒绝；顶层跨行闭合 flow 无模式键分类器/模式/面板不误报（改写门既有生成器形态口径不变）。
- 测试：新增 `tests/test-round52.sh`（901 ok / 0 FAIL），check.sh 登记下限 820 与文件数下限 32→33，round46–51 文件数钉对齐 33。受影响文件逐个运行全绿（round47 391、round48 320、round49 396、round50 263、round51 415、round52 901、config-parse 1076、cli-smoke 52，均 0 FAIL；不跑全量，协调者收敛前统一跑）；ShellCheck 0.10.0 分块 rc=0（setup+tunnel、round46–49、round50–52+check.sh，CI 参数）。README 中英、docs/安全与影响说明同步。

### 审计修复（第五十一轮）

第 50 轮再审计 2 条中危残余 + 附带顶层 originRequest 核实（先写 `tests/test-round51.sh` 回归，基线 161 ok / 254 FAIL 确认红，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-1′ 面板键侧 tab 与 flow port 尾随 tab**：面板区键/值正则 `[[:space:]]` 逐位点收为字面空格（flow 切段标量起始、引号键成对、平标量指示符、嵌套 port 探测、list 段/合并/port= 探测、flow 主键与 flow port 值、行首缩进、序列项键、块式合并/主键；仅标签否定类 `[^[:space:]...]` 保留防标签 token 吞分隔符）。键侧 tab（裸/引号键与冒号之间，块式/序列项/flow/list/合并/嵌套 port/server 键本身）与 flow port 尾随 tab（裸/引号值、逗号前）整文件作废不采信端口，known 为空常见端口 fail-closed 不关；键冒号前空格合法保留，引号/block scalar（空格缩进后 tab）/注释内 tab 不误杀。
- **M-2′ flow_value_depth 双前缀/verbatim 标签**：字段 flow 值前缀循环剥离——锚点+标签双属性两序、verbatim 标签 `!<...>`（URI 含逗号旧正则断裂）同认，标签字符集排除 flow 指示符防粘连 `!tag{` 被吞；剥后仍以 &/! 起头且含 `{`/`[` 的粘连/未知前缀形一律 fail-closed 标记（跨行返回深度跳续行、闭合形只标记）。双前缀/verbatim 跨行 originRequest 分类器无法判定，no_public/危险门/unsupported/面板交叉四门同口径，bastionMode/proxyType 跨行检出，add 不丢条目；双前缀单独占行尾块式续行模式键检出；双前缀单行闭合无模式键、双前缀后引号含 `{`、他段双前缀跨行惰性不误报。
- **附带顶层 originRequest 四门**：proxyType 注释明说顶层与条目内 originRequest 均可写，bastionMode 同 struct 顶层默认同口径——顶层 originRequest 子树（块式/flow/跨行/大小写/双前缀/verbatim/前缀单独/flow 根/引号键/键前修饰/ingress 后）进 origin 扫描供模式键检测，no_public/unsupported 同查顶层模式键（顶层 hostname 单服务键同口径，round48 惰性 8 断言对齐），四门同拒绝、add 文件不变；顶层无模式键/false、他段嵌套惰性不误报。
- 测试：新增 `tests/test-round51.sh`（415 ok / 0 FAIL），check.sh 登记下限 380 与文件数下限 31→32，round46/47/48/49/50 文件数钉对齐 32。受影响文件逐个运行全绿（round44 81、round45 111、round46 144、round47 391、round48 320、round49 396、round50 263、round51 415、cli-smoke 52、config-parse 1076，均 0 FAIL；不跑全量，协调者收敛前统一跑）；ShellCheck 0.9.0 分块 rc=0（setup+tunnel、round46–51+check.sh，CI 参数）。README 中英、docs/安全与影响说明同步。

### 审计修复（第五十轮）

第 49 轮再审计 2 条中危残余 + 低危顺手（先写 `tests/test-round50.sh` 回归，基线 116 ok / 147 FAIL 确认红，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-1 面板冒号后 `\t` 字面 t bug**：`_panel_colon_rest_ok` 旧正则 `[^\ \t]` 在 bash ERE 里 `\t` 是字面 t，t 开头合法值（`note: test`）被误拒整文件作废、空格后 tab 反被采信。改显式 tab 变量逐字判定：剥前导空格后首字为 tab 即拒（紧跟冒号/空格后同口径），块式/flow 平键另须空格或 EOL，引号键 flow 可粘连值；块式键行/序列项/flow 段三调用点回归矩阵覆盖。注释-only 值（`note: # comment`）同修不误拒。
- **M-2 ingress 块式跨行 flow 条目四门假干净**：`item_skip_depth` 跳过段此前不打分类器标记，跨行 flow 条目被静默跳过，no_public/危险门/unsupported/面板交叉假干净、add 改写静默丢条目。跨行 flow 条目与条目字段 flow 值跨行（含 originRequest 跨行、未闭合 EOF）一律经 body 标记进分类器无法判定集，四门同口径 fail-closed，add 不越预检、文件不变；单行 flow/他段跨行 flow 惰性不误报。
- **低危顺手**：shebang PATH 缩短为系统四目录（判定段只用绝对路径命令，`env -i` 白名单 PATH 仍全集），长度内（226 字符）同时 `-u LD_DEBUG` 与 `-u LD_TRACE_LOADED_OBJECTS` 护住 bash 本体，wrapper 生成与 guard 卸载识别同步认五形态；OriginRequest 大小写变体（OriginRequest/ORIGINREQUEST/originrequest）下 bastionMode/proxyType 模式键同口径检出、unsupported 同认，他段惰性不误报；面板平标量中段/空格后/尾随 tab 整文件作废（修剪只去空格不吞 tab，注释只认空格+# 起头），引号/block scalar/注释内 tab 不误杀；`tunnel create` 父目录符号链接逐前缀查含相对路径首组件（`link/sub`、`link/../sub` 与绝对路径同口径，副作用前拒绝）。
- 测试：新增 `tests/test-round50.sh`（263 ok / 0 FAIL），check.sh 登记下限 230 与文件数下限 30→31，round46/47/48/49 文件数钉对齐 31。受影响文件逐个运行全绿（round44 81、round45 111、round46 144、round47 391、round48 320、round49 396、round50 263、cli-smoke 52，均 0 FAIL；不跑全量，协调者收敛前统一跑）；ShellCheck 0.9.0 分块 rc=0（入口三文件、setup+tunnel、guard、round46–50+check.sh，CI 参数）。README 中英、docs/安全与影响说明同步。

### 审计修复（第四十九轮）

第 48 轮再审计 4 组中危残余整类重做（先写 `tests/test-round49.sh` 回归，基线 135 ok / 273 FAIL 确认红，再逐项修复）。子命令接口不变，证据链只加强不削弱。

- **M-A1 入口 env 换行死循环**：环境转储改 NUL 分隔解析（`/proc/self/environ` 逐条 `builtin read -d ''`，无 /proc 时 `env -0` 同口径），值含换行（含换行 cwd 的 PWD）是一条完整条目，不再被行解析拆假条目判脏、保留后重演死循环；重复 env 条目一律判脏重 exec 折叠为单一白名单，歧义消除（重复 SSH/SUDO 丢弃不取末值冒充）；keep 值控制字符校验：`SSH_CONNECTION`/`SUDO_USER` 非法丢弃、`TSM_*` 路径变量非法拒绝运行、HOME 非法不保留；hostile 预扫描经绝对路径 awk 读 environ（builtin 本身可能已被冒充时不靠 builtin 自证），子进程跑完后父进程 `kill -KILL` 自杀（TERM 可被 trap 忽略、exit 可被函数冒充返回），退出码 137 明说不保留子进程码。
- **M-A2 解释器进程 ld.so 环境边界**：README/CHANGELOG/docs 明说 shebang 解释器本体（`/usr/bin/env`）由内核以调用者环境启动，其 ld.so 环境（`LD_PRELOAD`/`LD_AUDIT`/`LD_TRACE_LOADED_OBJECTS` rc0 假成功）在 env 解析 `-u` 之前即已作用、不在剥离范围，与直跑 bash 边界同级，依赖 sudo `env_delete`/systemd 干净环境；代码能收的收：shebang 长度内（245 字符）`-u` 增 `LD_TRACE_LOADED_OBJECTS` 护住 bash 本体，wrapper 生成与 guard 卸载识别同步认新旧四形态逐字节。
- **M-B ingress 条目形态**：别名/锚点/标签/标量/嵌套序列条目一律经扫描器 body 标记进分类器无法判定集，段键大小写变体与重复段键（及段值锚点/标签/标量形态）同进分类器，块式/flow/flow 根三处同口径；no_public/危险门/unsupported 同拒绝，add 不静默丢条目、文件不变；他段惰性同形态不误报。
- **M-D 面板形态**：块式 server 子键 flow 值里的嵌套 port 不提取且整文件作废，与 flow server 嵌套 port 三形一致（块式嵌套映射 port 如 tls: 下 port: 不提取不作废）；键行冒号后须空白/EOL（块式/flow 平键冒号粘连非映射，引号键 flow `{"port":18080}` 合法保留，tab 分隔作废）；block scalar 头全形校验（`>-foo`/`>+-`/`>0`/`>10`/`>--`/`| -` 等作废，锚点/标签前缀合法头保留，flow 内 block scalar 作废）；平标量指示符后 tab 与内含冒号 tab 作废（`-foo`/`?foo`/`:foo`/`a:b` 合法保留）。
- **低危顺手**：他段撇号（don't 平标量）不误拒（引号只在标量起始位置打开，tunnel/panel/top-key 三处）；惰性模式键不误报（bastionMode/proxyType 只查真实条目 originRequest 子树）；guard 重复 status 键判 unknown、拒绝洗白、rollback-failed 不砖；`tunnel create` 父目录预检（文件/符号链接/不可写副作用前拒绝，缺失预建）；whitelist 恰输 0 取消、含 0/非法/缺 SSH 端口留本步重输。
- 测试：新增 `tests/test-round49.sh`（396 ok / 0 FAIL），check.sh 登记下限 380、文件数下限 29→30，round46/47/48 文件数钉对齐 30。全部 30 个测试文件逐个运行全绿（合计 6169 ok / 0 FAIL / 2 skip；非 check.sh 单次全量，沙箱单文件 firewall-guard 即约半小时故分批跑同一文件集）；ShellCheck 分块 rc=0（入口/库/setup/round46-49+check.sh），test-firewall-guard.sh 全文件 ShellCheck 沙箱 OOM 未验证。README 中英、docs/安全与影响说明同步。

### 审计修复（第四十八轮）

第 47 轮再审计 3 组中危残余整类重做（先写 `tests/test-round48.sh` 回归，基线 97 ok / 220 FAIL 确认红，再逐项修复）：

- **M-A′ 入口冒充+直调环境**：生产模式入口（`tvm-manager.sh`/`tsm-manager.sh`/`run.sh`）先判定环境是否恰为白名单，否则 `env -i` 自重 exec 白名单环境（PATH/HOME/LANG/LC_ALL/TMPDIR 钉死、`SSH_CONNECTION`/`SUDO_USER`/`TSM_*` 路径变量保留），导出函数冒充 `set`/`builtin`/`exec`、PATH 前置 fake `dirname`/`stat`、`LD_*`/`BASH_ENV` 整类封死；shebang/wrapper 以 `env -S` 在 bash 启动前剥 `BASH_ENV`/`LD_*` 并钉 PATH、`bash --posix` 使特殊 builtin 不可冒充，wrapper 再 `env -i` 剥 `BASH_FUNC_*`；`_tsm_dir` 等目录求取改参数展开免外部 `dirname`；直调命令（systemd-run/iptables/nft/ss/ip/awk/grep/date/stat/sha256sum/flock/getent 等）继承的只有入口白名单，`XTABLES_LOCKFILE`/`TZ`/`GLIBC_TUNABLES`/`MALLOC_*`/`OPENSSL_CONF`/`NLSPATH`/`LOCPATH` 整类不进子进程，README「全部外部命令」声称与代码一致。直跑 `bash` 脚本且 `BASH_ENV`/`LD_PRELOAD` 已毒化时其加载在脚本首行之前、无从撤销（自重 exec 只保证后续进程干净），经 wrapper 执行则启动前剥离——边界在 README 明说。guard 卸载 wrapper 所有权识别认新/旧三形态逐字节。
- **M-B′ 惰性路由提升**：ingress 解析改段感知扫描，只认真实 ingress 段条目直属字段；他段嵌套/flow/block scalar/引号字符串、顶层 hostname/service、条目内 originRequest 嵌套字段内的 hostname/service 为惰性文本，不解析为路由。分类器、hostname 计数、no_public、回读、判重、危险路由、改写 unsupported、面板交叉核对、tunnel report 同口径：惰性条目不误报、不误挡、改写不提升为真公开路由；重复键整条不采信、锚点/标签键字段不采信、ingress 别名值明说无法判定，结论不假干净。
- **M-D′ 面板非法形态采信**：引号键成对校验（block/flow/序列项）、server 段序列后端口、序列项首键重复（跨项同名不误报）、带点锚点/别名、平标量非法形态（指示符起头、内含 `: `、尾冒号；URL 与多词平标量不误杀）、嵌套 flow port 不提取——整文件作废+reason，常见端口 fail-closed 不关。
- **低危顺手**：trap 入场忽略再次信号明说请等待；guard 未知旧状态（畸形/缺失 status）抗洗白同已锁状态；`tunnel create` 前 FIFO/悬空链接/目录目标预检，副作用前拒绝；whitelist 纯空格留本步重输（空格仍不等同回车/all）；原子复制/写文件 `mv -fT`+失败清临时文件、源普通文件校验，恢复竞态不留残留不移入目录。
- 测试：新增 `tests/test-round48.sh` 317 条，check.sh 登记下限 260、文件数下限 28→29；全量 check.sh 29 文件 5772 ok / 0 FAIL / 2 skip。ShellCheck 0.9.0 分块零告警（run.sh+manager+common、tunnel+guard、setup、round46/47/48+check，未冒充全量单次）。README 中英、docs/安全与影响说明同步。

### 首版功能与早期审计记录

首版包含配置向导、零入站全套及 tailnet 端口白名单。以下保留早期功能与审计记录；历史测试数字只对应当时的代码和环境，不能代替最终发布提交的验证。当前发布门禁与验证边界见本版开头和 README 支持矩阵。

### 审计修复（第四十七轮）

第46轮再审计 3 组中危残余 + 低危顺手，按整类 fail-closed 重做不逐样本补。子命令接口不变，证据链只加强不削弱。

- M-A′ 环境改向整类：生产模式逐命令 `env -i` 白名单环境（curl/cloudflared/apt-get/dnf/systemctl/tailscale/sshd/python3：PATH 钉死系统目录、HOME=/root、语言固定，apt 另钉 `DEBIAN_FRONTEND=noninteractive`、cloudflared 另钉 `NO_AUTOUPDATE=true`、python3 另加 `-I` 隔离），白名单外一律不进子进程——curl 的 `CURL_CA_BUNDLE`/`SSL_CERT_*`/`SSLKEYLOGFILE`、cloudflared 的 SSL/proxy、`APT_CONFIG`/apt proxy/SSL、dnf 的 `DNF_VAR_*`/`DNF0-9`/proxy、systemctl 的 `DBUS_SYSTEM_BUS_ADDRESS`/`XDG_RUNTIME_DIR`/`SYSTEMD_*`、`PYTHONPATH`/`PYTHONHOME`、`TS_AUTHKEY` 等整类消除，不再逐变量枚举。**proxy 取舍明说：代理环境变量不保留**（调用者环境 proxy 可改向下载/隧道连接），确需代理写 root 所有的系统配置（apt.conf.d/dnf.conf 代理项仍生效），curl/cloudflared 直连失败明说不静默绕行；自定义 CA 装系统信任库。入口（tvm-manager/tsm-manager/run.sh wrapper）清导出函数与 `LD_*`/`BASH_ENV`/`PYTHON*`、全局 PATH 钉死、测试模式判定只用绝对路径 realpath；测试模式覆盖（stub/PATH/HOME）保留。
- M-B′ ingress 顶层形态分类：根形态整类分类 fail-closed，只认生成器形态（可选单独 `---` 后列 0 块映射、ingress 列 0 裸键空值块序列或同行闭合 flow）；`---` 统一缩进、flow 根跨行、锚点/标签 flow 根、锚点/标签/显式/合并/别名/转义键、ingress flow 值跨行、锚点值+别名、大小写键、无缩进序列、多文档/指令、他键 flow 跨行等无法归类根形态一律拒绝自动改写，unparsable/dangerous 改写门/unsupported 三门同一形态集，rewrite 纵深防御，不产重复键/坏配置，配置不变。
- M-D′ 面板子键层：server 段/flow 段内无法归类行（锚点/标签/转义/合并键、大小写 port 键、序列/裸标量、重复键）整文件作废+reason；他段非法形态（未定义别名、任意层级重复键、合并键、flow 跨行）整文件不采信；多文件任一不可信整集作废、不关常见端口 fail-closed（即使已有监听端口）；符号链接/非普通文件/不可读配置明说原因。锚点定义后别名引用在他段合法认，他段正常嵌套/列表不误杀。
- 低危：credentials-file/tunnel 回读与根形态分类同集（大小写重复、锚点/标签/别名/block scalar 值拒绝，单/双引号转义正确回读，无法归类既有配置 create 拒绝覆盖）；guard 跨状态迁移洗白面（核心证据剥离后 pending↔confirmed 互写拒绝，rollback-failed 记录放行但强制保留证据标记防洗白）；trap 补 SIGHUP（退出码 129，处理中忽略 HUP，tailscale up 先装 trap 后起后台关窗口）；whitelist 纯空格答案拒绝（不等同回车/all，两侧空格 all/端口表修剪认）；恢复/写文件/下载到目录拒绝并落盘核实，不假成功。
- 测试：新增 tests/test-round47.sh（基线红确认）391 条，check.sh 登记下限 320、文件数下限 27→28。README 中英同步。

### 审计修复（第四十六轮）

第45轮再审计 4 条中危 + 低危顺手。子命令接口不变，证据链只加强不削弱。

- M-A 安装信任环境改向：`tsm_setup_curl` 首参 `-q` 禁读 `$HOME/.curlrc`（insecure/cacert/proxy 可废 TLS 或改向，`--proto` 挡不住配置文件放宽项）；生产模式 `tsm_cmd` 逐命令中和环境改向——cloudflared 固定 `HOME=/root` 并清全部 `TUNNEL_*`（TOKEN 远程管理、URL/HOSTNAME/UNIX_SOCKET 单服务转发、BASTION/SOCKS5/HELLO_WORLD/QUICK_TUNNEL 模式、ORIGIN_CERT 等），apt-get 清 `APT_CONFIG`（自备 apt 配置改 sources/trusted 口径），curl 清 `CURL_HOME`；测试模式保留覆盖。
- M-B ingress 顶层键形态：引号键 `"ingress":`/`'ingress':`、冒号前空格 `ingress :`、统一缩进、flow 根映射内 ingress、重复顶层 ingress 键，unparsable/dangerous 改写门/unsupported 三门统一识别并拒绝自动改写（无法无损切段），明说人工规范化为列 0 裸键 `ingress:`，不产重复顶层键；rewrite 本身纵深防御；dangerous 路由判定仍解析条目，引号键下危险路由不漏检。
- M-C `http_status` 非 404：只认恰为 `http_status:404` 的 orphan 为可丢弃终结/无公开路由；`http_status:200/503` 等非 404 对全部主机名返回该状态，计公开路由（app/cloudflared not-needed 回读同口径），unsupported 门拒绝自动改写静默丢弃变 404，tunnel 报告标注意不标正常。
- M-D 面板配置解析：只认生成器形态（顶层块映射 `server:` 直属 `port`/`server_port`、单/双引号键值、flow `{port: ...}`）；面板自身不可解析的非法 YAML（tab 缩进、flow `{port=18080}`、顶层序列与映射混排、重复 server/port 键）与合法非生成器形态（server 锚点/标签、显式键、合并键、port 标签值、flow 跨行）整文件不产出可信 known 端口，常见端口 fail-closed 不关、白名单默认集不并入，警告明说只认生成器形态。
- 低危：域名大小写/尾点归一判重（add 落盘归一、remove/同域名多条/dangerous 排除同口径）；whitelist 回读与配置加载器同口径（BOM/空白/注释/引号/末行胜），effective 失败在 whitelist/ACL/lock（dry-run 与正式）/审计 BAD 行明说具体原因不吞错、不冒充空集；credentials-file/tunnel 认引号键/冒号前空格/引号值/行尾注释，重复顶层键拒绝采信；备份/恢复原子落盘（同目录临时文件 mv），trap 与正常回滚路径恢复/重载失败明说回滚失败不假宣称；证据痕迹集统一（state_format 标记/generation/两哈希/快照 generation，shape/write_state 防降级/pending 预检共用，快照痕迹单独存在也不洗白）；ssh.socket rc=2 时 whitelist `all`/空集与 lock 空集同口径警告放行、非空集拒绝。
- 测试：新增 tests/test-round46.sh（基线红 88 条 FAIL 确认）144 条，check.sh 登记下限 120、文件数下限 26→27。README 中英同步。

### 审计修复（第四十五轮）

第44轮再审计 5 条中危残余 + 第43轮全量审计追加项（3/5/6/8 与第44轮 M1–M4 及本轮残余重叠，覆盖见各条；1/2/4/7/9 本轮新修）。子命令接口不变，证据链只加强不削弱。

- M1′ 面板配置端口解析：只认顶层 `server:` 段直属 `port`/`server_port` 可信键（含 flow 式、单/双引号键值），`support`/`transport`/`export_port`、他段/嵌套段/顶层 `port` 一律不算；known 集不可信（杂端口）时不关常见端口 fail-closed，杂端口不进白名单默认集（默认集只并入可信面板端口），面板端口未核实明说。
- M2′ ingress 改写对称：add/remove 同查 YAML 不可解析；rewrite 遇 `path`/`originRequest`/重复 hostname/非 404 orphan 等无法无损重排字段拒绝自动改写并逐条明说人工编辑（配置不变）；orphan catch-all 补 panel unix socket 判定，不静默删除/拓宽；apply 回读精确核对目标路由且过硬拦截判定。
- M3′ whitelist 回读：已锁 pending/confirmed 时验 guard 生效集，conf 与生效集不一致判重做；已锁状态下改白名单只落配置并明说「未生效，须 unlock 后重新 lock」且退出码非零，不假完成（同集才报已生效）。
- M4′ ssh.socket 解析 rc=2：实际 SSH 端口采集报未核实，ingress（本地端口一律拦）/白名单（拒绝写入）/lock（非空集拒绝、空集警告）三处 fail-closed 或明说，不静默少一源。
- L4′ cloudflared 调用生产统一 `HOME=/root`，与 cert 判定路径一致；测试模式保留覆盖。
- 追加1 白名单读路径校验：生效集/配置集读路径逐 token 校验（合法端口、≤64），伪造/注入形态集 fail-closed 不落防火墙规则、审计判 BAD 不自证。
- 追加2 `tailnet_ports` 纳入 state_format=2 完整性派生与证据形态校验：剥字段/畸形判证据不足，降级写盘拒绝洗白（空字段显式全端口合法；bootcheck 剥字段仍按全端口重应用保公网关闭并报证据不足，取舍见代码注释）。存量 state_format=2 状态若无该字段，须 unlock→lock 升级。
- 追加4 SSH 端口变更不砖恢复：旧白名单集校验以状态集/实际 SSH 端口为准，不再用当前 `TSM_SSH_PORT` 校验旧集，改配置端口不砖 confirm/repair；新集仍须含配置+实际端口。
- 追加7 Ctrl-C trap：sshd 改绑落盘后 INT/TERM 回滚 drop-in 并重载；`tailscale up` 中断杀子进程并清理授权链接临时文件；退出码 130/143。
- 追加9 ShellCheck：`tvm-common.sh` normalize 累加器改名消 SC2178/SC2128 五条 warning，门禁绿。
- 低危：域名 token 数字后缀（panel1/admin2 等）拦截；app/cloudflared 回读加深（路由过硬拦截判定、凭据文件存在非空、not-needed 须无公开路由）；可选步 `n` 已确认不需要与 `s` 跳过未完成区分（panel 无面板自动确认不需要，回执分列）；空格输入不等同回车（步提示/确认/主菜单）；安装选择非法输入重选、子提示 `0`/EOF 取消返回、状态目录 700。
- 测试：新增 tests/test-round45.sh（基线红 81 条 FAIL 确认）111 条，check.sh 登记下限 100、文件数下限 25→26；round40/44 fixture 对齐新回读口径。README 中英同步。

### 审计修复（第四十四轮）

- M1 ingress 硬拦截扩围：拦截集并入 `TSM_SSH_PORT`、sshd 实际监听端口（ssh.socket 声明端点+`sshd -T`+实际监听采集三源）、1Panel 已知端口（实际监听+停机时读已知配置路径的 port 键）；面板有安装证据但端口读不到时常见端口（10086/9999/8888/9090）fail-closed 硬拦（无证据不拦、80/443 不入常见集，取舍见 setup.sh 注释）；Vaultwarden 未配 `TSM_VW_PORTS` 时 8080/8000 强确认身份（通用应用端口不硬拦，与 tunnel.sh suspect 注意口径一致）；域名按 token 判定扩围（my-panel/manage/console/1-panel/admin-panel 等，panelist 不误拦）。
- M2 ingress 改写保留既有危险路由：改写前对全部既有路由（含 catch-all/path-only）跑硬拦截+高危 unix socket+顶层模式键（token/url/warp-routing/bastion 等，与 tunnel.sh 同口径）判定，命中拒绝自动改写并逐条列出（不泄漏 token 值）；删除危险路由本身放行（整改路径），顶层模式键仍拒绝并指引人工编辑；8080 suspect 注意级不计入（强确认接入的应用不挡后续改写）。
- M3 向导状态回读：`tsm_setup_step_verified` 对 sshd 回读绑定判定、panel 回读监听分类（无监听有证据=未核实重做、无证据 skipped 才跳过）、whitelist 回读配置行并与实际 SSH 端口交叉、app 回读 ingress 路由、cloudflared 回读 cert+隧道配置；audit 步永不凭状态跳过。状态/续跑文案与实现对齐。
- M4 SSH 端口口径：ssh.socket 改绑保留现有端点端口集（不写死 22，端口读不到拒绝改绑）；白名单默认集并入 sshd 实际监听端口，写入校验缺实际端口 fail-closed（实际读不到明说未核实）；lock 前置（dry-run 与正式同口径）查白名单含实际 SSH 端口、面板端口不在白名单明说。锁网判定/证据链未改，只在确认前加前置核对。
- L1 安装信任：官方 install.sh 哈希打印后二次确认才执行；cloudflared 二进制按架构选包并校验 GitHub 官方发布 asset sha256 digest，取不到校验和拒绝二进制路径指引仓库包（不做强确认放行，取舍见注释）；全部安装 curl 固定 `--proto '=https' --proto-redir '=https'`；下载落盘拒符号链接目标/父目录（临时文件校验后 mv）。
- L2 向导步提示：仅回车执行、s 跳过、0 返回，其余输入提示重新选择不执行（此前任意输入落到执行）。
- L3 全套回执：任一步 skipped/failed（后跳过）列入未完成项且退出码非零（panel 无面板自动跳过同样列出并注明可忽略口径），不再报全套完成。
- L4 cert 路径：生产模式固定 `/root/.cloudflared`（cert 与凭据目录），不读 HOME；测试模式保留覆盖。
- L5 面板识别多信号：监听进程+1pctl+已知安装路径+unit 文件结合；有证据无监听明说未核实不静默跳过，全无证据才跳过。
- 测试：新增 tests/test-round44.sh（基线红 56 条 FAIL 确认），覆盖 M1–M4/L1–L5；check.sh 登记下限 70、文件数下限 24→25；README 中英同步。子命令接口不变。

### 管理台结构重组（第四十三轮）

- 按维护者指定结构重组：01 · 查看（只读）[01]–[07] 不变；02 · 完整配置向导 [08] 一键完整配置（绑管理面→锁网→Tunnel→审计）、[09] Tailscale 安装/登录/配置、[10] SSH 绑定 tailnet、[11] 1Panel 绑定 tailnet、[12] Cloudflare Tunnel 安装/配置、[13] 公开应用接入（ingress）；03 · 锁网流程 [14] 锁网、[15] 确认、[16] 解锁；04 · 维护 [17] 修复、[18] 卸载、[00] 退出。原 [13]/[14] 向导拆到单项入口，单项独立进对应步骤（与 `setup sshd|panel|cloudflared|app`、`tailscale` 子命令同源函数），[08] 走全串联；白名单步仍在串联内与 `setup whitelist` 子命令。状态行下一步同步：未锁指向 [08]、pending 指向 [15]、回滚失败指向 [02] 后 [16]。子命令接口不变。
- 旧编号落点逐项评估（未发布、无存量肌肉记忆；危险动作均有确认门）：旧 [08] 锁网→新 [08] 一键完整配置，串联含锁网步但每步确认（危险步输 yes）、锁网本身预检+pending 回滚，不会一按即锁；旧 [09] 确认→新 [09] Tailscale 子菜单（只进子菜单，动作再确认）；旧 [10] 解锁→新 [10] SSH 绑定（无 tailnet 地址直接报错，有地址也须救援通道+写入双确认、失败自动回滚）；旧 [11] 修复→新 [11] 1Panel 绑定（检测/引导回读，不代改面板内部配置）；旧 [12] 卸载→新 [12] Tunnel 子菜单（只进子菜单）；旧 [13] Tailscale 向导→新 [13] 公开应用接入（先问域名/端口，ingress 写入前确认且管理面硬拦截）；旧 [14] 全套向导→新 [14] 锁网（预检+显式确认+pending 自动回滚）。方向相反项如上明说，不假装全安全。
- README 中英菜单预览/分区说明同步，测试文件数 24。测试：新增 tests/test-round43.sh 覆盖四分区编号、下一步标记、pending/回滚失败指向、[09]/[10]/[12]/[13] 单项分发、无效范围、README/CHANGELOG 同步；check.sh 登记下限 25、文件数下限 24。旧轮次测试的菜单编号期望同步新编号。

### 0 基础向导与交互风格对齐（第四十二轮）

- 一键完整配置向导为默认主路径：每步大白话「这一步做什么/为什么/你需要做什么」，术语（tailnet/Tunnel/ingress/端口）首次出现给一句解释；默认值即推荐形态一路回车（安装方式回车选官方仓库包、白名单回车用 SSH+面板推荐集、串联步回车执行），高级选项（官方脚本、全端口 all）折叠不挡路；危险确认仍须输入 yes 并大白话说明后果。
- 交互与 vbm（`c9a881d`）/vhm（上游 `64e45a5`，0.9.0，fresh clone 实测）对齐：只有键入 0 退出/返回（主菜单空回车/非法输入停留提示，子菜单同）；报错不退出当前选项配置——串联向导步失败停留当前步，给原因、怎么修与回滚入口，可 `r` 重试/`s` 跳过/`0` 返回；子菜单内动作失败停留子菜单可重试。非交互子命令退出码语义不变。
- README 新增「0 基础快速开始」（救援控制台→手机装 Tailscale→装 tvm→一键向导→验收）与常见卡点 FAQ，README.en 同步 Quick start；README 头部按 vbm/vhm 居中标题+徽章+导航、项目简介。测试文件数 23。
- 测试：新增 tests/test-round42.sh 18 条，覆盖主菜单/子菜单 0 退出与非法停留、失败重试成功、串联步失败停留重试、大白话术语、白名单回车默认、README 快速开始/FAQ/徽章。check.sh 登记下限 15、文件数下限 23。

### tailnet 端口白名单（第四十一轮，0.2.0 定版）

- 版本号 0.1.0→0.2.0（VERSION 单一来源），全部第四十轮配置向导与本轮白名单进 0.2.0。
- `TSM_TAILNET_PORTS`（空格分隔 TCP 端口）+ `TSM_SSH_PORT`（默认 22）：默认空=旧形态 tailnet 全端口放行，已锁机器升级不改变规则（迁移口径）；非空时锁网规则 INPUT/FORWARD 只放行白名单端口、其余 tailnet 入站 DROP，UDP tailnet 服务不放行（DHCP/ICMPv6 必需集、established、lo 不变）。
- 防锁死设计：白名单非空必须包含 SSH 端口（配置校验与 guard 状态写入双拦）；established 保护当前会话；生效集落 guard 状态 `tailnet_ports`（旧状态无字段按空迁移），repair/bootcheck 按状态集重应用，改配置不直接改已锁规则——白名单变更只经 unlock→lock 的 pending/confirm 流程生效（等价防锁死保护，取舍：不做已锁状态下热变更）。审计判定同步：白名单形态逐端口集与生效集精确比对，混合全端口+白名单、缺 SSH 端口、集不一致一律 BAD；hold 罩护保持全 tailnet（重应用过渡防锁死，瞬态）。原有判定/证据链/回滚语义未削弱。
- 向导新增 whitelist 步（串联：…绑 SSH/1Panel→白名单→锁网 confirm→cloudflared/Tunnel→公开应用→最终审计）：录入校验、写 tvm.conf、生成 Tailscale ACL 模板（tag:vps/tag:admin-device、端口最小权限、SSH check）引导粘贴后台 Access Controls，不持凭据不代提交。
- 测试：新增 tests/test-round41.sh 38 条（基线红确认），覆盖配置校验拒缺 SSH、iptables/nft 计划形态、审计白名单完整/混合 BAD/缺 SSH BAD/集不一致 BAD/旧形态迁移、guard 状态落盘保留清除、ACL 模板、向导写配置、版本 0.2.0。check.sh 登记下限与文件数 22。README 中英按 0.2.0 更新能力表与菜单预览。
- 真机未验（新增）：白名单锁网真机 verdict、confirm 新会话经白名单 SSH 端口、ACL 模板后台实际生效、UDP tailnet 服务被挡的实际影响。

### 配置向导（第四十轮）

基线为第三十九轮收尾提交 `804c72f`（0.1.0，工作树干净；基线全套实测 20 文件 4551 条断言、0 失败、2 跳过）。OT 要求支持 Tailscale 安装/配置并扩围零入站全套配置；安全判定/证据链（guard/firewall）未触及，锁网拒绝仅改文案指向向导，confirm 流程只调用不改判定。

- Tailscale 安装/配置（菜单 [13]，`tailscale install|login|hostname|set|key-expiry|reauth|logout|down`）：未装提供官方 apt/dnf 仓库包路径（确切命令打印确认后执行）与官方 install.sh（风险披露+确认，下载打印 sha256 后执行，不做 curl|sh 直灌）；装后校验版本与 tailscaled 服务状态；已装显示版本与升级路径、不静默升级。登录发起 `tailscale up`、提示授权链接、轮询等待在线并校验 tailnet 地址/MagicDNS；hostname 与 accept-routes/accept-dns/shields-up 逐项说明影响、确认执行、prefs 回读不一致报错；key expiry 状态与控制台 Disable key expiry 引导；`--force-reauth` 中断警告+救援通道双确认；logout/down 危险确认且锁网状态（confirmed/pending/rollback-failed/unknown）拒绝。**不持有 Tailscale API key/账号凭据**，授权由用户浏览器完成。
- 零入站全套（菜单 [14]，`setup all|status|sshd|panel|cloudflared|app`）：sshd 绑定向导分 standalone（sshd_config.d drop-in ListenAddress）与 ssh.socket（socket drop-in 清空默认+tailnet+FreeBind，复用现有 socket 判定）两形态，备份、校验重载、新 tailnet 会话实测确认后生效、失败自动回滚；显式公网 ListenAddress 拒绝代改。1Panel 检测端口/监听，公网可达给绑定/白名单引导并回读，未检测到明说跳过，不代改其内部配置。cloudflared 官方仓库包/二进制安装、`tunnel login` 浏览器授权引导（不持有 Cloudflare 凭据）、创建隧道生成配置、ingress 增删（validate 后重启+回读、失败回滚）、服务启停回读；管理面硬拦截 SSH/1Panel/Vaultwarden 域名与端口进 ingress（与 tunnel.sh 判定同口径）。串联向导装 Tailscale→登录→绑 SSH/1Panel→锁网 confirm→Tunnel 公开应用→最终审计，进度落盘 `setup.state` 可中断续跑，已完成步回读校验后跳过，fail-closed。菜单编号只追加 [13]/[14]，旧 [01]–[12] 不变，旧编号落点安全性不变。
- 外部命令统一经 `tsm_cmd` 封装，测试模式环境变量覆盖命令路径（stub fixture），生产模式设覆盖拒绝启动（与 TSM_FW_EXEC 同口径）；`tsm_timeout` 支持 shell 函数看门狗。锁网前置拒绝文案指向菜单 [13]/`tailscale install|login|key-expiry`（只改文案不改判定）。
- 测试：新增 tests/test-round40.sh 99 条（基线代码上 64 条失败确认），stub tailscale/systemctl/apt-get/dnf/curl/sshd/ss/cloudflared 覆盖未装拒绝/包安装/脚本安装/安装失败、已装未登录与在线、hostname/set 成功失败回读不一致、reauth 确认门、logout 危险确认与锁网拒绝、锁网拒绝指向向导、sshd 配置生成/回滚/socket 形态/公网显式拒绝、1Panel 检测三态、cloudflared 安装/登录/创建/ingress 拦截增删/服务启停、串联续跑。check.sh 登记 test-round40.sh 下限 90、文件数下限 20→21。README 中英同步能力边界表、菜单预览、测试文件数 21。
- 真机未验：真实 Tailscale/cloudflared 安装、真实浏览器授权登录、reauth 实际中断时长、tailscaled/cloudflared 真实服务行为、sshd 真机改绑、1Panel 实际绑定、Tunnel 真实连通与 DNS 路由、公网扫描。向导逻辑为 stub fixture 覆盖，不冒充真机已验。

### 风格对齐（第三十八轮）

基线为第三十七轮收尾提交 `4e10098`（本地已收敛）；按同系列 vbm（`c9a881d`）/vhm（`729bc4a`）项目风格对齐管理台呈现，版本号仍为 0.1.0，未发布。只动呈现与文案，不动已收敛的安全判定/证据链逻辑，子命令接口不变。

- 管理台菜单：平铺 12 项改为框线分区（01 查看（只读）[01]–[07] / 02 锁网流程（变更防火墙）[08]–[10] / 03 维护 [11]–[12]，[00] 退出），与 vbm/vhm 同语言：标题居中、Powered by OmenTwwnmfm、两位数编号且一位/两位数等价、提示「请选择：」。编号重排多数方向安全：旧 [3] 锁网→新 [03] 只读、旧 [5] 解锁→新 [05] 只读；一处方向相反须明说：旧 [8] WebDAV（只读）→新 [08] 锁网（危险动作），但锁网有预检+显式确认，不会一按即锁，且未发布无存量用户肌肉记忆。
- 状态行常驻顶部：未锁/pending（回滚倒计时，下一步指向 [09] 确认）/confirmed（显示后端）/回滚失败/无法判定五形态，只读 guard 状态文件不触发副作用；损坏状态明说无法判定，不猜未锁。下一步以「← 下一步」标记。
- 文案前缀：入口/帮助/菜单报错对齐 vbm/vhm 的 [错误]/[警告] 前缀；日志新增 log_ok（[完成] 级别，与既有 [信息]/[警告]/[错误] 并列）。lib 内部 306 处「错误：」散文前缀未批量改写（见报告未改项理由）。
- README 新增「主菜单预览」节（README.en 同步 Main menu 摘要），测试文件数 18→19 同步。
- 测试：check.sh 19 文件 4532 条断言通过、0 失败、2 跳过（新增 tests/test-round38.sh 24 条：五形态状态行、分区/编号/下一步、编号映射、无效选择 rc64 与前缀）。ShellCheck 0.10.0 分块零告警（改动文件全覆盖；test-firewall-guard.sh 全文件沙箱 OOM 口径同前，未冒充全量单次）。check.sh 登记 test-round38.sh 下限 20、文件数下限 18→19。
- 真机未验（不变）：同第三十七轮清单。

### 修复（第三十七轮小修）

基线为第三十六轮收尾提交 `4aaecb3`（本地已收敛：高危 0、中危 0）；只修第三十六轮复审残留 4 项低危，版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。是否仍收敛待复审（只查这 4 项+全套对账），未预先宣称。

- 低危 1 timer 行 printf 瞬时写失败假成功：改写块退出码只反映最后一条命令，timer_pid/timer_kind 行写失败/写截断/重复而后续行成功时，旧复数校验只数非 timer 行，放行 mv 出缺/错 timer 记录并报成功。现复数校验 timer 两行恰一行且逐字等于入参（规范化键计数+逐字相等另计），不合即不 mv、返 1 退避、原文件不动。第三十六轮条目中「printf 失败同样拦下」的过宽声称已在该条目内改准。
- 低危 2 同 inode 原地改写/截断不被发现：`-ef` 只比 dev+inode，快照后原地改写/截断/追加同一 inode 旧校验全过、mv 覆盖新内容。现 mv 前经 fd 重读与快照逐字节比对（cmp），内容变即拒绝。取舍：状态文件不足 1KB、快照已在盘上，逐字节比对成本可忽略且无漏检；stat 大小/mtime 会漏同大小改写与恢复 mtime，哈希多工具依赖与碰撞面，均不如 cmp。同内容原地重写不误拒。
- 低危 3 最终校验后 mv 前窗口：chmod/fsync 前移到最终校验之前、fd 保持打开到 mv 之后，窗口收窄至仅 mv 本身。边界明说：POSIX rename 无 compare-and-swap，最终校验与 mv 间残余窗口不可消除，恰在此刻同 inode 改写/换文件仍可能被覆盖，不宣称已封死；状态目录 root:700、状态文件 600 为信任界，不抗 root 竞态。第三十六轮条目「读后被删/换不覆盖」的无条件声称已改准。
- 低危 4 文档口径滞后：CONTRIBUTING 与 ci.yml 断言量级/时长由「约 20 分钟、4200 断言量级」更新为「约 25-28 分钟、4500 断言量级」。
- 测试：check.sh 18 文件 4508 条断言通过、0 失败、2 跳过（新增 tests/test-round37.sh 39 条，基线代码上修前 32 条失败确认；单跑约 24 分 37 秒）。注入经 printf 函数覆写（timer 行丢行/截断/重复、快照后原地改写/截断/追加/同大小恢复 mtime/同内容重写）+ PATH stub chmod（窗口内改写）。ShellCheck 0.10.0 分块零告警（run.sh+manager+common、lib+.github/scripts、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。check.sh 登记 test-round37.sh 下限 35、文件数下限 17→18，README 中英测试文件数同步 18。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第三十六轮小修）

基线为第三十五轮收尾提交 `a7d46bc`；只修第三十五轮复审残留 1 项中危 + 附带低披露，版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。是否收敛待复审（只查该项+全套对账），未预先宣称。

- 中危 timer 记录更新读失败不截断状态：`_tsm_guard_update_timer_record` 旧实现 while 循环输入重定向打开失败/读中途 I/O 错误时提前结束与正常 EOF 不可分，tmp 只剩 timer 两行仍 mv 覆盖，销毁 status/deadline/证据等回滚依据。现显式打开校验（fd 与路径同文件 `-ef` 判定，fd 保持到 mv 前复核）、`cat` 快照传播读 rc（读错误与 EOF 可分）后只在自有快照上改写；mv 前独立复数 tmp，status/deadline_epoch 行须存在、非 timer 行数须与原文件一致（timer 行 printf 瞬时写失败当时未拦、第三十七轮补；非 timer 行写盘截断由行数不合拦下），读后文件被删/换/换符号链接在校验时点不 mv、不复活、不覆盖新文件（同 inode 原地改写当时未覆盖、校验与 mv 间窗口当时未收窄，第三十七轮处理并明说残余边界）；任一失败返 1 走调用方退避，原文件逐字节不动。全仓整类核查：保留旧行的读改写状态文件仅此一处，其余写盘（write_state/快照/基线/unit）均为新鲜生成且生成 rc 已校验后才 mv。
- 低披露：手动 bootcheck 武装/记录/ensure 失败文案分流——明说 systemd 路径退避重试、手动调用不会自动重试须重跑 bootcheck/repair 或 unlock，不再无条件承诺退避重试。
- 测试：check.sh 17 文件 4469 条断言通过、0 失败、2 跳过（新增 tests/test-round36.sh 38 条，基线代码上修前 21 条失败确认；单跑约 24 分 35 秒）。读失败注入经 PATH stub cat（首读失败/中途错误/读中删换换链接）+ bootcheck 真入口样本。ShellCheck 0.10.0 分块零告警（run.sh+manager+common、lib+.github/scripts、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。check.sh 登记 test-round36.sh 下限 30、文件数下限 16→17，README 中英测试文件数同步 17。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第三十五轮小修）

基线为第三十四轮收尾提交 `696c9f4`；只修第三十四轮复审残留 M1（中危必修）+ 顺带低危，版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。是否收敛待复审（只查 M1+全套对账），未预先宣称。

- M1 证据失败预检终局保回滚出口：剥/畸形证据字段保留 state_format 标记时，pending 重应用预检命中不再直接终局——跳过注定被拒的完整状态写盘，仍武装一次回滚计时（武装前重算 remain，deadline 不延长）、ensure boot units、窄口径更新状态内 timer_pid/timer_kind 记录（其余行含畸形证据逐字保留，不洗白），再终局码 2（RestartPreventExitStatus=2 不成环）；写盘后拒形态同收口。武装/ensure/记录任一失败返回瞬时码 1 退避，日志明说自动回滚/重启出口未确认，不再误导等待。nohup kind 明说重启无兜底请勿重启。重复/变体 timer 键归一唯一 canonical。
- 低危：lock 状态门拦截扩到 bootcheck rc≠0（回滚成功但 boot unit 卸载失败 rc=1 不再吞证据信号放行 lock，文案分流终局/瞬时/锁忙；bootcheck 码义不变保留退避重试卸载）；repair 计时死亡文案按存活分流（legacy 拒绝、reapply 失败、复检未过三出口，出口现检存活，不存活明说不会自动回滚立即 unlock）。
- 测试：check.sh 16 文件 4431 条断言通过、0 失败、2 跳过（新增 tests/test-round35.sh 97 条，基线代码上修前 62 条失败确认；单跑约 25 分 2 秒）。test-round34 武装期望翻转（不武装→武装一次、复跑再武装一次，stub pid 改真实形态）。ShellCheck 0.10.0 分块零告警（run.sh+manager+common、lib+.github/scripts、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。check.sh 登记 test-round35.sh 下限 80、文件数下限 15→16，README 中英测试文件数同步 16。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第三十四轮小修）

基线为第三十三轮收尾提交 `a8086fa`；只修第三十三轮复审残留 3 项中危，版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。是否收敛待复审（只查这 3 项+全套对账），未预先宣称。

- 证据失败写盘拒绝终局化：剥 generation/snapshot_sha256 保留 state_format=2（及字段畸形/标记畸形）时，pending 重应用在武装计时前预检防降级确定性拒绝，bootcheck 映射终局码 2、不循环重武装；状态保持 pending，原计时到期回滚出口保留。证据失败时其他写盘被拒形态同口径终局。证据完好/基线篡改全零落盘口径不变。
- legacy pending repair 拒绝重应用：无标记无痕迹状态漂移或计时死亡时 repair 明确拒绝并指引等待回滚或 unlock 后重新 lock，不再报成功后写入 baseline_sha256 部分证据制造不可 confirm 状态；完整+存活不重应用路径与 confirm legacy 口径不变。test-round26 漂移夹具改证据完好形态。
- unit 状态真实 not-found 组合：is-active 打印 inactive 退出码 4（不存在 unit，真实 systemd 本机实测）落 is-enabled 双重确认，stage2 形态决定结果；failed/4 等未实测组合仍 unknown fail-closed。未装 nftables 机器不再假阳性共存警告。
- 低披露：lock 状态门不吞 bootcheck rc=2 终局信号（回滚成功但证据失败时明说并拒绝本次 lock，复核后重试）；pending/confirmed 证据红字在重应用前先落日志，信号窗口内被杀证据已留痕。
- 测试：check.sh 15 文件 4334 条断言通过、0 失败、2 跳过（新增 tests/test-round34.sh 70 条，基线代码上修前失败确认；首跑 4333 ok/1 FAIL 为 test-round26 旧 legacy 夹具，改证据完好后复跑全绿，单跑约 23 分 44 秒）。ShellCheck 0.10.0 分块零告警（run.sh+manager+common、lib、.github/scripts、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。check.sh 登记 test-round34.sh 下限 65、文件数下限 14→15，README 中英测试文件数同步 15。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第三十三轮小修）

基线为第三十二轮收尾提交 `73dfe61`；只修第三十二轮复审残留 5 项必修，版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。是否收敛待复审（只查这 5 项+全套对账），未预先宣称。

- A3 基线维度洗白封死：pending bootcheck 证据校验失败时，重应用重写状态的 `baseline_sha256` 写全零留痕（格式合法、与新基线文件必不符），confirm 证据校验真拒，文案「confirm 将被拒」与事实一致；repair 路径证据预检通过后行为不变。
- A3 证据携带到所有 pending 出口：证据校验前移到所有 pending 出口分支前统一执行（pending_rc 0/1/2/3/4、deadline 过期、pending-like/deadline 远未来 force_rollback、回滚成功/确定性/瞬时/卸载失败），不阻断重应用与回滚；瞬时失败保留退避码 1 但文案报证据，回滚成功但证据失败终局码 2。confirmed 重应用/补装失败出口对称携带。legacy 无证据 pending 回滚成功终局码由 0 变 2（状态仍 rolled-back）。
- A1 unit 状态两阶段退出码守卫：`_tsm_unit_state` is-active 只认 `active/0`、`inactive|failed/3`，is-enabled enabled 家族只认退出码 0、disabled/masked 家族只认 1、not-found 只认打印 not-found 且退出码 1/4；空输出不再判 not-found（真 not-found 打印 not-found），超时（124/137）/异常退出码/输出与退出码矛盾/未列形态一律 unknown fail-closed。systemd 不可用文案区分 systemctl 缺失与 systemd 未运行，查询失败不冒充无 systemd。
- 测试下限登记：check.sh 总量下限 3850→3900、test-round31.sh 逐文件 140→175、新增 test-round33.sh 登记 290、文件数下限 13→14；README 中英测试文件数同步 14。
- 低披露：README 中英真机未验清单补齐 transient 原文抓取、ssh.socket 真机改绑、Docker 重启规则持久性、外部端口扫描；CI 注释断言量级 3707→4200 且 before 口径与脚本一致；CONTRIBUTING 空/未设置 before fail-closed 口径与脚本一致、断言量级同步。
- 测试：check.sh 14 文件 4264 条断言通过、0 失败、2 跳过（新增 tests/test-round33.sh 318 条，基线代码上 216 ok / 102 FAIL 后收紧 README 断言范围另 4 条红；单跑约 23 分 55 秒）。ShellCheck 0.10.0 分块零告警（run.sh+manager+common、lib、.github/scripts、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第三十二轮小修）

基线为第三十一轮收尾提交 `08f21b6`；只修第三十一轮复审残留 4 点，版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。是否收敛待复审（只查这 4 点+全套对账），未预先宣称。

- A3 pending bootcheck 证据绑定：未到期 pending 证据全剥/快照缺失/代次哈希双不符时仍重应用+重新武装（deadline 不变、不砖），但红字终局码 2 收尾；校验在重写状态前，免新基线洗白旧缺口。confirmed 口径不变。
- B1 nft 必需规则位置判定：forward/input 裸 drop 之后的必需/tailnet/网桥规则永不生效、不计数判不完整，与 iptables 对称；hold 双后端同口径（nft hold 含裸 drop 无效、ipt hold 必需在 DROP 后重建）。
- A1 nftables.service 共存判定认 unknown：activating/查询超时等 unknown 与 active/enabled 同发共存警告，明确 disabled/not-found 才不警告。
- A4 空/未设置 BEFORE fail-closed：首推口径只认全零 SHA，空值不当首推只验 HEAD 放行。
- 小瑕疵：README 中英测试文件数 12→13；循环内同名断言加区分后缀（不删覆盖）。
- 测试：check.sh 13 文件 3942 条断言通过、0 失败、2 跳过（test-round31.sh 新增 30 条，修前 176 ok / 11 FAIL；单跑约 22 分 46 秒）。ShellCheck 0.10.0 分块零告警（run.sh+manager+common、lib、.github/scripts、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第三十一轮审计）

基线为第三十轮验收提交 `0ee099d`；本节随本轮最终提交落盘（最终 HEAD 以交付报告为准），版本号仍为 0.1.0，未发布。poison 出口维持 A，不实施 B。

- A1 unit 状态 fail-closed：`_tsm_unit_state` 只认明确 `inactive/failed` 才落 is-enabled，activating/deactivating/reloading/unknown/空/多行/报错/超时一律 unknown，不再误判 disabled 放行。
- A2 ssh.socket 搜索目录与 guard 生产清单同源（`_tsm_systemd_prod_search_dirs`，13 目录含 control/transient/generator/attached 层），不再漏看高优先级 drop-in/本体的公网改绑。
- A3 audit/bootcheck 证据内容级绑定：pending/confirmed 证据不足（快照缺失/代次不符/哈希不符/字段全剥/legacy 无证据）audit rc=2 且有输出，bootcheck 仍重应用锁定但终局红字 rc=2。旧格式 confirmed 与字段全剥不可区分，一律判证据不足，unlock 后重新 lock 升级；不砖。
- A4 CI 签名门禁 BEFORE 异常检查前移：畸形/不可 fetch 的 BEFORE 在 signers 缺失警告之前 fail-closed，堵 force-push 删 signers 自拆；空 BEFORE 保持首推式验 HEAD。
- B1 规则集必需集齐全判定：iptables 分 v4/v6（lo/established/tailscale0/DHCP/ICMPv6 错误四类/ND 三类/终结 DROP，forward 同口径）、nft input/forward 等价集、hold 双后端同口径复用条件；逐条删除任一必需规则均判不完整，repair/bootcheck 重应用而非跳过。
- C1 README 升级验签旅程（中英）：verify-tag + 指纹双渠道核对后才 checkout，allowed_signers 落盘用户侧信任文件（root:600、父目录 root:700，仓库文件非信任根、永不自动替换）；英文救援补手动恢复命令块与 boot unit 停用步骤。
- C2 维护者首发清单与推送顺序：作者改写+逐提交签名（推荐）与分段推送两条路取舍、时点数字与复核命令、topics/description/PVR/分支保护、真机前置、`TSM_UPDATE_IMPLEMENTED` 首发保持 0 的翻转规则。
- 测试：check.sh 13 文件 3912 条断言通过、0 失败、2 跳过（新增 tests/test-round31.sh 157 条，基线代码上 46 ok / 111 FAIL；总量下限抬升 3850；单跑约 20 分 28 秒）。ShellCheck 0.10.0 分块零告警（run.sh+scripts 组、lib 组、.github/scripts 组、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存 OOM 口径同前几轮，未冒充全量单次）。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑与状态语义、systemd timer 实际触发与 transient 文件原文、重启重应用/pending 过期回滚、iptables/nft 真实 verdict 与 Docker 重启规则持久性、真实 cloudflared、外部端口扫描；CI/release 门禁未在 GitHub 上实际跑过。

### 修复（第二十九轮审计）

基线为第二十八轮收尾提交 `460a005`；本节随本轮最终提交落盘（最终 HEAD 以交付报告为准），版本号仍为 0.1.0，未发布，标注 experimental。poison 出口维持 A，不实施 B。

- H1 停用 ssh.socket 回归修复：解析声明前判 enabled/active，停用未启用不采信默认公网声明、README 的 sshd_config 出路可达；启用未启动仍按声明判，active 即使 disabled 也按实际判；drop-in 改绑但 socket 停用同样不满足合规。
- 中危别名 unit 目录优先级（ssh.socket/sshd.socket 按目录优先级取本体、两名不同文件合并判、被遮蔽 alias 不合并身份）与 systemd 持有监听全端口核对（声明可信时未声明公网监听任意端口判不合规，README 明说 fail-closed 边界）。
- 中危证据字段剥离降级封死：状态写入 `state_format=2` 标记，带标记或留有证据痕迹而字段缺失/畸形时 confirm/repair/audit 拒绝，畸形哈希写入报错不清零，标记状态拒绝降级写入；真 legacy（无标记无痕迹）按旧口径并警告。全剥离与真 legacy 不可区分的边界明说（状态文件 600 为信任界，不声称抗 root 篡改）。
- 中危 tailnet 单来源降级死代码修活（命令替换吞标志变量），隔离测试验 rc 与提示；百分号解码支持大写 hex。
- 中危共存假阴性边界披露（未检出不证明无共存，audit 明说未覆盖形态），lock 确认后 TOCTOU 复检含共存管理器新出现拒绝。
- 中危英文 README 旅程顺序（安装→改绑→首次 lock）、附件校验照做可达（只下 tarball 只验其行）、CI timeout 40/release 45 与文案同步、支持矩阵与英文判读表更新。
- 中危签名门禁删文件自拆堵死（allowed-signers 历史曾有而现缺失判 fail）；release 验 cutover..HEAD 逐提交签名，cutover 未填拒绝发布（无首发例外，维护者文档写明先引入公钥提交再填 cutover）。
- 中危 check.sh 逐文件断言下限（12 文件登记制，未登记/缺失/掏空判失败），总量下限 3700。
- 低危打包：WebDAV token 空格归一、CRLF/空格 Alias 解析、named 多报、孤儿 window service 按 SUB 列判定、VERSION 严格解析、experimental 标注（version/status/help/lock）、依赖清单补齐。
- 测试：check.sh 12 文件 3755 条断言通过、0 失败、2 跳过（新增 tests/test-round29.sh 47 条；单跑约 20 分 8 秒）。ShellCheck 0.10.0 分块零告警（run.sh+scripts 组、lib 组、.github/scripts 组、tests 逐文件除 test-firewall-guard.sh 全文件沙箱内存口径同前几轮，未冒充全量单次）。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑全流程、systemd timer 实际触发与 transient 文件原文、重启重应用、真实 cloudflared、Docker 重启规则持久性、外部端口扫描；CI/release 新门禁未在 GitHub 上实际跑过。

### 修复（第二十八轮审计）

基线为第二十七轮收尾提交 `016c52e`；本节随本轮最终提交落盘（最终 HEAD 以交付报告为准），版本号仍为 0.1.0，未发布。poison 出口维持 A（毒化配置可锁可回滚、confirm 拒绝、明说），不实施 B。

- H1 Ubuntu `ssh.socket` socket activation：SSH 绑定校验解析 socket 本体与 drop-in 监听映射（`ListenStream=` 清空语义、同名 drop-in 优先级、`Service=` 须映射 ssh/sshd 服务、文件信任）并与 `ss` 中 systemd 持有的实际监听核对，按 README 改绑且重启生效后 lock 前置可通过；drop-in 未生效的通配监听、映射异常、sshd_config 残留公网 `ListenAddress` 仍拒绝，停用 socket activation 走 sshd_config 的出路一并写明（中英 README 同步）。
- 中危 confirm/repair 证据：confirm 验基线内容形态与快照完整性，repair 验 foreign/污染快照（他人同名 nft 表、iptables 快照含锁定跳转）、pending 新连接证明字段，状态 backend 损坏时按可信快照回写；快照版本限定 v2/v3/v4，属主/mode/符号链接信任校验，lock 生成代次写入快照 meta 与状态并以 sha256 钉死快照/基线内容，旧代次快照冒充、内容被改在 confirm/repair fail-closed（旧周期无代次/哈希按 legacy 只验完整性）。
- 中危 lock TOCTOU：交互确认后持锁复检管理通道前置（地址变化拒绝）与预检/poison 降级（确认期间新出现降级拒绝，不静默变试运行），未覆盖旧快照。
- 中危 `unlock --dry-run` 口径对齐正式 unlock：非 root、另一后端无法判定、状态损坏 refuse 模式、foreign 快照时退出码非零并明说；快照不可用转残留清理、开机 unit 残留卸载等正式路径一并披露。
- 中危残留清理：unlock 成功清 confirm 基线与崩溃遗留临时文件，uninstall 清单补临时文件；基线/临时/取证符号链接不跟随不盲删、明说保留且不报完全成功。
- 中危 confirm 入坏配置降级名单：配置写错时 confirm 与自动回滚/unlock/repair/uninstall 同样降级继续（状态文件为准、配置重置默认值），菜单仍严格校验、README 明说直接跑子命令。
- 中危 README 判读表与代码对齐：标签集补 `[警告]`/`[不合规]`/`[未核实]`，共存/单来源归注意级，confirm 后口径去掉 pending 提示，补 `unlock --dry-run` 行。
- 中危 tailnet 单来源降级明说：`ip` 缺失/接口查询失败只按 tailscaled 自报判定时，audit 转出警告并降级退出码，lock 前置明说证据弱于双来源，不再静默全绿。
- 中危 MagicDNS：`*.ts.net` 按 tailnet 内网面判定，cloudflared ingress 指向 MagicDNS 名的面板端口/Vaultwarden 8080 不当公网域名放行。
- 中危高危 socket 路径解析：符号链接/父组件链接、`/var/run` 别名、abstract socket（`@name`/`%00name`）、百分号编码、`.`/`..` 段、相对路径归一后判定，docker.sock 等控制面别名形态不绕过名单；路径大小写保留供链接解析。
- 中危共存 audit 复检与名单补全：audit 全量报异类管理器共存并降级，名单补 nftables.service/shorewall/ferm/fail2ban，按 unit active/enabled 判定、明确停用不警告减假阳性。
- 中危 CI 门禁：push before 对象不在克隆内时先按 SHA fetch，仍取不到且 allowed-signers 已启用时 fail-closed（不只验 HEAD），before 格式异常/空 allowed-signers 同样拒绝；workflow 同步 fetch 步骤。
- 中危验签旅程：附件 sha256 钉死后解压前复算（TOCTOU），`diff -r` 之外另查符号链接（须无）与可执行位集合，钥匙轮换期 allowed-signers 多行逐行核对与退役口径写明（中英 README、维护者签名文档同步）。
- 中危 check.sh 下限抬升到当前口径：11 个测试文件、ok 断言下限 3600。
- 中低：specifier `%u`/`%g`/`%h` 按 systemd 语义修正为 system manager 恒 root/root/`/root`（与 service User/Group 无关，`$USER`/`$HOME` 仍按合并身份判定），既有误报断言同步改；alias 身份合并（symlink 别名与 `[Install] Alias=` 双向建图，身份/环境候选按相关 unit 集合并）；poison named 层命中记肇事定位；uninstall 孤儿清理停 window service 并复检。
- 测试：check.sh 11 文件 3707 条断言通过、0 失败、2 跳过（新增 tests/test-round28.sh 56 条；单跑约 19 分 42 秒，套件负载敏感口径不变；中途一次 config-parse 条目上限断言在并发负载下偶发失败，单跑复现全绿）。ShellCheck 0.10.0 按 README 命令分块零告警（run.sh+scripts 组、.github/scripts 组、tests 逐文件；tests/test-firewall-guard.sh 全文件沙箱内存口径同前几轮，未冒充全量单次）。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、ssh.socket 真机改绑全流程、systemd timer 实际触发与 transient 文件原文、重启重应用、真实 cloudflared、Docker 重启规则持久性、外部端口扫描；CI/release 新门禁未在 GitHub 上实际跑过。

### 修复（第二十七轮审计）

基线为第二十六轮收尾提交 `8d63a38`；本节随本轮最终提交落盘（最终 HEAD 以交付报告为准），版本号仍为 0.1.0，未发布。

- 中危 1 specifier 跨文件合并身份：本体/drop-in/类型层/前缀层/模板实例的 User/Group 合并后再展开 %u/%g 与 $USER，依赖键、Environment 同口径；身份注册表按文件覆盖，改写后旧克隆身份不残留误报，普通用户与无 User 的 %u 不误报。
- 中危 2 `tvm repair` 证据完整性：confirmed 快照缺失/损坏、pending 快照或 confirm 基线缺失/损坏明确拒绝且不重应用；证据齐全才修（confirmed 基线已清除不要求）。
- 中危 3 timer 存活判定：list-timers 的 NEXT 与 deadline 比对，过期/对不上不算存活；重新武装先停旧 timer，poison 降级 nohup 路径同样停旧 systemd timer。
- 中危 4 正式 lock 预检后、快照前复检本后端残留，预检与落规则之间出现的残留不再被快照吞掉。
- 中危 5 初次 lock 应用后复验规则完整性（含网桥集），不完整不报成功；confirm 规则不完整拒绝文案指引先 `tvm repair`。
- 中危 6 docker0 纳入网桥集精确比对；自定义网桥名警告给出出路（改名或 repair 纳入），不再只报警告无下文。
- 中危 7 hold 复用按网桥集精确比对：网桥集变化时不复用旧 hold，iptables hold 计划行带网桥集条件。
- 中危 8 tailnet 地址双来源交叉：`ip addr` 与 tailscaled 状态互核，部分不一致只认交集，单来源伪造/残留地址不判 tailnet。
- 中危 9 转发警告不被 Docker 存在抑制；异类防火墙管理器痕迹单独检出报告。
- 中危 10 cloudflared 高危 unix socket 名单：docker.sock 等高危 socket 作 ingress（含 catch-all）判暴露，不按普通本地服务放行。
- 中危 11 release 预检改 list releases（含分页、draft 可见）：预存附件/已发布同 tag 拒绝防 clobber，空 draft 放行，前缀同形 tag 不误伤，查询失败/畸形 JSON fail-closed；workflow 加 `--verify-tag`、不持久化凭据。
- 中危 12 附件校验照做流程：下载→SHA256SUMS→克隆同 tag 核公钥指纹（与维护者主页双渠道逐字核对）→验 tag 签名→附件与已验签克隆树逐文件比对→安装，任一步不一致停。
- 中危 13 CI 签名门禁验强推改写后的全历史（中段未签名提交也红），首推只验 HEAD 并警告；钥匙轮换顺序（旧钥匙签追加新行）与首次引入口径写入 CONTRIBUTING 与维护者签名文档，并有真 git+真 SSH 签名样本覆盖。
- 中危 14 安装路径文档补齐：sshd 改绑 tailnet（含旧 ListenAddress 累积处理与新连接验证）、status/audit 判读指南、repair 章节、sudo 用法全仓一致；英文 README 安全章节与中文对齐（验签/改绑/判读/repair）。
- 低危：`lock --dry-run` 过期/损坏 pending 只报告且明说正式 lock 先回滚可继续（不再报「将被拒绝」假阴性），仍只读、退出码非零；uninstall 不论状态记录有无都停孤儿 timer/worker（他处同名不碰，停后仍在场 fail-closed）；poison 报错一次列全跨作用域肇事文件/键（上限合并、去重、修净不挂旧定位），孤儿扫描竞态收紧；tailscale facts 地址先校验形态再规范化（畸形一律 facts_error 不进 tailnet_ips，v6 展开形规范化去重）。
- 测试：check.sh 10 文件 3651 条断言通过、0 失败、2 跳过（新增 tests/test-round27.sh 171 条；单跑约 18 分 37 秒，套件负载敏感口径不变）。ShellCheck 0.10.0（CI 钉版；本机系统版为 0.9.0，验证用钉版二进制）按 README 命令分块验证零告警：run.sh+scripts 组、.github/scripts 组、tests 逐文件；tests/test-firewall-guard.sh 全文件在沙箱 6GB 内存上限下 OOM（与前几轮同口径），本轮该文件新增段单独检查通过，未冒充全量单次运行。
- 真机未验（不变）：真实 Tailscale 登录新会话 confirm、systemd timer 实际触发与 transient 文件原文、重启重应用、真实 cloudflared、Docker 重启规则持久性、外部端口扫描；release/CI 新门禁未在 GitHub 上实际跑过。poison 出口维持 A（披露拒绝 confirm），B 待维护者拍板。

### 修复（第二十六轮审计）

- H1 `tvm uninstall` 双后端残留门：任一后端有 TSM 锁定残留、仅 INPUT 策略 DROP 或无法判定（工具缺失且无从未用过证明）一律拒绝并指引先 unlock，确认前后各查一次；清单与实际删除逐项对齐（配置/日志/锁文件/目录保留明说），全局入口只删与安装器 wrapper 逐字节一致者，状态/快照最后删。
- H2 `lock --dry-run` 只读：pending 过期只报告不触发回滚、不写任何文件；预检与正式 lock 共用同一清单（后端工具、IPv6 无 ip6tables、本后端残留、快照可行性、路径形态/可写、锁忙、poison/nohup 降级），降级退出码非零不报全部通过。
- transient 豁免收紧：`@` 形态必须带逐字重复 argv0（无重复时 -i 被吞作 argv0 不豁免），空 ExecStart= 只许在精确行之前。
- poison 肇事归属按来源文件记录（标量覆盖/列表累积），跨扫描旧定位清除，scope 目录/文件/格式异常带定位；扫描缓存同步缓存肇事原因。
- `tvm repair` 状态矩阵：rollback-failed/损坏/未锁定明确拒绝；pending 查 deadline/systemd 可用/timer 存活/规则完整性，漂移或 timer 死亡按 bootcheck 口径重应用+刷新证明+按剩余时间重新武装（deadline 不延长）；confirmed 先重应用后补装 unit、任一失败不放弃另一项；无 systemd 降级退出码 1。repair/uninstall 入配置损坏恢复降级名单。
- Docker 网桥集精确比对进 audit 与 lock_intact：锁后新网桥未纳入、已删网桥 RETURN 残留、重复网桥均判不完整并指引 repair 纳入/清除。
- 100.64 fallback 归属查 tailscaled 状态：Stopped/NeedsLogin/离线不判 tailnet，Running 且在线才认。
- release.yml 防 clobber：已发布 Release/预存附件拒绝、tag 须在 main、发布前跑 ShellCheck 与全套测试、上传不 clobber、回下载附件集合精确比对；CI 签名门禁验 push 区间全部提交（allowed-signers 取 push 前树）、版本一致性检查；CONTRIBUTING 写明本地合并逐提交签名纪律。
- README 安装照做：依赖安装命令、克隆发布 tag（未发布明说预发布试用）、sudo 流程、附件校验命令与 SHA256SUMS 同渠道局限披露、卸载口径与代码对齐、支持矩阵标注双机口径日期；验收节真实主机名脱敏（git 历史未改写）。
- 低危：specifier 依赖键延后展开（User 顺序无关）、User/Group=0 归一 root、%g 已知 User 候选、$HOME root 特例；check.sh 断言下限/skip 上限/文件数下限；test-round25 假绿断言修复。

- 测试：check.sh 9 文件 3480 条断言通过、0 失败、2 跳过（新增 tests/test-round26.sh）；ShellCheck 0.10.0 分块验证零告警（test-firewall-guard.sh 沙箱内存 OOM，与前几轮同口径，未冒充全量单次运行）。套件负载敏感：并发负载下曾出现偶发 FAIL，单跑全绿。

### 修复（第二十五轮审计）

- transient 序列化形态接受：systemd 写 transient unit 的空 ExecStart 重置行 + `ExecStart=@/usr/bin/env "/usr/bin/env" "-i" ...`（@ 前缀、argv0 重复、逐 arg 引号）按 argv 语义解析后与生成命令逐项比对，值钉死不放宽；白名单补 Slice（仅默认 slice）、WorkingDirectory（仅 /、/root）、Environment（仅生成全集赋值）、Nice/CPUWeight/IOWeight 阈值、StandardOutput/Error 不阻塞去向、KillMode、TimeoutStopSec、SourcePath、RefuseManualStart/Stop、Install WantedBy 等保守兼容键，逐项论证见代码注释。fixture 按 systemd 序列化语义构造，真机 transient 原文仍待抓取核对。
- specifier 语义修正：%u/%g 未知取 root、%h 未知取 /root、%s/%H/%l 中性，仅 %q（pretty hostname 可任意设置）保留候选；同文件 User/Group 已知仍取其值，显式克隆仍命中。普通 unit 不再因 %u/%H 误报毒化。
- 新增 `tvm repair`：confirmed 后开机 unit 缺失/损坏补装、规则漂移重应用；pending 只补装不代替 confirm。audit 指引与实际一致。
- poison 报错打印肇事文件/段/键/值；放宽无害全局键（RefuseManualStart/Stop 布尔两值、DefaultStandardOutput/Error=null、LogNamespace），逐项论证见代码注释。
- Docker 网桥收窄：`br-+`/`br-*` 通配改为锁网时枚举现存 `br-<12 位小写十六进制>` 网桥逐条生成规则，审计同口径；锁后新建 Docker 网络须 `tvm repair` 纳入（fail-closed）。100.64/10 监听按 tailscale0 实际地址集复核归属，非归属降级 public。非 Docker 转发（ip_forward 开且无 Docker 网桥）lock 前警告。
- `lock --dry-run` 同口径前置预检（状态门/另一后端门/ExecStart/Tailscale 前置），未过退出码 1；只读命令非 root 明说结果可能不完整并指引 sudo；README 补 Ubuntu sshd socket activation 具体步骤。
- 新增 `tvm uninstall [--yes]`：锁定中拒绝并指引先 unlock，清单式清理计时器/开机 unit/状态/快照/基线/全局入口，明说不删程序目录/配置/日志/WebDAV 数据与 sshd/面板绑定。安装路径指引写入 help。
- 版本单一数据源：TSM_VERSION 只读仓库根 VERSION 文件，消除双处硬编码；升版 0.1.0 全仓一致。签名自更新未启用时明说手动升级路径，不假装可用。

- 测试：check.sh 8 文件 3396 条断言通过、0 失败（新增 tests/test-round25.sh 46 条）；ShellCheck 0.10.0 分块验证零告警（test-firewall-guard.sh 沙箱内存 OOM，与前几轮同口径）。

### 开源文档与 CI

- 新增 SECURITY.md（GitHub 私密报告渠道）、CONTRIBUTING.md、README.en.md 英文摘要；README 重构安装/支持矩阵/升级/卸载章节并删除自用表述。
- 新增 release.yml（tag 触发、验签 fail-closed、tarball+zip+SHA256SUMS、回下载校验）；CI 改固定 runner 矩阵（ubuntu-24.04 + ubuntu-22.04）；新增 Issue/PR 模板。
- 版本号由 0.0.0 升为 0.1.0。

### 已知边界（不变）

- 真实 Tailscale 登录 confirm、systemd timer 实际触发、重启重应用、真实 cloudflared 未真机验证；签名自更新未启用；poison 出口 A；DHCP/ICMPv6 必需回包为例外。

## v0.0.0 第二十四轮审计修复（2026-12-16，版本号不变）

- M1 transient 豁免形状值钉死：env 赋值须与当前配置逐项相等且齐全（PATH 钉死集、HOME=/root、TSM_* 与当前值比对、TSM_TEST_MODE 仅测试模式且为 1），env/bash/manager 路径钉死（/usr/bin/env、钉死目录 bash 或裸名经钉死 PATH、$TSM_SCRIPTS_DIR 下 manager），无 env 形态不再豁免；timer 须恰有一次 OnActiveSec 且有界（1s..86400s），无 On* 键/999d 不豁免。时长解析支持复合与长单位名，TimeoutStartSec=5min 等序列化等价形态兼容。
- M2 bootcheck pending 重应用耗时扣除：武装前以当前时刻重算 remain 并复检 deadline，已到期直接回滚，不用旧 now 武装过期窗口。
- M3 Exec 克隆判定整类补齐：%q pretty hostname 候选展开、%d credentials 目录含 unit 名展开、systemd 目录变量（$CREDENTIALS_DIRECTORY/$STATE_DIRECTORY/$RUNTIME_DIRECTORY/$CACHE_DIRECTORY/$LOGS_DIRECTORY/$CONFIGURATION_DIRECTORY）按 unit 名合成候选，$USER/$LOGNAME/$HOME 同文件 User 已知时合成。
- 中低：Environment/EnvironmentFile 展开延至文件解析完（User/Group 顺序无关，与 Exec 同口径）；target 层引号依赖 Wants="emergency.target" 与通用路径统一剥引号 fail-closed 判定。
- 低危：ND 白名单与生成口径对齐（ND 须 fe80::/10 源）、WebDAV denylist 补 .git/.svn/.hg/.terraform/*.tfstate/1-panel 段、配置 BOM 首键、tsm_strip_ctrl 去 CR/LF、tsm_canon_path 回退不展开 glob 且 realpath 失败回退、coreutils 预检、DNAT 报告提取 --dports/--to/--to-port、WebDAV loopback 只报注意不报正常、df -hP、stop_timer argv token 边界、DOCKER-USER -N 失败校验、README DHCP 例外与 ShellCheck 分块提示。
- 测试：check.sh 7 文件 3352 条断言通过、0 失败、2 跳过（skip 行不计入 ok 断言数，环境相关：本机有 tailscale 跳过无地址断言、root 下跳过不可读断言；不同环境断言数与 skip 数会变，比较时须同口径）。ShellCheck 0.10.0 分块等价验证零告警（沙箱内存受限，test-firewall-guard.sh 全文件单跑 OOM，新增段单独检查通过，其余文件逐个通过；不冒充全量单次运行）。真机边界不变（真实 Tailscale 登录 confirm、systemd 实际触发与 transient 文件实际落点形态、重启恢复、真实 cloudflared 均未真机验证）；poison 出口维持 A（披露拒绝 confirm）。

## v0.0.0 第二十三轮审计修复（2026-12-16，版本号不变）

- stop_timer 竞态：cmdline 非空中间态（exec 完成前）也短重试再判 PID 复用，不再放过计时器；真复用进程不误杀。
- 恢复计划重建 DOCKER-USER：快照记录链锁前存在时先重建空链，锁定期间链被删后 unlock/回滚可自愈，不再半失败进 rollback-failed。
- cloudflared unix-socket 三形态同 --url 降级：--unix-socket cmdline、TUNNEL_UNIX_SOCKET/TUNNEL_BASTION/TUNNEL_HELLO_WORLD 环境、顶层 unix-socket:/hostname: 键；整类补 originRequest proxyType: socks 与 service unix+tls: 身份判定。
- 依赖/Unit 值 C 转义解码后判定（Wants=emergency\.target、Unit=tsm-guard-rollback\.service 等），与 Exec/Environment 同口径。
- transient window 豁免形状收紧为白名单：ExecStart 精确自有形态、ExecStartPre/User=nobody/Condition*/timer 延迟键等一律不豁免。
- specifier 保守候选展开补 %u/%g/%H/%l/%s/%h（同文件 User/Group 已知取其值，未知取候选组合），grep 预筛同步 tvm-manager.sh 与全部 specifier。
- 低危：wants 链接目标逐一配对、lock deadline 武装后复检、开机 unit 安装 fsync、confirm 在 systemd 不可见且计时由 systemd 武装时拒绝、drop-in 符号链接目标祖先链信任、confirm 基线读取信任、EnvironmentFile 注册上限 overflow fail-closed、JoinsNamespaceOf 触发、悬空 tvm.conf 符号链接拒绝加载、KeyExpiry 显式 null 与省略同义。
- 测试：check.sh 7 文件 3305 条断言通过、0 失败、2 跳过（本机 root + 有 tailscale，断言数环境相关），耗时约 11 分 43 秒；ShellCheck 0.10.0（README 命令）零告警。此前双机「3228 条、0 失败」为双机环境结果，本机复跑基线曾 3225 ok / 2 FAIL（stop_timer 竞态），本轮已修复并真绿。真机边界不变（真实 Tailscale 登录 confirm、systemd 实际触发、重启恢复、真实 cloudflared、transient 文件实际落点形态均未真机验证）；poison 出口维持 A（披露拒绝 confirm）。

## v0.0.0 Linux 双机实测兼容修复（2026-12-13，版本号不变）

- 支持发行版将 `env`/`bash` 安装为符号链接的布局，修复 Ubuntu 26.10 的 Rust coreutils `env` 被误判不可信、导致锁网与回滚计时无法启动的问题。
- 链路逐段检查 root 属主、目录与目标写权限，并限制链接跳数；可写中转目录、非 root 链接、可写目标、悬空与循环链接仍拒绝。manager 脚本继续拒绝符号链接。
- 移除 `iptables-save`/`ip6tables-save` 不支持的 `-w 5` 参数，修复真实防火墙交叉采集失败；保留执行超时与采集失败时的拒绝逻辑。
- 兼容 nft 1.1.6 将 `ct state established,related` 输出为 JSON `op: in` 加状态数组的形式；仍对照具体状态内容，否定匹配和状态变更不会被当成相同规则。
- 兼容 nft 省略 ICMPv6 冗余 `meta l4proto ipv6-icmp` 条件的实际输出，修复正常锁定与 hold 表被误判不完整的问题；IPv6 来源和类型白名单仍保留。
- 两台 Ubuntu 26.10 测试机均通过 44 项隔离环境集成检查，覆盖新旧入口与配置兼容、生产信任预检、真实 iptables/nftables 规则应用与恢复、他人规则保留、过期状态回滚及 nohup 定时自动回滚。宿主防火墙前后对比一致。
- 双机完整 Linux 回归均通过：每台 7 个测试文件、3228 条断言通过，0 失败，退出码均为 0。全量回归后再次核对宿主防火墙保持一致，原 SSH 会话保持连接。
- 全部 21 个 Bash 文件在两台通过语法检查；本地 ShellCheck 0.10.0 warning 级全量检查无告警。真实 Tailscale 登录与新 SSH 会话确认、systemd 实际触发、实际重启恢复和真实 cloudflared 隧道仍未验证。
- 修复 guard 测试夹具无条件 `chown` 导致 GitHub 普通用户环境提前退出的问题：root 环境继续构造非 root 文件，普通用户使用自己创建的文件，保留原有信任与防截断断言。双机分别以 root 和普通用户执行夹具专项检查，每种身份 11 项均通过。
- guard 的交互会话计时测试显式使用 session scope cgroup 夹具，避免受 CI runner 所在 systemd service 影响；生产路径沙箱选项测试显式保留测试模式。service cgroup 与 `INVOCATION_ID` 拒绝分支继续单独验证，生产信任与计时防护逻辑不变。双机分别以 root 和普通用户执行专项检查，每种身份 29 项均通过。

## v0.0.0 快捷命令更名（2026-12-13，版本号不变）

- 全局快捷命令改为 `tvm`，同步更新帮助、运行提示和文档示例。已有安装更新仓库后运行 `sudo bash ./run.sh help` 即可安装新入口。
- 主入口、公共库和配置模板分别更名为 `scripts/tvm-manager.sh`、`scripts/tvm-common.sh` 和 `scripts/tvm.conf.example`；加载检查、回滚启动、测试和 CI 同步更新。
- 新安装默认配置为 `/etc/tailscale-vps-manager/tvm.conf`；新文件不存在时继续读取旧 `tsm.conf`，显式 `TSM_CONF` 覆盖保持有效。旧脚本路径保留受信任转发入口，旧版 systemd 服务和现有 `tsm` 快捷命令仍可启动；旧/新回滚进程和 transient unit 形态均可识别。
- 状态、防火墙表链、systemd 单元和 WebDAV 用户/数据目录名称保持兼容；安装器不删除已有的 `tsm` 入口，也不再创建该入口。

## v0.0.0 审计问题修复（2026-12-13，版本号不变）

- Tailscale 密钥过期：兼容上游关闭过期后省略 `Self.KeyExpiry` 的 JSON。仅在状态为 Running、Online 且含有效 tailnet IP 时归一化为已关闭；显式 null/空值、类型异常、有限过期时间及不完整状态仍拒绝锁网。
- nft 转发审计：公网 `fwd/dup` 不再因 TSM INPUT/FORWARD 锁定完整而降为“已阻断”，包括 ingress 直接转发、间接跳转、与 NAT 同行及另一后端的转发规则；无法解析的规则明确报告无法判定。普通 Docker DNAT 的锁定提示保持不变。
- SSH 绑定校验：同时检查 `sshd -T` 和实际监听，要求地址、端口与 sshd/sshd-session 进程匹配；配置未重载但仍公网监听判不合规，无匹配监听或采集失败报无法判定。仅 systemd 持有的 socket activation 监听不自动认定为 SSH，需要人工核对或使用 Tailscale SSH。
- 新增 `tests/test-audit-fixes.sh`，自动纳入 `tests/check.sh`；修正原有测试的模拟监听夹具。真实 Linux 锁网、systemd 回滚和重启恢复仍须测试机验收。
- 本次验证：专项回归 65 条断言通过；全部 Bash 脚本语法检查通过；修改的脚本及测试通过 ShellCheck 0.10.0 warning 级检查。原有配置/审计测试在 Windows Git Bash 下因符号链接及 Linux 工具/系统接口差异中断，未取得完整 Linux 回归通过结果。

## v0.0.0 第二十二轮审计修复（2026-12-12，版本号不变）

第二十二轮审计（高危 0、中危 10）修复，未经真机验证的边界不变。

- 7 引号名 @引用全位置指纹对齐：匹配字段（含 != 形与集合元素）、concat 匹配引用、vmap/map verdict、queue map、NAT map（含 concat 键、redirect/snat 槽位、标量 @目标）全部认 @占位符并还原，JSON 侧 norm_map/jump 目标同口径；篡改引用名仍检出，foreign 合法引号名规则不恒红楔死。
- 1 specifier 展开建模：%p/%P/%i/%I/%n/%N/%f/%j/%J 按 unit 名上下文展开，接入 Exec（变量替换前）、Environment（类型层/manager 延至 Exec 上下文）、Wants 等依赖键、Timer/Socket/Path 的 Unit/Service、EnvironmentFile 路径（类型层/模板/前缀转 wildcard 候选）；grep 预筛同步认 specifier，纯 %p 克隆判不就位，具体 unit 安全形态与 vendor 模板 %I 不误报。
- 6 transient 豁免收紧到自有形态：transient 目录 + 名字正则 tsm-guard-rollback-window-<ts>-<pid>[-retry].(service|timer) + 普通非 symlink 文件 + nlink=1 + 内容形状（timer Unit 指向同名 service 或缺省、service ExecStart 自有 bootcheck 形态且无 rollback/指向本项目依赖）；异名 timer、自有名指向规范、window service 执行 rollback、空后缀、symlink、硬链接不豁免；timer 存活只认自有形态。H1 主形态保留。
- 2 grep 预筛认 = 两侧空白与 BOM 赋值行（ExecStart = … $CMD、Environment =、赋值行首/键后 BOM）。
- 3 注释块续行语义：通用触发/drop-in collect/自有 window 形状解析器均按 systemd 语义忽略续行后注释块并拼接逻辑行，注释内 token 不误报。
- 4 EnvironmentFile shell 式解析：\- 反斜杠转义、行尾续行、多行单/双引号与拼接、行首注释、行内 # 为值；wildcard 路径 glob 注册匹配全集（上限 64）。
- 5 EnvironmentFile/Environment 合并优先级按 systemd 来源顺序：file:drop-in > file:本体 > env:drop-in > env:本体 > env:manager，EnvironmentFile 覆盖 Environment 与指令先后无关；层内候选全集保守判定取舍明说。
- 9 引号 LOCK/FWD 跳转恢复/清理出口：残留清理与恢复计划接按位置删除 INPUT→TSM-LOCK、DOCKER-USER→TSM-FWD（恢复另接 FORWARD→DOCKER-USER 引号清理），只删引号/精确无条件跳转，不碰他人条件引用，unlock 后不留引号跳转楔死再锁。
- 10 强代理名单补 clash/clash-meta/mihomo/ssh/autossh/nps/npc/ssserver/sslocal/trojan-go（sing-box/xray/v2ray/trojan/hysteria/frpc/frps 原已在名单）；ingress 指向其 loopback 端口面板已发现/未发现两分支同判无法判定；ssh 客户端转发监听入名单，sshd/sshd-session 服务端豁免不误判；brook/tuic/realm/naive 等小众或通用词名未纳入，枚举边界明说。
- 8 未知 statement 嵌套 fail-closed：动态 set/meter 内嵌未知 kind、elem 注解未知字段、对象顶层未知字段、implicit 内层与 JSON 字符串 expr 未知词均给 stmt:<kind> 标记两侧对齐，合法嵌套不误标。
- 低危：游离引号合法前置补 tunnel 声明全形带上下文；denylist 补 api-key/apikey、auth.json、clash/mihomo 段名；unix socket 变体 1-panel/vw/bw 缩写 token 身份判定（21-panel/preview 等不误报）。
- 测试：check.sh 5 文件 3130 条断言通过、1 条跳过（无 tailscale 机器 3131 条，root 环境个别不可读断言另跳过，断言数环境相关）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（systemd specifier/EnvironmentFile 合并与 transient 落点、nft 真实渲染与引号名形态、cloudflared 实际进程形态均未真机验证）。

## v0.0.0 第二十一轮审计修复（2026-12-12，版本号不变）

第二十一轮审计（高危 1、中危 8）修复，未经真机验证的边界不变。

- H1 transient window 自毒化豁免：/run/systemd/transient 内自有 window 名 unit 文件本体定向豁免通用触发扫描（confirm 复检/uninstall/window bootcheck 不再被自有计时 unit 判 poison/残留，confirm 不再恒拒）；该目录内规范名遮蔽、window 前缀 drop-in 与依赖条目照查，其他目录 window 文件仍计残留；扫描缓存注释与失效口径同步修正（豁免使结论对自有 window 增删不变）。
- 1 Exec 克隆别名三形态：Exec 值 C 转义解码（\xHH/\uXXXX/八进制等）后判 token、token 集补 _guard-rollback、Environment 赋值注册表+变量替换判定（同文件/跨文件/类型层/manager/EnvironmentFile，按 systemd 合并优先级、候选全集保守判定）；grep 预筛同步放宽，子串与安全值不误报。
- 2 -.mount 加入 global_units 整文件检查（Requires 真生效）；generator 输出目录内的 -.mount 为 fstab generator 合法产物豁免，其余目录照判；init.scope 整文件惰性保持排除，注释区分依据。
- 3 JSON 未知 statement fail-closed：未知/未处理 kind 给 stmt:<kind> 存在性标记不静默忽略；ct count/meter/动态 set 内嵌状态语句（quota/ct count/timeout+limit 变体、五种 JSON 形态）文本/JSON 两侧同 token，合法构造不恒红、meter 条件 drop 不与裸 drop 碰撞。
- 6 foreign comment 摘要对齐：表级/链级 comment 属性行摘要跳过与 JSON 对齐，他人表/链带 comment 不再恒 BAD 楔死；表内 meter 对象行入白名单（渲染形态推测明说）；tsm 链 comment 仍判 BAD 走漂移重建。
- 5 标识符字符集统一加 / 与 \：引用正则/lookbehind/DNAT 边收集/map elements 全覆盖，jump ns/chain、vmap @ns/map、queue map @ns/counter 两侧一致，公网 DNAT 不漏报；CIDR/rate/log prefix 路径里的 / 不误吞。
- 4 match left 种类补全：tcp option/sctp chunk/dccp option/rt/ipsec/ct 方向两侧同 token，ipsec/ct 方向/rt 内层 saddr/dport 不被普通字段捕获冒充。
- 7 顶层键修饰形态：flow/块式键前锚点/标签/显式键修饰剥离后判定（覆盖 token/url/warp-routing/bastion 全部 wanted 键），flow 段解析失败一律 unclassified 降级，转义引号键检测容忍修饰前缀；正常锚点在值侧不误报。
- 8 ingress 链式代理与 unix socket 身份：ingress 本地目标端口与强代理/docker-proxy 监听端口（任意绑定类别）重合降级无法判定；unix socket 路径含 1panel/vaultwarden/bitwarden 同口径警告；普通应用 ingress 不误报。
- 低危：ingress service: hello-world 连字符形态同口径降级；denylist 补 gh/doctl/fly/deploy_key/wg0.conf/keyfile/age-identity（普通名不误拒）；文档计数口径修正。
- 测试：check.sh 5 文件 2917 条断言通过、1 条跳过（无 tailscale 机器 2918 条，root 环境个别不可读断言另跳过，断言数环境相关）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（transient 文件落点、systemd 转义/变量展开、nft 真实渲染与动态 set JSON 形态、cloudflared 实际进程形态均未真机验证）。

## v0.0.0 第二十轮审计修复（2026-12-12，版本号不变）

第二十轮审计（高危 0、中危 13）修复，未经真机验证的边界不变。

- 1 drop-in 解析器 NUL fail-closed：收集器入口文件含 NUL 直接判危险（target.d Wants/slice MemoryMax/manager CapabilityBoundingSet 三例），所有走 collect 的层同口径，与触发解析器对齐。
- 12 顶层路由键检测起始形态分类：剥 BOM、统一缩进块映射、锚点/标签 flow 与单独占行、flow 合并键、flow 平标量撇号不吞段；无法归类的顶层起始形态一律无法判定，正常块式/flow 配置不误报。
- 6 指纹未捕获 match/limit/quota 存在性标记进 extra（键级）：条件终结 drop 与无条件 drop 不再碰撞假绿，已捕获字段不重复标记；比较值/运算符/同键次数不进指纹，取舍明说。
- 2 通用触发扫描补 target/slice 本体与 *.target.d/*.slice.d 及类型层 target.d/slice.d，uninstall 不假成功。
- 3 Exec 克隆别名只认 _guard-bootcheck 独立 token 即判触发（改脚本名/变量形态命中，子串形态不误报）。
- 4 冲突 denylist 补 soft-reboot.target、systemd-soft-reboot.service、systemd-exit.service、umount.target、runlevel0/1/6.target 别名名，final/sleep/factory-reset.target 评估后纳入。
- 5 精确层补 -.mount/init.scope 特殊 unit 的 drop-in 作用域与依赖目录（整文件覆盖不纳入，理由明说）。
- 7 命名引用 lookbehind 扩排除 [A-Za-z0-9_@.-] 前置：@my-counter/jump my-counter/@a.comment 不截断恒红，裸 log/counter/comment 仍剥除。
- 8 reject with icmp/icmpv6 type 尾巴不再被匹配字段误捕，匹配字段+reject 双形态对齐。
- 10+11 转义引号正则改 "([^"\\]|\\.)*"（漂移 comment 与引号跳转清理两处同修），表级 comment 漂移整表重建，规则尾 comment 不删表。
- 9 implicit chain 两侧解析：jump { … } 内层逐条进指纹并记 implicit 标记，JSON 字符串 expr 走同一 token 化，DNAT 内层收集报 scope；内层顺序不区分、vmap 值内 implicit 未单独抽，残口明说。
- 13 bastion/socks5/hello-world/quick-tunnel 模式同 --url 降级无法判定（cmdline flag、配置顶层同名键、ingress service: bastion/socks-proxy、originRequest bastionMode；显式 false 除外，取值位置不误报）。
- 低危：就位扫描作用域缓存/去双扫（写后失效、作用域外现扫，bootcheck pending 三遍降两遍）；HOME 未设守卫；warp 嵌套 enabled 关闭不豁免；含 NUL 配置降级无法判定且 grep 噪声不泄漏 stderr；文档计数口径修正。
- 测试：check.sh 5 文件 2767 条断言通过、1 条跳过（无 tailscale 机器 2768 条，root 环境个别不可读断言另跳过，断言数环境相关）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（systemd drop-in/别名合并、nft 真实渲染与 implicit chain JSON 形态、cloudflared 实际进程形态均未真机验证）。

## v0.0.0 第十九轮审计修复（2026-12-12，版本号不变）

第十九轮审计（高危 0、中危 12）修复，未经真机验证的边界不变。

- 1 类型层补全：socket/path/mount/automount/swap/device/scope 的 .requires/.upholds/.wants 依赖目录与 .d drop-in 作用域纳入判定（段头/已知键/列表空值表同步补全，[Scope] 资源键与 [Slice] 同表值感知，[Device] 未知段 fail-closed）；新类型段已知键非空值默认危险（枚举式口径），mount.d 全局策略类可能判 poison 走降级，取舍明说。
- 2 .wants 冲突条目判定 + denylist 扩电源类 service（systemd-poweroff/reboot/halt/kexec/suspend/hibernate/hybrid-sleep/suspend-then-hibernate、emergency/rescue.service），.wants/.upholds 统一判冲突条目（普通 enable 条目不全判），vendor/generator 豁免同步不放行。
- 3 依赖条目 entry-name 先判再叠加链跟随：条目名是本项目/冲突 unit 时链指向他人、悬空、成环均判不就位/计残留，uninstall 不假成功。
- 6 hold 引号跳转清理接上：撤 hold 先按位置删剥 comment 后逐字相等的引号 hold 跳转（重应用/残留清理/恢复共用），他人条件引用仍保留空链；完整锁定集+引号 hold 跳转重应用后收敛，不再 BAD 恒假退避楔死。
- 9 nft 结构漂移整表重建枚举补全：链 comment 属性、regular chain、错 hook/错 type/priority/policy 异常均 hold 罩护下整表删重建；规则尾 comment、set 对象、链缺失不删表；forward policy 非 accept 审计不判 BAD、重应用规范化。
- 10 顶层路由键 token:/token-file:/warp-routing: 与 url: 同等降级（引号键、显式键、换行值、flow 顶层均认，空/null 不降级，warp 显式关闭豁免）；只报键名不输出 token 值。
- 12 --help/-h/--version/-v 任意 flag 位置出现不算绑定降级无法判定（显式 =false/=0、取值位置字样、隧道名 help 不误报）。
- 11 绑定核配置新鲜度：配置 mtime 晚于 cloudflared 进程启动（改配置未重启、旧 ingress 仍暴露）降级无法判定，时刻取不到 fail-closed，多进程任一过期降级；mtime 被回拨保留的编辑查不出、无内容变化 touch 降级至重启，保守取舍明说。
- 4 硬链接/拷贝/模板拷贝别名：异名 service/timer 硬链接 dev+inode 精确检出，逐字节拷贝与 Exec* 跑 _guard-bootcheck/依赖键指向本项目的内容面检出；脚本名与子命令同时改名且内容已改的拷贝、不可读纯拷贝查不出，边界明说。
- 5 通用触发解析器剥 BOM 正常判定，含 NUL 文件 fail-closed 判触发。
- 7 NAT concat 目标分量指纹两侧对齐：分量级规范化（字面量/map/set/range/prefix/numgen/hash 内容级，字段分量同降 * 但保留个数与位置），JSON concat 整体形与分槽形同 token，篡改仍检出。
- 8 queue 目标名 @counter/@log/@comment 不截断指纹（verdict 尾巴切分排除 @ 前缀）。
- 低危：cloudflared 已知 flag 表补官方现行 flag（dns-resolver-addrs/edge-bind-address/log-directory/output/disable-path-normalization）；denylist 补 gcloud/.azure/rclone.conf；warp-routing/environ 不可读用户面明说无法判定（非 root 审计 root 进程该项长期无法判定须 root 重跑）；菜单 [8] 退出码取最大值聚合不被 plan 覆写降级；guard 测试伪造 ticks 偏移按 uptime 自适应（低 uptime 前提失效修复）。
- 测试：check.sh 5 文件 2591 条断言通过、1 条跳过（无 tailscale 机器 2592 条，root 环境个别不可读断言另跳过，断言数环境相关）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（systemd 类型层/drop-in 合并、nft 真实渲染、cloudflared 实际进程形态均未真机验证）。

## v0.0.0 第十八轮审计修复（2026-12-12，版本号不变）

第十八轮审计（高危 0、中危 11）修复，未经真机验证的边界不变。

- 6 NAT/queue 命名 map 与字段表达式目标指纹对齐：dnat/redirect/queue 的命名 map（@a/@p/@q）与字段表达式目标（dnat to ip saddr 等）文本/JSON 两侧 token 对齐，命名形进回归；字段表达式目标两侧同降 *（与 mangle/fwd 口径一致，不区分具体字段）。
- 1 default.target/别名废除 basename 口径：readlink -f 解析路径须落在 systemd 搜索目录全集内，搜索路径外同名伪造文件判危险/不认别名。
- 2 通用触发扫描补别名链跟随、socket Service= 触发键、Unit = 空白变体，残留/uninstall 不假成功。
- 4 vendor/generator .requires 豁免收窄：条目不在冲突 target denylist、解析 basename 与条目一致、解析路径位于 generator 输出/vendor 目录内，三者同时满足才豁免。
- 10 cloudflared 绑定只认 tunnel … run 形态：ingress validate/access tcp 等非 run 子命令、flag 取值位置的 --config 字样不算绑定；--url/--hostname（含 TUNNEL_URL/TUNNEL_HOSTNAME 环境）出现无法判定；名单外未知 flag fail-closed。
- 11 进程枚举完整性：tunnel_report 传真实运行证据；comm 不可读/为空计数且有运行证据时降级无法判定；枚举边界明说（comm 改成其他可读名字的隧道进程与无关进程不可区分、hidepid/容器 pid 命名空间枚举不完整查不出）。
- 7 scope IPv4-mapped 前缀剥 ::ffff:、前缀减 96 走 IPv4 分支，::ffff:100.64.0.0/96 等宽前缀不误降级，解析不了的 mapped 形态按 public。
- 9 nft 漂移确定性出口：tsm 表 dormant/未知链/链 flags offload 判不完整，重应用 hold 罩护下整表删重建，不无限退避楔死；foreign 保护不变。
- 3 .upholds 冲突 target 条目（emergency/shutdown/电源系列）判危险，与 drop-in Upholds 口径一致。
- 5 lock_uptime_ticks 与 lock_epoch 年龄交叉校验，相差 >60s fail-closed 拒绝 confirm（容差内伪造不在拦截范围，明说）。
- 8 comment 同形伪造收窄：自有关键行含引号参数直接 BAD 且重应用删除重插自愈；DNAT scope 降级且行含引号参数降注意不报正常；非关键行合法引号 comment 不误报。合法带 comment 的自有跳转行先判 BAD、重应用后收敛，合法引号 comment 的 tailnet DNAT 降注意，为既定取舍。
- 低危：environ 扫描超 4096 条截断 fail-closed 报无法判定；denylist 补 bit-warden/serviceaccount 连写同族；顶层 url: 与干净 ingress 并存降级无法判定（url: null 不降级）；文档「一律」绝对化表述收窄、枚举边界明说。
- 测试：check.sh 5 文件 2369 条断言通过、1 条跳过（无 tailscale 机器 2370 条，root 环境个别不可读断言另跳过，断言数环境相关）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（systemd 别名/drop-in 合并、nft 真实渲染、cloudflared 实际进程形态均未真机验证）。

## v0.0.0 第十七轮审计修复（2026-12-12，版本号不变）

第十七轮审计（高危 1、中危 12）修复，未经真机验证的边界不变。

- H1 依赖目录三层补全：类型层（service/timer/target/slice.requires）、连字符前缀层（multi-.target.requires 等）、别名层（扫描指向相关 target/default/slice/tsm unit 的别名 symlink 及其精确/前缀层 .d/.requires/.wants/.upholds）纳入判定，目录信任同步覆盖；.wants/.upholds 条目不全判，vendor/generator .requires 豁免收窄到可解析的合法形态。
- 1 空赋值 no-op 键补 Before/After/OnFailure/OnSuccess/JoinsNamespaceOf/RequiresMountsFor，先毒化后空值不洗白。
- 2 confirm 新连接 uptime 域证明：state 新增 lock_uptime_ticks，sshd 进程 starttime ticks 直接同域比较，不经 btime；墙钟前跳/回拨不能把旧会话冒充新连接，lock_boot_epoch 合理性校验，旧 pending 降级另须元组不在基线。
- 3 相关 target 补齐开机事务 target（network-pre/local-fs-pre/nss-lookup/time-set/getty/machines/cryptsetup/veritysetup/integritysetup 等）；system-update/initrd 系列明确不纳入（离线升级/initramfs 事务，纳入误报发行版原件）。
- 4 交叉校验 RHS 引用相等比较，JSON 摘要中的 * 不再作 glob 配平；make_fwd 切分与字段表达式解析同批对齐。
- 5/6 指纹 mangle 两侧 token 形对齐（exthdr/raw payload、命名值键/协议表补全），复杂 mangle 值只消费完整表达式不吞后续语句，集合内 notrack 接口名不当 action。
- 7 fwd/dup 引号 dev 带上下文合法化，与 scope 去引号口径一致。
- 8 DNAT/fwd scope 前缀宽度校验（127.0.0.0/7、100.64.0.0/9 等宽前缀不降级），nft eth0 入接口不被 daddr 私网降级，与 iptables 对齐。
- 9 osf name+version 完整形合法化，--genre 上下文扩 ! --genre 与 --ttl 前置，防同形尾巴。
- 10 cloudflared 配置不可读/非普通文件/空/无 ingress 段降级无法判定，与 tunnel_report 口径一致，不报面板合规。
- 11 运行中 cloudflared 与被核对配置绑定：读 /proc cmdline 核对全部进程显式 --config 与被核对文件一致；token/token-file/环境 token/未显式 --config/实际配置不一致/cmdline 不可读一律无法判定且不泄露 token。未显式 --config 的默认配置隧道亦降级，须显式 --config 或控制台核对。
- 12 未发现面板分支同样查 cloudflared 运行+配置缺失/无法绑定/不可核实，降级无法判定；绑定成功仍不猜测端口。
- 低危：通用触发 unit（异名 socket/path/timer 的 Unit= 指向 tsm service、异名别名 symlink）扫描；synproxy 参数两侧同不进指纹、TEE 转发不在 DNAT 解析范围，文档明说；denylist 补 vault-warden/wireguard/headscale/service-account.json；文档对齐。
- 测试：check.sh 5 文件 2214 条断言通过、1 条跳过（无 tailscale 机器 2215 条）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（systemd 别名/drop-in 合并、nft 真实渲染、cloudflared 实际进程形态均未真机验证）。

## v0.0.0 第十六轮审计修复（2026-12-12，版本号不变）

第十六轮审计（高危 1、中危 7）修复，未经真机验证的边界不变。

- H1 target 层 drop-in 覆盖补全：target.d 通用目录、default.target.d、带连字符 target 前缀目录（multi-/network-/local-/remote-/time-.target.d）、rescue/emergency/shutdown.target.d 扫描；相关 target/slice/default 的 .requires 依赖目录任一条目按 Requires 等价物判不就位（.wants 是正常 enable 机制不全判，vendor/generator 输出目录豁免避免 fstab/cryptsetup 合法条目误报）；shutdown.target 纳入整文件覆盖/遮蔽与 essential 冲突判定。毒化配置此前判安全确认放行锁网跨重启，现 confirm 前披露拒绝。
- 1 依赖类键与 Sockets 空赋值 no-op：Wants/Requires/Conflicts/Before/After/OnFailure 等依赖键与 Service:Sockets 空赋值不清空先前累积值（systemd 文档语义），先毒化后空值不再洗白；普通列表（Environment 等）空值清空语义不变。
- 2 confirm 新连接证明同域时钟比较：state 新增 lock_boot_epoch（btime+uptime+1 的 boot 时钟域，pending 保留、重应用刷新），sshd/sshd-session 进程启动时刻与之同域比较，锁前墙钟回拨不能把旧会话洗成新连接；无 lock_boot_epoch 的旧 pending 另须元组不在基线内。tailscaled 仍基线元组判定。
- 3 依赖目录/generator 目录空目录信任检查：相关 target/slice/default 与 tsm 前缀 .wants/.requires/.upholds 依赖目录、generator 可执行文件目录做链信任检查，777 空目录判不就位。
- 6 cloudflared 配置缺失降级：配置路径缺失先探测已知默认路径集（/etc/cloudflared、/usr/local/etc/cloudflared、/var/lib/cloudflared、~/.cloudflared、/root/.cloudflared、/home/*/.cloudflared），仍缺失且面板已发现、cloudflared 在运行时 vhm 报无法判定 rc=1 并明说非默认路径/远程管理、ingress 无法本地核查，未运行不降级。
- 7 ingress 默认端口：service 无显式端口按 scheme 补默认端口（http/ws=80、https/wss=443）参与面板交叉核对与 Vaultwarden 判定；显式非法端口、裸 IPv6、tcp/ssh 等不补，显式端口优先。
- 4 ct helper 带上下文合法化：对象体 `type "x" protocol tcp [l3proto ip]` 全形放行，裸 `type "x"` 后接 accept 等同形尾巴仍判可疑；osf name、iptables --genre 同类带上下文放行。
- 5 action 类 expr 指纹与 fwd/dup 报告：fwd/dup/flow add（flow offload）/ct helper set/mangle/notrack/动态 set add/update 捕获进文本/JSON 内容指纹（复杂值降级口径两边同规），外部可达链 fwd/dup 按转发发布报出（scope 与 DNAT 同口径，output/dead chain 不报）；NETMAP/tproxy/ebtables/XDP 仍不在范围内，文档明说。
- 低危：TimeoutStartSec/TimeoutSec=infinity 或超 3600s 判危险；同名 tsm-guard-rollback.socket/.path 纳入遮蔽/残留/卸载判定；check.sh 逐文件汇总 ok/FAIL 断言数，退出 0 零 ok 断言判失败（提前 exit 不静默通过）；文档对齐。
- 测试：check.sh 5 文件 1985 条断言通过、1 条跳过（无 tailscale 机器 1986 条）；ShellCheck 0.10.0（README 命令）零告警。真机边界不变（systemd 语义、nft 真实渲染、cloudflared 实际行为均未真机验证）。

## v0.0.0 第十五轮审计修复（2026-12-12，版本号不变）

第十五轮审计（高危 3、中危 9）修复，未经真机验证的边界不变。

- H1 Restart 安全表删 on-abnormal：只认 on-failure（on-abnormal 只在信号/超时/watchdog 重启，非零退出不重试，pending 永不回滚）；always 成功也重启成环同样不认。
- H2 CapabilityBoundingSet 值感知：空值重置为空集判危险，非空含 CAP_NET_ADMIN 安全、不含/去除/未知 token 危险，多次赋值按 systemd 合并语义（正向 OR、~ 去除、~ 全集）判定，service/manager 两层同理，判定不再倒置。
- H3 filter 规则集校验与空链豁免接游离引号检测：含内嵌未转义引号的关键行（伪造首跳/终结 DROP/白名单/空 hold 豁免）报 BAD，合法引号 comment/string/log-prefix 不误报；残留/快照/恢复/foreign goto 侧含引号自有链引用按无法判定 fail-closed。游离引号合法位置扩表带上下文：ct helper、netdev hook device、socket cgroupv2、命名 counter/quota 等放行，同形内嵌段尾巴不成绕过。
- 1 跨作用域空值重置建模：StartLimitIntervalSec/Type/Restart/RestartSec/RestartPreventExitStatus/TimeoutStartSec/TimeoutSec/Timer On*/Unit/AccuracySec/WantedBy/CapabilityBoundingSet 等空值清掉 unit 钉死值判危险；Environment/RestartSteps/RandomizedDelaySec 等重置后重试语义仍在不误报。
- 9 面板端口×ingress 交叉核对：cloudflared ingress（含 catch-all/path-only、前导零端口）指向本机/内网/tailnet 主机的实际 1Panel 端口报警告 rc=2，配置不可靠解析（重复键等）无法判定；指向其他公开应用/公网主机同端口/配置不存在不降级，不因 cloudflared 存在本身降级。
- 3 confirm 校验新连接：锁规则应用后捕获已建立连接基线 + lock_epoch 阈值，sshd 进程启动时刻须晚于锁网时刻、tailscaled 元组须不在基线内，conntrack 旧会话不算数，与 README 对齐；旧 pending 无证明拒绝；基线捕获失败 lock 立即回滚；pending 重应用刷新证明。
- 4 开机 unit 去 After=network-online/tailscaled 与 Wants=network-online 依赖：重应用/回滚不需网络就绪，消除重启暴露窗口。
- 2 /usr/local/lib/systemd/system 整文件覆盖/mask/default.target 纳入检查（管理员本地 unit 目录，优先级高于 /usr/lib）。
- 5 误报收窄：硬化键显式关闭/空重置、Environment=TZ 等安全全局策略、StandardInput=null、UnsetEnvironment、错段已知键/无关段不判 poison；加载器变量（LD_*/GLIBC_*/MALLOC_*，大小写敏感、引号值内字样不冒充）仍危险。
- 6 drop-in 空目录与祖先信任检查：777 空 service.d/system.conf.d/名下目录判不就位，可写祖先能新建作用域目录同样判危险；可信空目录不误报。
- 低危：User/Group/SupplementaryGroups 大小写敏感；Exec 预检查属主/mode/符号链接信任；flock 缺失明确报错不伪装锁忙；route_localnet 披露；强代理名单补 pomerium/oauth2-proxy；denylist 补 kubeconfig/sshkey 连写形态；README 补 webdav check 用法。
- 测试：5 文件 1816 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 1817 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第十四轮审计修复（2026-12-12，版本号不变）

第十四轮审计（高危 1、中危 13）修复，未经真机验证的边界不变。

- H1 引号串内嵌未转义引号伪造 DNAT：token 级游离引号检测，iptables `--comment "x" -i tailscale0 "y"`、`--string "x" -j OUTPUT "y"` 与 nft `log prefix "x" iifname tailscale0 "y"` 形态 fail-closed 报无法判定/public，不报 tailnet、不藏匿；跳转边收集全部 -j/-g 目标。合法多引号参数不误报。与合法规则逐字同形的内嵌段单行文本不可区分，nft 靠 JSON 内容指纹兜底，iptables 为已知残口（注释明说）。
- 11 WebDAV 内容扫描移出每次配置校验：配置校验只查词法 denylist 与信任，内容扫描只在 `webdav plan` 与新增显式 `webdav check` 时做，数据目录正常增长（超条目/深度上限、存 backup.zip）不砖 status/audit/confirm/tunnel/vhm；扫描整场超时与清单字节上限，超限 fail-closed。
- 1 列表型安全值 tab 切分、续行并入判定：`DefaultEnvironment=FOO=bar \` 续行藏 LD_PRELOAD 检出，target Wants/Conflicts tab 分隔引用检出；注释/空行不置续行语义保留。
- 2+5 poison 降级明说 confirm 必然被拒、只能试运行到自动回滚（不放行，产品出路待维护者拍板）；误报收窄：同名 drop-in mask/空文件/安全文件覆盖、跨文件合并后值覆盖/空值重置/列表清空按 systemd 语义判定，安全表扩百分比限额/oomd/timer 精度/service.d 硬化常见键。
- 8 dormant 多 flag 口径对齐：重应用删表识别 `flags dormant, owner;` 等多 flag 形态，与 audit 假锁判定一致。
- 9 锁定完整与 DNAT 注意解耦：Docker DNAT 注意时 tailscaled 41641 不恒报暴露，guard 一致性只看规则集 rc。
- 3 slice/target 整文件覆盖/mask、default.target 指向核对判不就位。
- 4 全局 drop-in 属主/mode/符号链接目标信任检查，777/非 root 属主判危险。
- 6 window retry 保留 StartLimitIntervalSec=0；7 ExecStart 的 env/bash/manager 可执行性武装前预检，失败拒绝武装/锁网不假绿。
- 10 跨后端 foreign DNAT 补查：另一后端无 TSM 残留也查 DNAT，锁定完整报注意解锁即暴露，未锁报暴露，采集失败无法判定。
- 12 面板反代名单扩 envoy/kong/apisix/varnish/squid/stunnel/ngrok/cloudflared/nc 等强代理/隧道名单，private/bridge 绑同样降级；面板已发现时公网通用运行时（python3/node 等）与未知进程同样无法判定（误报取舍明说），未发现时通用运行时不降级。
- 13 tunnel 本地/内网形态补全：0.0.0.0、inet_aton 十进制/八进制/十六进制回环、IPv4-mapped 回环、host.docker.internal、docker 网关、私网/tailnet 地址、单标签容器短名等 :8080 报注意，端口提取统一 authority 口径路径冒号不错位。
- 低危：denylist 文件名变体补（id_rsa_old/.envrc/*.db-wal 等）；tunnel 重复键/tab 缩进报无法判定；配置路径尾斜杠规范化接受；CI ShellCheck 下载 sha256 校验（固定值经两个独立来源交叉核对，非官方随附值，升级须重新核对）；audit 查 guard 计时器存活；指纹 set/map 名 counter 与引号链名恒红修复。
- 测试：5 文件 1716 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 1717 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第十三轮审计修复（2026-12-12，版本号不变）

第十三轮审计（高危 1、中危 10）修复，未经真机验证的边界不变。

- H1 nft dormant 表假锁：`table inet tsm` 带 `flags dormant` 时基链未注册、锁定实际不存在，规则集校验与 lock_intact 判不完整（此前诚实文本即可假锁全绿）；重应用在 hold 保护下先删 dormant 表再重建（dormant 表旧链内容未经求值，直接 add 激活会短暂挂上未知链），删表/list 失败 hold 留位重试。依据本机 nft(8) Table flags；list 渲染形态与去 dormant 语义真机未验。
- 1 类型 drop-in 解析器注释续行：注释/空行不置续行标志，`# comment \` 不再吞下一行危险键/段头；段头恰为已知段名，段外键/未知段/畸形段头一律判危险。
- 2 危险键扩全+未知键保守：NetworkNamespacePath/Slice/LoadCredential/CPUAffinity/StopPropagatedFrom/ManagedOOM*/Personality/RestrictFileSystems/NFTSet/BPFProgram/DelegateControllers/资源调度命名空间凭据同类键入集，部分值感知（安全全局策略不误报）；未知键/未知段保守判不就位走 poison 降级 nohup 并明说，安全面是值感知表枚举、非 denylist 外默认放行。
- 3 manager/slice 层：boot unit/window transient/nohup 一律 `env -i` 显式全集环境（DefaultEnvironment 的 TSM_STATE/BASH_ENV/LD_PRELOAD 不进）；window timer 钉 AccuracySec=1s/RandomizedDelaySec=0；system.conf 主文件+system.conf.d、slice.d/system.slice.d 等纳入核对。
- 4 依赖目录与 target 层：.wants/.upholds 与 .requires 同等检查（精确/前缀/window）；multi-user/basic/sysinit 等 target drop-in 核对 Conflicts 等毒化；残留查异名 target 链接指向 tsm unit，uninstall 不假成功；规范 enable 链接不毒化自身判定。
- 5 DNAT scope 剥引号：nft log prefix 与 iptables --string 引号内容不伪造 tailnet 来源、不劫持边收集首个 -j，scope/proto/dport/dest 只认剥引号后的独立 token。
- 6 指纹规范化恒红构造：比较运算符、concat 匹配、集合/map 元素 timeout/expires/comment/counter、queue 形态、reject with icmpx、vmap symhash/jhash/fib 键，文本/JSON 两侧对齐，内容级对照与重复声明 fail-closed 不削弱。
- 7 denylist 子项敏感文件名：authorized_keys/.env/私钥/token/vault.db/dump.sql/wallet/certs 等与顶层同一名单，顶层/中间段/子项/链接目标共用，大小写不敏感。
- 8 子项符号链接扫目标子树：递归扫链接目标（深度/条目/跳数上限、防环、find 出错 fail-closed）；bind mount 只按名扫描、硬链接别名不做 inode 比对，限制明说并给人工核对方法。
- 9 配置路径信任复检：配置文件给出的 WEBDAV_DIR/cloudflared 配置加载后重做专用用户信任检查（属主/权限/符号链接/祖先/类型），plan 直调复检；恢复降级重置 cloudflared 配置路径默认值。
- 10 面板反向代理：openresty/nginx/caddy/socat 等公网监听存在时面板合规结论降级无法判定（ss 看不到上游），同端口明说形态一致；面板本体公网仍报不合规。
- 低危：nohup 查 /proc/self/cgroup 的 .service 分量、wait 有界回收、lock 文案量化回滚时刻（deadline+1s 精度+等锁 30s+退避至 3600s）、ss 空输出 fail-closed 确认、文档「全深度扫描」改有界递归口径、CI 固定 ShellCheck v0.10.0。
- 测试：5 文件 1447 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 1448 条，断言数环境相关），全套连跑三遍全绿查 flaky；ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第十二轮审计修复（2026-12-12，版本号不变）

第十二轮审计（高危 0、中危 10）修复，未经真机验证的边界不变。回滚保证三打穿点优先。

- 1 window transient unit 前缀 drop-in 全层级：tsm-guard-rollback-*.{service,timer}.d 任一目录存在判不就位（此前 tsm-guard-rollback-window-.service.d 放 ConditionPathExists 可使自动回滚永不发生而判定全绿）。
- 2 .requires 依赖目录：全部搜索目录查精确名/前缀/window 的 .requires 条目，任一判不就位并计残留。
- 3 类型 drop-in 危险键扩全：After/Before、BindsTo、SuccessExitStatus、StandardInput、TemporaryFileSystem、UnsetEnvironment、RandomizedDelaySec 等 tier-1 整键入集；NoNewPrivileges/PrivateTmp/ProtectSystem/ProtectHome 值感知（安全值不误报、路径敏感同值判 poison）；Limit* 阈值判定。解析器修 BOM/CRLF/续行绕过。
- 4 start_timer poison 降级：boot unit 因 drop-in/遮蔽安装失败时不武装同源 transient timer，降级 nohup 并警告；非 poison 失败照常武装。
- 5 nohup 真武装：spawn 前查 nohup 存在、后查存活非僵尸且 cmdline 属 worker；INVOCATION_ID 非空（service cgroup）拒绝假武装走 Restart 重试。
- 6 残留语义：只认 unit 文件/wants/名下 drop-in（含 window/.requires），全局类型 drop-in 不计残留，unlock 不因全局 service.d 永不报成功；uninstall 幂等。
- 7 nft 指纹规范化两侧对齐：reject with/queue、集合数值排序、iifname+oifname 分别捕获、vmap 全 verdict 对、redirect to :端口、icmp/icmpv6 type、meta l4proto 集合、dnat map、表/链 flags、log prefix 引号串剥除；fail2ban 式复合规则集文本/JSON 摘要一致进回归。第十一轮 H1 内容级对照不削弱。
- 8 DNAT hook 锚定：只从 type … hook … 行取首个，log prefix "hook output" 不劫持。
- 9 WEBDAV_DIR denylist 收口：段名小写化、分隔符 token 匹配（含大小写/点数字后缀/缩写变体）、子项全深度扫描（深度/条目上限、find 出错 fail-closed）、子项符号链接解析目标；安全说明写明 denylist 为枚举式非完备。
- 10 面板校验残口：已发现分支同样处理 docker-proxy 公网转发；ss 保留全部进程名逗号拼接任一命中（audit parse + vhm-link + webdav 状态）；面板名大小写不敏感。
- 低危：boot unit 钉 TimeoutStartSec=300/StartLimitIntervalSec=0/PATH、timer 钉 AccuracySec/RandomizedDelaySec=0；ss 空输出 fail-closed；README 审计轮数更新为十二轮；update 骨架信任子串判定标注不可沿用。
- 测试：5 文件 1168 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 1169 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第十一轮审计修复（2026-12-12，版本号不变）

第十一轮审计（高危 1、中危 4）修复，未经真机验证的边界不变。

- H1 nft JSON 计数对照可配平伪造：文本与 JSON 摘要升级为内容级对照——逐链按序输出每条规则语义指纹（verdict/jump/goto/dnat 目标、iifname/oifname、ct state、l4proto、sport/dport、saddr/daddr、icmpv6 type），重复表/链/map/set 声明一律 fail-closed；真实 eth0 accept 藏进伪造段不计数区再补白名单行配平的构造进回归测试，audit 与 lock_intact 均检出。测试 JSON 样本换真实 expr 形态。
- 中危 1 前缀/类型 drop-in 漏检：tsm-.service.d/tsm-guard-.service.d/tsm-.timer.d/tsm-guard-.timer.d 前缀目录任一 conf 判不就位；service.d/timer.d 类型目录解析内容核对危险键（Condition/Exec/User/Restart/Environment/Timer 键等），无害全局策略不误报，不可读/无法解析 fail-closed。
- 中危 2 nft DNAT 可达性漏 vmap：解析全部 jump/goto 目标（匿名 vmap 多目标）与命名 map/set elements，规则 vmap @name 引用展开为可达性边。
- 中危 3 WEBDAV_DIR denylist 同类漏口：通用备份目录（backups/backup/*-backup）、敏感后缀变体（vaultwarden-data/pgdata/tailscale-state/etcd 等段名规则）、敏感子树祖先方向（已知敏感路径与本项目状态/仓库祖先拒绝，已存在目录扫两层子项名含敏感段拒绝）。
- 中危 4 vhm 面板校验非 root 部分可见假干净：面板未发现且存在进程名不可见（-）的监听报无法判定；已发现面板但另有不可见监听同样无法判定。
- 低危：generator 最高优先级目录 /run/systemd/system-generators 入清单、任意名 generator 已知限制文档明说；残留判定查低优先级同名 unit 与 wants 链接、uninstall 残留报错；unlock 成功路径 unit 卸载失败返回 1 不假成功；Environment= 引用不转义 $（$$ 仅 ExecStart）；stop_timer cmdline 空短重试防 fork/exec 竞态误判 PID 复用；tunnel path-only 无 service 不静默丢弃；unit 搜索路径清单进测试逐项核对。
- 测试：5 文件 972 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 973 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第十轮审计修复（2026-12-12，版本号不变）

第十轮审计（高危 0、中危 5）修复，未经真机验证的边界不变。

- 1 unit 遮蔽搜索路径补齐：按 systemd unit-paths 全集（system.control、transient、attached、generator、/usr/local/lib 等）查高优先级同名 unit 遮蔽与各路径 drop-in，遮蔽存在 install 拒绝、判定不就位、uninstall 报残留；generator 目录同名文件同样判遮蔽。unit 文件 mode/属主校验（组/他人可写、生产模式非 root 判不就位）。
- 2 nft 第二数据源：nft list 文本与 nft -j list ruleset JSON 对照表集/链集/hook/policy/priority/逐链规则数/DNAT 数，audit 与 guard lock_intact 接入；平衡引号换行 comment 伪造 tsm 锁定段/藏 DNAT 检出报 BAD/不完整。JSON 不可用（旧 nft 不支持 -j、python3 缺失、JSON 畸形）fail-closed，不退回单数据源报 OK；不一致重试一轮防采集漂移。前提：nft 文本原样渲染 comment 引号/换行（真机未验）。
- 3 goto 判定贯通残留/恢复侧：residual_present/active、restore_verify、snapshot 残留检测统一识别 goto 自有链（含空 HOLD/DOCKER-USER），与 audit 口径一致；重应用遇 foreign goto 给确定性终局码 2 不退避楔死，明说人工删除 goto。
- 4 tunnel hostname 裸 null/~/Null/NULL 按 catch-all 判定（指向 Vaultwarden 警告），引号 "null" 为字面主机名；null 无 service / service 为 null 报无法判定不静默丢弃。
- 5 WEBDAV_DIR denylist 补敏感子树：/var/lib/tailscale（节点私钥）、本项目状态目录与仓库（动态路径）、cloudflared、postgresql/mysql/mariadb/redis/mongodb、vaultwarden/bitwarden/1panel 常见路径、/var/backups 等拒绝生成 chown/暴露计划。
- 低危：none/noop 终态开机 unit 残留卸载；systemd quote 转义 $；_guard-* 多余参数报错 64；交叉校验 save 采集加 -w 5；WebDAV 状态进程名精确匹配（rclone-evil 不报正常）；my..dir 合法目录名不误拒；文档对齐（unit 判定宣称范围、catch-all 宣称、已知限制补 NETMAP/tproxy）。
- 测试：5 文件 923 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 924 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第九轮审计修复（2026-12-12，版本号不变）

第九轮审计（高危 0、中危 11）修复，未经真机验证的边界不变。

- M1 开机 unit 就位判定假绿：install 与判定共用生成器、全文逐字节比对，额外指令（ConditionPathExists/ExecStartPre/User/Restart 后行覆盖）、drop-in 覆盖、符号链接 unit、wants 链接指向他人一律判不就位；install/uninstall 写返回值全查、装后复检；bootcheck confirmed/pending 查 unit 并补装，补装失败退避重试不报成功。
- M2 unlock 重启重锁陷阱：已知后端已撤销但另一后端无法判定/状态写失败时推进到不重锁中间态（停计时+卸开机 unit、状态保留待重试），明说重启不会重应用与出路；卸 unit 失败明确警告陷阱并给手动 disable 出路。双工具要求保留，仍不报完全成功。
- M3 unlock 交互提示移出单实例锁：通用确认/整表明说/fallback 预确认全在拿锁前；拿锁后复检扫描签名，提示期间模式切换/残留新出现释放锁重新确认（最多 5 轮），执行阶段绝不提示。
- M4 无限重试副作用有界：确定性失败（foreign 表、快照无/坏）终局码 2 不重试留状态告警，瞬时失败保留 pending 退避重试；真退避 RestartSteps/RestartMaxDelaySec 至 3600s（nohup 翻倍有上限）；日志 1MiB 轮转保留 3 代；恢复取证文件只留最新 5 份。
- M5 平衡引号换行 comment 伪造段：第二数据源交叉校验（iptables -S 与 iptables-save -t 表 -c 对照文法/链声明集/策略/逐链规则数），audit filter+nat、残留检测、快照、恢复校验、guard lock_intact 全接入，不一致 fail-closed。前提：iptables -S 原样渲染 comment 引号/换行（真机未验）。
- M6 空链豁免只认 -j：-g goto 引用自有链豁免失效、规则集校验一律报 BAD。
- M7 坏 hold 重建顺序：恒先 flush 重建落终结 DROP 再插跳转（已在首位原地 flush），flush/建链失败绝不插跳转，accept-all 坏 hold 不被激活；推翻第七轮「先插跳转」。
- M8 tunnel catch-all/path-only 条目不静默丢弃：计数展示，指向 Vaultwarden 警告、真实服务注意、http_status 终结规则正常。
- M9 tunnel 锚点/标签占行尾、缩进转义键等合法 YAML 形态报无法判定，不捏造正常行；与测试断言对齐。
- M10 WebDAV 默认布局不砖非恢复命令：validate_environment 对 TSM_WEBDAV_DIR/TSM_CLOUDFLARED_CONF 改专用用户属主检查（root 或 tsm-webdav/cloudflared、不可组/他人写、非符号链接、类型检查），生产模式属主场景进测试。取舍：cloudflared 配置属主为普通用户仍拒绝。
- M11 WEBDAV_DIR 敏感子目录集拒绝：家目录及其下、.ssh/.gnupg/.aws/.kube/.docker 组件、/var/lib/docker 等子树、/var/www 子树；plan 入口复检。
- 低危：own-backend nft 解锁一律整表明说确认；lock 立即回滚卸 boot unit；bootcheck 重应用后复验 lock_intact；DNAT scope 收窄（lo/回环目标/仅 OUTPUT 本地代理/死链不报，源限定仍 public）；localhost 型 Vaultwarden 未配 TSM_VW_PORTS 时 8080 报注意；纯 Tailscale SSH 无 sshd 不误诊；webdav plan 查节点在线；安全说明断言数更新；已知限制补 macvlan/Funnel/SCTP 与 localhost 查不出边界。
- 测试：5 文件 859 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 860 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第八轮审计修复（2026-12-12，版本号不变）

第八轮审计（高危 0、中危 11）修复，未经真机验证的边界不变。

- M1 unlock 快照成功后另一后端 nft 整表删除无明说确认：清理含 nftables 整表删除且未经明说确认时拿锁后补确认或拒绝重跑，提示期间模式切换同理；通用解锁确认不算整表确认，拒绝则未做任何变更。
- M2 恢复降级路径过路径信任检查：unlock/bootcheck/rollback 路径变量白名单+信任检查（属主/权限/非符号链接/父目录链），不过者重置默认值；日志不跟随符号链接；默认与合法自定义路径不误拒。
- M3 bootcheck 持久失败重试兜底：boot service/window timer 去 StartLimit 上限，rc=1 无限退避重试不静默放弃重应用，rc=2 终局不重试；nohup worker 默认无限重试。代价：长期故障每 30/60s 一条日志。
- M4 另一后端二进制缺失按无法判定：lock 拒绝、unlock 不报完全成功、audit 报无法判定；规则不随二进制消失。行为变化：首次 lock 须 iptables 与 nftables 工具都在，除非状态与快照证明另一后端从未用过。
- M5 nft hold 白名单认真实渲染 priority filter - 20 与 -y 形态 priority -20，复用不再恒删表重建；测试样本换真实 nft list 形态。
- M6 换行 comment fail-closed：未闭合 comment/异常续行在 DNAT 审计、残留检测、规则集校验、快照解析四处统一报无法判定/拒绝，绝不静默放行。
- M7 空 TSM-LOCK/FWD/DOCKER-USER 他人引用与 hold 同等豁免并提示，restore_verify/audit/lock_intact/残留检测不恒假、不拒绝再锁；链非空仍严格。
- M8 tunnel 合法 YAML 静默漏检：hostname 计数大小写不敏感；大小写键/显式键/转义引号键/block scalar/合并键/锚点别名等无法可靠解析形态报无法判定。
- M9 service 指向 Vaultwarden 容器名识别：service 主机名段含 vaultwarden/bitwarden（大小写不敏感）警告，路径含该词不误报。
- M10 htpasswd 独立目录 /etc/tsm-webdav（750 root:tsm-webdav、文件 640），父目录 /etc/tailscale-vps-manager 保持 root:700 不破坏 allowed_signers 信任检查（700 下子目录专用用户不可达，故不用子目录）。
- M11 TSM_WEBDAV_DIR 规范化后比较宽目录集，/srv/、/srv/.、//srv、/opt/ 等尾斜杠/点/双斜杠绕不过。
- 低危：状态路径是目录/字符设备/符号链接报 unknown 不读成 none；boot unit ExecStart 确切校验不止子串；audit 无 systemd 时 confirmed/pending 报不跨重启注意；nft 深度计数剥引号内容；快照元数据只认头段防证据段 comment 冒充；nft 审计校验 priority；v6 tailnet WebDAV plan 方括号；WebDAV 状态核对监听进程名；update 骨架不假报已启用；文档对齐（双后端工具依赖、htpasswd 布局、重试语义）。
- 测试：5 文件 658 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 659 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第七轮审计修复（2026-12-12，版本号不变）

第七轮审计（高危 1、中危 13）修复，未经真机验证的边界不变。

- H1 IPv6 启用但 ip6tables 缺失时重应用静默假成功：重应用计划与 guard 重应用与锁网快照同等校验，明确失败留 bootcheck 重试/告警；仅 IPv6 禁用且无 ip6tables 才合法跳过 v6。
- M1 nft hold 复用改结构化白名单：awk 逐条校验 table/chain/hook/priority -20/policy drop/规则白名单/tailscale0 放行（校验函数与计划行同源），子串计数废除；eth0 accept、priority 异常、comment 凑数样本进测试。
- M2 DNAT 解析剥 comment：iptables 先剥 -m comment/--comment 段再判入接口/目标，nft 先剥 comment "..." 再判 hook 与花括号深度；规则集/残留/快照判定同样剥 comment，伪造样本进测试。
- M3 hold 重建窗口收紧：iptables 跳转先插父链首位（insert 失败旧链/旧跳转保留）再 flush 立 DROP 并去重跳转；nft forward hold 链先建。
- M4 unhold 他人引用保留空链（与残留清理对齐），不 -F && -X 楔死；audit/lock_intact/恢复校验对保留空 hold 只提示不恒假，活动 hold 仍报红。
- M5 DNAT 目标私网不报正常：private-dst 报注意（上游 NAT 可能公网发布），nft 标签按 scope 修正。
- M6 unlock 对另一后端无法判定不报成功（无残留与清理后两处）；audit 显式指定后端也查另一后端残留（二进制不存在时跳过）。
- M7 lock 前查另一后端残留，有残留/无法判定拒绝并指引 unlock，不覆盖原快照。
- M8 unlock fallback foreign 保护：快照显示他人同名 nft 表拒绝残留清理整表删除；nft 残留清理整表删除 table inet tsm/tsmhold 前单独明说并确认，默认拒绝。
- M9 恢复路径路径白名单收紧：宽目录本身（/var、/home、/srv、/opt 等）、敏感文件（authorized_keys 等）、.ssh 下一律拒绝或重置，state_init/环境校验/恢复降级同等生效；合理子目录放行。
- M10 tunnel 引号键/冒号前空格等合法 YAML 写法归一解析，hostname 计数同步，解析不了/部分漏检报无法判定。
- M11 WebDAV plan 校验地址类别（只许 tailnet）、查 facts_error、地址字符白名单防 ExecStart 注入、DNS 名校验。
- M12 WebDAV plan 默认布局可运行：htpasswd 目录 750 root:tsm-webdav、文件 640 root:tsm-webdav，专用用户可穿越只读。
- M13 Tailscale 体检降级退出码非零：Running 但离线/无 tailnet 地址/密钥过期未关闭 rc=1。
- 低危：stop_timer 先捕获 kind/pid 再写状态（confirm/unlock）；audit 查 boot unit 存在与内容、confirm 复查内容；状态 BOM/空值/backend 大小写规范化；write_state/快照符号链接目标拒绝；配置畸形行警告；TSM_WEBDAV_DIR 系统关键/宽目录拒绝；facts falsy 类型不兜底；救援路径文档提醒 disable unit；三处测试分支补真断言（flow 部分漏检、WebDAV UDP rc、plan facts 地址路径）；测试 grep -m1 防 SIGPIPE 偶发。
- 测试：5 文件 505 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 506 条，断言数环境相关），ShellCheck 0.10.0 warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第六轮审计修复（2026-12-12，版本号不变）

第六轮审计（高危 1、中危 14）修复，未经真机验证的边界不变。

- H1 无 ip6tables 时重应用计划生成恒失败：计划末尾 `tsm_have ip6tables && ...` 短路返回 1 导致重启后锁定不恢复；改 if 结构，计划生成函数显式 return 0，全仓扫同类模式。加 reapply 无 v6 回归测试。
- M1 hold 复合行失败掩盖：hold 建立/撤销改 && 串联，任一步失败整行失败；nft 撤 hold/删表区分表不存在与删除失败，不再 `|| true` 掩盖。
- M2 hold 复用校验：跳转须在父链首位、链内容全白名单、终结 DROP 收尾、含 tailscale0 放行才复用，否则重建（先立 DROP 再插放行，fail-closed）；audit 对 iptables/nft hold 残留报红。
- M3 nft list 失败区分表不存在与权限/超时失败（无法判定），残留检测、恢复校验、删表计划与 iptables 分支对称。
- M4 DNAT 假阴性：否定匹配（! -i tailscale0、! -d tailnet 网段）按公网发布；scope 同时看入接口与目标，仅限定 tailnet 目标报注意；nft 无条件 dnat/redirect 与 regular chain DNAT 不漏报，output 链跳过。
- M5 foreign 保护全程：恢复检查含 tsmhold 表，重应用前 foreign 检查，同名他人表不自动 flush/delete。
- M6 残留检测双后端：unlock/audit 在 backend=auto 或已知后端时一并查另一后端残留；仅 INPUT 策略 DROP 链已删时 unlock 明说可能是管理员策略再确认清理。
- M7 rollback-failed + 无/坏快照出路：unlock 快照不可用/恢复失败再确认转残留清理；他人条件跳转引用自有链时保留空链（无锁定效果）不删他人规则，清理后校验无实际锁定效果才报成功。
- M8 状态键名规范化：键大小写/空格变体正常读出，不读成 none 绕过 fail-closed；值含 = 不截断。
- M9 window transient unit：唯一 unit 名、StartLimit 上限（旧 systemd 不认时去属性重试）、重武装只停旧 timer 不停 service，不自杀不无限重试。
- M10 恢复路径环境收口：unlock/bootcheck 降级时路径变量逐个校验，系统关键路径重置默认值；state_init 对全部可写路径做同样拒绝。
- M11 数值环境变量白名单：TSM_ROLLBACK_RETRY_MAX/SEC、TSM_PLAN_TIMEOUT 校验范围后才进算术/sleep/timeout，算术注入不执行。
- M12 facts 畸形 fail-closed：JSON/字段类型严格校验，畸形报 facts_error 不报密钥过期已关闭；所有值剥控制字符，DNSName 换行不伪造 TSV；锁前校验 tailnet 地址类别。
- M13 tunnel flow 式 YAML：flow 条目解析（含一行多条目），部分漏检（hostname 数多于路由数）报无法判定不报正常。
- M14 自定义路径跨重启：非默认 TSM_STATE 等路径写入 boot unit Environment 与 transient timer --setenv。
- 低危：audit 查 DROP 位置（放行在终结 DROP 后报红）；恢复校验查 HOLD 残留；confirm 写状态前最后复查 deadline；write_state/快照 mv 后 fsync 失败只警告；help/version 多余参数报错；菜单动作失败退出码保留；配置为目录明确报错；打印剥终端转义；WebDAV 同端口 UDP 不报正常；README 救援路径与依赖清单对齐。
- 测试：5 文件 437 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 438 条，断言数环境相关），ShellCheck warning 级零告警（命令见 README 开发一节）。

## v0.0.0 第五轮审计修复（2026-12-12，版本号不变）

第五轮审计（高危 2、中危 11）修复，未经真机验证的边界不变。

- H1 confirm 管道 SIGPIPE：ss 匹配函数命中后读尽 stdin，不再提前 return；连接多的机器（ss 输出 >64KB）confirm 不再被 pipefail 141 恒拒。回归测试含 >64KB 首行命中样本。
- H2 状态/规则脱节死角：unlock 在 none/unlocked/rolled-back 时查实际规则，有残留锁定规则按快照或无快照清理计划清理（删本项目链/跳转/hold，无快照时 INPUT 策略恢复 ACCEPT 并在确认提示明说），无残留才无操作成功，无法判定拒绝报成功；audit/lock 指引统一指向 tsm unlock。
- M1 写状态返回值全查：confirm 先写 confirmed 成功再停计时，unlock 先写 unlocked 成功再停计时/卸 unit，lock/bootcheck 各写点显式查；写失败明确报错不假成功。
- M2 tailscaled 未运行时 `tsm tailscale`/`tsm webdav plan` 明确报错，不再被 set -e 静默杀死（facts 缺键全防护）。
- M3 nft 残留/foreign 表：快照时 inet tsm/tsmhold 已存在拒绝锁网；快照含 foreign tsm 表拒绝自动整表删除。
- M4 ip6tables 缺失且 IPv6 禁用时计划/快照/恢复不生成 v6 命令，lock 可用；IPv6 启用缺 ip6tables 仍拒绝。
- M5 python3 依赖声明：锁网硬依赖（解析 online/密钥过期），缺失锁前明确报缺依赖；fsync 优先 python3、无则 sync、皆无拒绝锁网。README/安全说明已声明。
- M6 重应用 flush 窗口：规则不完整时先立 fail-closed hold 链/表（TSM-HOLD/TSM-HOLD-FWD、nft tsmhold）再重建自有链、最后撤 hold；中途失败 hold 留在位，恢复/残留清理负责撤 hold。
- M7 bootcheck 终局失败退出码 2（RestartPreventExitStatus=2 + StartLimit 上限），瞬时失败 1 重试，不再无限重试环。
- M8 计划逐行执行超时（默认 30s/行）且子进程关闭单实例锁 fd 9；nohup 回滚 worker 等锁/瞬时失败重试。
- M9 deadline 合理性上限：远未来 deadline 视为损坏按过期回滚，confirm 拒绝，audit 报不一致。
- M10 形似损坏状态统一出路：pendingX 各命令按过期回滚/指引 unlock，confirmedX 明确指引核查后修正 status 再 unlock；状态解析重复键取最后一行、status 大小写规范化。
- M11 confirm 复查 boot unit：systemd 环境缺失补装失败拒绝确认；无 systemd 明确警告锁定不跨重启。README 跨重启表述加条件。
- 低危：状态/锁等可写路径拒绝系统关键目录（/etc 等）；help/version 不被坏配置挡；多余参数报错；WebDAV 表述对齐（只绑 tailnet 地址、计划为打印文本不生成文件）。
- 测试：5 文件 376 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 377 条，断言数环境相关），ShellCheck warning 级零告警。

## v0.0.0 第四轮审计修复（2026-12-12，版本号不变）

第四轮审计（高危 3、中危 11）修复，未经真机验证的边界不变。

- H1 监听审计 collect/parse 对齐：collect 改 `ss -tulnp` 一次采集，parse 兼容无 Netid 列形态（LISTEN/UNCONN 行首）；采集行数与解析行数不一致报无法判定。此前真机公网暴露恒报「无监听」，面板校验同病。审计 nat 采集补 `-w 5`。
- H2 单实例锁引用计数 + 操作返回释放 + 菜单每轮迭代清理：菜单锁网后新连接 confirm 不再被菜单进程挡住。
- H3 guard 恢复路径（bootcheck/rollback/unlock）不依赖配置校验：配置写错时降级继续，backend/deadline 以状态文件为准，非恢复命令仍严格。
- M1 confirm 进程白名单加 sshd-session，全部 users 条目任一命中，进程名含空格不绕过，进程不可见拒绝。
- M2 unlock 前置查 status：未锁网无操作成功，不再推进 rollback-failed 死角。
- M3 状态/backend 白名单：未知值 lock/unlock/confirm 拒绝且不覆盖状态、audit 报不一致；status 剥 CR；pending 形似损坏按过期回滚；backend 损坏回退快照后端；时钟回拨 remain clamp。
- M4 快照 v4 完整标记 + backend 元数据，恢复前校验头/backend/必需元数据/取证段/完整标记，截断绝不报成功；状态与快照 fsync。旧版快照按核心元数据兼容校验。
- M5 confirm 前校验锁定规则完整，漂移拒绝并保留回滚计时。
- M6 防火墙二进制缺失 fail-closed：双缺失无法判定，IPv6 启用缺 ip6tables 报 BAD，lock_intact 同步。
- M7 transient timer Restart=on-failure 重试；unlock 交互确认、confirm 通道校验、lock 前置与确认移到拿锁前（拿锁后复查）。
- M8 unlock 不无条件删 DOCKER-USER（仅剩本项目残留才删，Docker 已填充保留）；恢复插入位置 clamp 到链尾，校验接受 clamp 位置。
- M9 残留检测改任意引用：任意链/条件跳转、goto、交叉跳转、自有链残留全部拒绝锁网。
- M10 恢复校验按快照残留位置期望空链，与重建空链计划一致。
- M11 补测：restore_verify 本体、受信任加载本体、锁前前置条件与 facts JSON、lock_intact 本体；配置数值溢出（2^64+180 类）拒绝；unlock 未知参数报错。
- 测试：5 文件 316 条断言通过、1 跳过（本机有 tailscale；无 tailscale 机器 317 条，断言数环境相关），ShellCheck warning 级零告警。

## v0.0.0 第三轮审计修复（2026-12-12，版本号不变）

复审发现的 confirm 真机不可用等问题修复，未经真机验证的边界不变。

- R1 confirm ss 解析修真实格式：`ss -tnp state established` 输出无 State 列，解析器两种格式都认（带 State 列只认 ESTAB）；confirm 测试样本改真实 ss 输出形态（监听审计样本当时未对齐，第四轮才修，见上）。此前真机 confirm 永远匹配不上、必然超时回滚。
- R2 残留跳转：快照时检测到残留 TSM-LOCK/TSM-FWD 跳转直接拒绝锁网并指引清理；恢复计划残留场景重建空链再恢复跳转，不再先删链导致半回滚停摆。DOCKER-USER 存在性区分「链不存在」与「命令失败」，后者拒绝。
- R3 开机重应用先审计：锁定完整跳过重应用，消除 flush 暴露窗口，双触发/竞态幂等。
- R4 测试模式临时根只认规范化后的 /tmp 与 /var/tmp，TMPDIR 不再参与判定，任意用户目录绕不过。
- R5 iptables/ip6tables 全部调用加 `-w 5` 锁等待（计划、审计采集、快照/恢复/校验），与 Docker/fail2ban 并发改规则不撞锁。iptables-save 不带 -w（兼容性）。
- 顺手：审计未知格式规则行 fail-closed；pending 已过期自检（lock 先触发回滚判定、audit 报状态不一致）；confirm 误拒场景（Tailscale SSH、sudo 环境）文档写明。
- 测试：5 文件 208 条断言（本机有 tailscale 时 1 跳过；无 tailscale 机器 209 条，断言数环境相关），ShellCheck warning 级零告警。

## v0.0.0 第二轮审计修复（2026-12-12，版本号不变）

复审发现的审计假阳性与跨重启等问题修复，未经真机验证的边界不变。

- N1 规则集审计逐条白名单：TSM-LOCK/TSM-FWD 内容逐条校验，链首全放行等攻击样本报红；nft 按 table/chain 结构解析，别表的 policy drop 不算数。
- N2 FORWARD 首跳保证：锁网时 DOCKER-USER 跳转先删后插第 1 位，快照记录原位置、恢复按原位放回；审计校验 FORWARD 首跳与重复跳转。
- N3 单实例锁 fd 不被后台计时器继承（9>&-），nohup 降级路径 confirm 可正常拿锁。
- N6 锁前校验：sshd 须至少监听一个 tailnet 地址（仅 loopback 拒绝）或 Tailscale SSH 已启用；密钥过期未关闭一律拒绝。
- N5 confirm 查 ss 实际已建立连接，环境变量伪造无效；sudo 剥环境时经 loginctl 会话来源核对。
- N8 锁定跨重启：开机 unit 在 confirmed 时重应用锁定、pending 未到期重应用并重新武装、过期回滚；unlock 后卸载 unit；状态与规则不一致时审计明确告警。
- N4 测试模式门控规范化：状态目录 realpath 规范化，过宽 TMPDIR 与路径穿越绕不过。
- N7 配置数值拒绝前导零（08 类输入明确报错）。
- 顺手：tailscaled UDP 锁定完整时降注意；恢复校验查跳转残留与位置、重复跳转全删；状态/快照 mktemp 安全创建、状态目录属主校验；boot unit 路径引用与卸载；地址分类 fe80::/10 全段与八进制拒绝；DNAT 认 REDIRECT、OUTPUT 不误报；外部输出剥终端转义。
- 测试：5 文件 178 条断言（1 跳过），ShellCheck warning 级零告警。

## v0.0.0 审计修复版（2026-12-12，版本号不变）

首版深度代码审计后修复，未经真机验证的边界不变。

- H1 假锁修复：TSM-LOCK 链尾终结 DROP，存量 INPUT ACCEPT 被遮蔽；审计增加规则集校验。
- H2 转发锁定：DOCKER-USER/TSM-FWD（nft forward 链）锁 Docker 发布端口；审计增加 DNAT 检查。
- H3 重锁保护：confirmed/pending/rollback-failed 拒绝再次 lock，首份快照不被覆盖。
- H4 guard fail-safe：pending 状态先写后应用；systemd timer + 开机兜底回滚；confirm 校验 root、deadline 与 tailnet 来源；kill 前校验 PID cmdline；单实例锁真正接上。
- M1 测试注入钩子门控；测试模式仅状态目录在临时目录下生效。
- M2 恢复只撤销本项目改动，不全量覆盖；快照任一族失败即拒绝锁网；半回滚明确报错留状态。
- M3 锁前校验加厚：Online、tailscale0、密钥过期、sshd 绑定；两次分离确认，管道不能绕过。
- M4 bootstrap 先验后载，入口文件纳入校验。
- M5 审计 fail-closed：ss 失败报无法判定；tailnet IPv6 分类修正；面板进程不可见报无法判定。
- M7 放行 DHCP 与 ICMPv6 NDP/PMTUD 必需流量；补管理面 ACL 模板。
- 低危：WebDAV htpasswd + 专用用户、隧道解析容错、CI 钉 SHA、外部命令超时、退出码一致、配置值校验。
- 测试：5 文件 134 条断言，ShellCheck warning 级零告警。

## v0.0.0 - 初始骨架 + MVP（2026-12-12）

首个版本，骨架与 MVP，未经真机验证，不建议直接在生产机锁网。

- 菜单式 CLI + 非交互子命令（status/audit/lock/confirm/unlock/tailscale/tunnel/webdav/vhm/update）。
- 受信任加载：脚本与祖先目录 root 所有权校验，环境变量路径覆盖校验，测试模式开关。
- 状态体检：Tailscale（安装/登录/tag/密钥过期/MagicDNS）、cloudflared、WebDAV；工具缺失明确报未安装。
- 公网监听审计：ss 输出解析与地址分类（本机/tailnet/内网/公网暴露），暴露报红。
- 锁网/解锁：iptables / nftables 双后端，确认 + 超时自动回滚 guard，先快照后应用，`--dry-run` 预览。
- vhm 只读联动：安装检测、sshd 与 1Panel 面板绑定校验、修复指引。
- Cloudflare Tunnel 助手：ingress 解析，Vaultwarden 暴露警告与防护清单。
- tailnet WebDAV 助手：只绑 tailscale0 的部署计划、systemd 单元与 ACL 模板生成、磁盘检查。
- 签名自更新骨架：默认开设计，v0.0.0 无签名钥匙，明确未启用。
- 测试：监听审计、规则生成、guard 回滚、配置解析、CLI 冒烟；ShellCheck warning 级零告警。
