# Changelog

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
