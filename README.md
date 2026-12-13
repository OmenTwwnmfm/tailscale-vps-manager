# tailscale-vps-manager

VPS 零公网端口管理器：管理面（SSH + 1Panel 仪表盘）只走 Tailscale，对互联网不可见；公开应用走 Cloudflare Tunnel，同样不开任何入站端口。

> 状态：**v0.0.0 初始骨架 + MVP（审计修复版）**。经二十二轮深度代码审计修复：假锁、Docker 转发未锁、审计假阳性、confirm 通道伪造、锁定不跨重启、监听审计形态脱节、菜单持锁、配置写错砖回滚、confirm 大连接数 SIGPIPE、状态与规则脱节死角、IPv6 重应用静默假成功、DNAT comment 伪造、nft dormant 表假锁、引号串内嵌未转义引号伪造 DNAT scope、WebDAV 内容扫描砖 confirm、Restart=on-abnormal/CapabilityBoundingSet 空值假安全、游离引号伪造锁定关键行、面板经隧道 ingress 暴露、confirm 旧会话冒充新连接、target 层 drop-in 假绿、依赖键空值洗白、confirm 时钟回拨绕过、ct helper 对象体误判、fwd/dup 转发发布未报、cloudflared 配置缺失假干净、ingress 默认端口漏检、依赖目录类型/前缀/别名层假绿、交叉校验 glob 配平、cloudflared 配置未绑定假干净、default.target basename 假绿、通用触发别名链/socket Service 漏检、.upholds 冲突条目、vendor/generator 豁免滥用、confirm ticks 伪造、NAT 命名 map 指纹恒红、mapped 前缀 scope 误降级、comment 同形伪造关键行、nft 漂移无出口、cloudflared 非 run 形态绑定假干净、进程枚举不完整、类型层依赖目录/drop-in 假绿、.wants 电源类冲突条目、依赖条目 entry-name 回归、硬链接/拷贝别名触发、触发解析器 BOM/NUL、hold 引号跳转无清理楔死、NAT concat 分量指纹恒红、queue 目标名 @counter 截断、nft 漂移枚举不全、顶层 token/warp-routing 路由键假干净、cloudflared 配置改后未重启假合规、--help 形态算绑定、drop-in 解析器 NUL 绕过 poison 判定、通用触发漏 target/slice 本体、Exec 克隆别名双子串漏检、冲突 denylist 名单不全、特殊 unit -.mount/init.scope 漏检、指纹未捕获 match 条件 drop 碰撞假绿、命名引用连字符截断恒红、reject 尾巴 icmp type 恒红、implicit chain 内层 DNAT 漏报、转义引号 comment 清理楔死与表级 comment 漂移无出口、顶层 YAML 起始形态绕过路由键检测、bastion/socks/hello-world/quick-tunnel 模式假干净、自有 transient window unit 自毒化 confirm 恒拒、Exec 克隆别名转义/变量形态漏检、-.mount 整文件覆盖漏检、nft 未知 statement 静默忽略与 foreign comment 恒红楔死、标识符斜杠反斜杠截断与 DNAT 边漏报、match left 种类不全恒红、顶层键锚点/标签修饰绕过、ingress 链式代理与 unix socket 身份假干净、Exec 克隆 specifier 展开假绿、transient 豁免只认名字不验内容、引号名 @引用指纹恒红、未知 statement 嵌套假绿、引号 LOCK/FWD 跳转恢复无出口、强代理名单漏 clash/mihomo/ssh 链式假干净等问题。锁网/回滚逻辑已用假执行器与固定样本测试，**尚未经真机验证**；首次锁网务必在有救援控制台的机器上、按迁移顺序逐步操作。

## 架构

```
公网入站：全部拒绝（INPUT 默认 DROP，锁网后）
管理面：  Tailscale（WireGuard）-> SSH / 1Panel，只绑 tailnet 地址
公开面：  Cloudflare Tunnel（cloudflared 主动外连）-> 公开应用
文件面：  tailnet 通用 WebDAV（只绑 tailnet 地址，通用地址）
```

与同系列项目的关系：vaultwarden-hardening-manager（vhm）管主机层加固，本项目管网络层，**只读联动校验、不改 vhm 配置**；WebDAV 只提供通用地址，不联动任何备份工具。

## 功能

- **状态体检**：Tailscale 安装/登录/在线、tag、密钥过期、MagicDNS、tailnet 地址；cloudflared 与隧道配置；WebDAV 监听与磁盘。
- **公网暴露审计**：监听（`ss -tulnp` 逐条分类，解析兼容无 Netid 列形态，格式漂移报无法判定）+ 防火墙规则集（锁定完整性、绕过规则）+ DNAT/REDIRECT/fwd/dup 发布规则三部分。审计范围即此三项（macvlan/ipvlan 直通、Tailscale Funnel、SCTP 监听、NETMAP/tproxy/ebtables/XDP/TEE 转发不在范围内，synproxy 参数两侧同不进指纹、参数篡改交叉校验查不出）；采集失败报「无法判定」，绝不以失败伪造干净结论；iptables 规则集与 iptables-save、nft 规则集与 nft -j JSON 双双第二数据源交叉校验（表/链/hook/policy/priority/逐链有序规则内容指纹，重复表/链声明拒绝），平衡引号换行 comment 藏伪造段（含计数配平藏 eth0 accept）检出报不完整；`table inet tsm` 带 `flags dormant`（基链未注册、锁定实际不存在）、含未知链或链 `flags offload` 等漂移判不完整，重应用时在 hold 保护下整表删重建（不无限退避楔死）；DNAT scope 只认剥引号后的独立 token，log prefix/--string 引号内容不伪造 tailnet 来源，引号串内嵌未转义引号的游离引号 token 形态 fail-closed 报无法判定，filter 规则集校验与空链豁免同样接游离引号检测（伪造首跳/终结 DROP/白名单/空 hold 豁免报 BAD，残留/快照/恢复侧含引号自有链引用按无法判定；合法引号位置 ct helper（含对象体 type 全形）/osf name/--genre/netdev device/socket cgroupv2/命名 counter/quota 带上下文放行，裸 type 等同形尾巴不放行；与合法规则逐字同形的内嵌段单行文本不可区分，nft 靠 JSON 指纹兜底；iptables 侧已收窄：自有关键行（自有跳转/白名单/终结 DROP/hold 跳转）含引号参数直接判 BAD 且重应用删除重插自愈，DNAT scope 降级且行含引号参数时降注意不报正常，非关键行合法引号 comment 不误报）；action 类 expr（fwd/dup/flow add/ct helper set/mangle/notrack/动态 set 更新）捕获进指纹，外部可达链 fwd/dup 按转发发布报出（scope 与 DNAT 同口径）；另一后端 foreign DNAT 一并补查并提示解锁即暴露；锁定完整时 Docker DNAT 注意不使 tailscaled 41641 恒报暴露；JSON 不可用（旧 nft/python3 缺失）fail-closed 不报 OK（前提是文本渲染原样输出 comment，真机未验）。
- **锁网 / 确认 / 解锁**：防火墙切「仅 tailnet 入站 + 默认 DROP」（iptables / nftables），含 Docker 发布端口转发锁定（DOCKER-USER/forward 链）。guard：先快照、先写 pending 状态、武装回滚计时（systemd timer + 开机兜底）、再应用规则；须经 tailnet 新连接执行 `tvm confirm` 才生效（锁规则应用后捕获已建立连接基线并记录 lock_epoch，confirm 只认锁后新建连接：sshd/sshd-session 进程启动时刻须晚于锁网时刻（以 lock_uptime_ticks 与进程 starttime ticks 在 uptime 域直接比较、不经 btime，墙钟前跳/回拨不能把旧会话洗成新连接，lock_uptime_ticks 与 lock_epoch 年龄交叉校验（相差 >60s fail-closed 拒绝）；旧 pending 降级另须元组不在基线）、tailscaled 连接须不在基线内，锁前建立靠 conntrack 存活的旧会话不算数；旧版本 pending 无新连接证明拒绝确认，须等回滚或 unlock 后重新 lock；校验 ss 已建立连接与锁定规则完整性，进程白名单含 sshd-session，环境变量伪造无效；sudo 时用 `sudo --preserve-env=SSH_CONNECTION tvm confirm`；Tailscale SSH 会话同样须能在 ss 已建立连接中核对到 tailscaled 连接，核对不到会被拒绝——此时改用普通 sshd 经 tailnet 登录确认，或等自动回滚后排查），超时自动恢复（回滚判定不早于 deadline；timer 精度钉 1s，等锁最多 30s，失败重试退避 30s 起逐步至 3600s，实际恢复可能晚于 deadline，lock 成功文案会量化披露）。开机 unit/window timer 以 `env -i` 显式环境运行，manager 默认（system.conf.d）、slice/target drop-in（含 target.d 通用目录、default.target.d、带连字符 target 前缀目录、rescue/emergency/shutdown）、.wants/.requires/.upholds 依赖目录一并核对（类型层/前缀层/别名层依赖目录与相关 target/slice/default 的 .requires 任一条目按 Requires 等价物判不就位、.wants 不全判，异名 socket/path/timer 的 Unit=（含 `Unit =` 空白变体）、socket 的 Service=、别名链跟随到尾指向 tsm service 同样判不就位，.upholds 冲突 target 条目（emergency/shutdown/电源系列）判危险，vendor/generator .requires 豁免须条目不在冲突 denylist、解析 basename 一致且落在 vendor/generator 输出目录内，default.target/别名按 readlink -f 解析路径须落在搜索目录全集内判定（basename 同名伪造文件不认）；system-update/initrd 系列 target 不纳入核对（离线升级/initramfs 事务），依赖目录/generator 目录空目录信任同查，777 空目录判不就位），类型 drop-in 危险键为枚举式值感知表、未知键保守判不就位走 nohup 降级并明说；poison 降级时 confirm 必然被拒（开机 unit 不就位），本次只能试运行到确认窗口到期自动回滚，须清除毒化后重新 lock 才能生效（是否给「确认但不跨重启」出路待维护者拍板，现不放行）。drop-in 解析续行并入判定、tab 分隔、mask/空文件/后值覆盖按 systemd 合并语义判定，Restart 只认 on-failure（on-abnormal 非零退出不重试判危险），CapabilityBoundingSet 值感知（空值清空 capability 集判危险、含 CAP_NET_ADMIN 安全、多次赋值按 systemd 合并语义），跨作用域空值重置清掉 unit 钉死值（StartLimitIntervalSec/Type/Restart/Timeout 等）判危险，依赖类键与 Sockets 空赋值是 no-op 不清空先前毒化（先毒化后空值不洗白），TimeoutStartSec/TimeoutSec=infinity 或超长判危险，同名 tsm-guard-rollback.socket/.path unit 纳入遮蔽/残留判定，Exec 克隆判定展开 systemd specifier（%p/%N/%i 等）并认 _guard-rollback token 与 Environment/EnvironmentFile 变量形态（shell 式解析、来源优先级按 systemd、注释块续行与 = 两侧空白/BOM 预筛），transient window 豁免只认自有形态（名字正则+普通文件+内容形状，异名/symlink/硬链接/执行 rollback 不豁免，timer 存活只认自有形态），硬化键显式关闭/空重置、Environment=TZ 等安全全局策略与错段已知键不误报（加载器变量 LD_*/GLIBC_*/MALLOC_* 仍危险）；slice/target 整文件覆盖与 default.target 指向（含 /usr/local/lib/systemd/system 管理员目录）、全局 drop-in 属主/mode 信任一并核对，空作用域目录与祖先信任同查（777 空 service.d 判不就位）；开机 unit 不依赖 network-online/tailscaled（重应用不需要网络就绪，消除重启暴露窗口）；ExecStart 的 env/bash/manager 可执行性与属主/mode/符号链接信任武装前预检。锁定跨重启（须 systemd 可用且开机 unit 就位，confirm 时复查、缺失补装失败则拒绝确认；无 systemd 时明确警告不跨重启）：开机 unit 在 confirmed 时重应用规则，pending 未到期重应用并重新武装，过期回滚；unlock 时卸载 unit。已锁定状态下拒绝重复锁网，另一后端有残留或无法判定时 lock 拒绝以免覆盖原快照（另一后端工具缺失也按无法判定：首次 lock 须 iptables 与 nftables 工具都在，除非状态与快照能证明另一后端从未用过；audit 同样报无法判定不报干净）；未锁网且双后端均无残留规则时 unlock 无操作成功，另一后端无法判定不报解锁成功，状态与规则脱节（状态文件被删/损坏但规则仍锁定、仅 INPUT 策略 DROP、另一后端残留）时 unlock 清理残留规则；快照无/坏或恢复失败时 unlock 再确认转残留清理，不进死路；nft 整表删除 table inet tsm/tsmhold 前一律单独明说确认（含快照解锁时另一后端残留、提示期间模式切换，通用解锁确认不算整表确认），快照显示他人同名表时拒绝整表删除。IPv6 启用但 ip6tables 缺失时锁网与开机重应用都明确失败，不静默假成功（IPv6 禁用且无 ip6tables 才跳过 v6）。配置文件写错时自动回滚/unlock 降级继续（以状态文件为准），不被配置砖掉。`--dry-run` 只打印规则。
- **vhm 联动校验（只读）**：检测 vhm 安装与版本；校验 sshd 与 1Panel 面板只绑 tailnet；面板经反向代理/隧道/通用转发工具（openresty/nginx/caddy/socat/envoy/kong/apisix/varnish/squid/stunnel/ngrok/cloudflared/pomerium/oauth2-proxy/clash/clash-meta/mihomo/ssh/autossh/nps/npc/ssserver/sslocal/trojan-go/nc 等枚举名单（ssh 指客户端转发监听，sshd/sshd-session 服务端不算））公网或内网非管理网转发时 ss 看不到上游，证据不足报无法判定不报干净；另做面板端口×cloudflared ingress 交叉核对：ingress（含 catch-all/path-only）指向本机/内网/tailnet 主机的实际面板端口、或指向强代理/docker-proxy 本地监听端口（任意绑定类别，链式代理使 loopback 代理公网可达）报警告/无法判定，ingress unix socket 路径含 1panel/1-panel/vaultwarden/bitwarden/vw/bw 身份字样（含缩写 token）同口径警告，配置不可靠解析报无法判定，指向其他公开应用不因 cloudflared 存在本身降级；配置不可读/空/无 ingress 段、顶层 url:/token:/token-file:/warp-routing:（含换行值/flow 顶层/BOM/统一缩进/锚点标签 flow、键前锚点/标签/显式键修饰与转义引号键等形态，无法归类的顶层起始形态一律无法判定，warp 显式关闭除外）与 ingress 并存报无法判定；bastion/socks5/hello-world/quick-tunnel 模式（cmdline flag、配置顶层同名键、ingress service: bastion/socks-proxy、originRequest bastionMode，显式 false 除外）同 --url 报无法判定；配置 mtime 晚于 cloudflared 进程启动（改配置未重启）报无法判定；--help/--version 形态进程不算绑定；environ 不可读报无法判定须 root 重跑；配置路径缺失时先探测已知默认路径集（/etc/cloudflared、~/.cloudflared 等）；运行中 cloudflared 须经 /proc cmdline 绑定到被核对配置（只认 `tunnel … run` 形态且全部进程显式 --config 一致，ingress validate/access 等非 run 子命令、flag 取值位置的 --config 字样不算绑定），--url/--hostname（含 TUNNEL_URL/TUNNEL_HOSTNAME 环境）出现无法判定，token/远程管理、未显式 --config、实际配置不一致或 cmdline 不可读无法判定；进程枚举边界：comm 不可读/为空的进程计数且有运行证据时降级，comm 改成其他可读名字的隧道进程与无关进程不可区分、已有绑定进程承接时并存的改名 token 隧道查不出，hidepid/容器 pid 命名空间下枚举不完整同样查不出，须人工核对，未发现面板分支同样降级，未运行且配置缺失不降级；ingress service 无显式端口按 scheme 补默认端口（http/ws=80、https/wss=443）参与核对；面板已发现合规时另有公网通用运行时（python3/node 等）或未知进程监听同样无法判定（误报取舍：确有独立公开应用时面板项长期注意级）；不合规给修复指引，不代改。
- **Cloudflare Tunnel 助手**：cloudflared 检测、ingress 配置解析（含 flow 式与引号键/冒号前空格等合法 YAML 写法；大小写键/显式键/转义引号键/block scalar 等无法可靠解析形态报无法判定）；service 主机名含 vaultwarden/bitwarden（含容器名）同样判定 Vaultwarden 经隧道暴露并警告并给出防护清单；无 hostname 的 catch-all/path-only 条目不静默丢弃（指向 Vaultwarden 警告）；裸 hostname: null/~/Null/NULL 按 catch-all 判定，引号 "null" 是字面主机名；锚点/标签 flow 与统一缩进/BOM 等顶层起始形态先分类再判定，无法归类形态报无法判定；service 指向本地/内网形态（localhost、0.0.0.0、inet_aton 十进制/八进制/十六进制回环、IPv4-mapped 回环、host.docker.internal、docker 网关、私网/tailnet 地址、单标签容器短名等）且未配 TSM_VW_PORTS 时仅常见端口 8080 报注意，非 8080 查不出；重复键/tab 缩进等无法可靠解析形态报无法判定；service 无显式端口按 scheme 补默认端口（http/ws=80、https/wss=443）参与 Vaultwarden 判定，显式非法端口/裸 IPv6/tcp 等不补。
- **tailnet WebDAV 助手**：只绑 tailnet 地址的部署计划文本打印（不执行、不生成文件；地址类别校验，公网地址/facts 畸形拒绝生成；htpasswd 独立目录 /etc/tsm-webdav 750、文件 640 专用组只读（不改 /etc/tailscale-vps-manager 的 root:700，不破坏签名信任检查），默认布局可运行；v6 tailnet 地址方括号形态；状态核对监听进程名；含 systemd 单元示例与 ACL 模板）、通用地址输出、磁盘检查。数据目录内容扫描（敏感子项/符号链接子树）只在 `webdav plan` 与显式 `webdav check` 时做，配置校验只查词法 denylist 与信任，数据正常增长不砖 status/audit/confirm；扫描有超时与清单上限，超限 fail-closed。Tailscale 体检降级（离线/无 tailnet 地址/密钥过期未关闭）退出码非零。
- **签名自更新骨架**：默认开、信任文件源码树外；v0.0.0 尚无签名钥匙，明确未启用（见 `docs/维护者签名.md`）。

## 安全边界（先读）

- **绝不把维护者锁在门外是第一原则**：锁网前强制校验 tailnet 通道已通并要求确认救援路径可用；无快照不锁网；超时自动回滚。
- **救援路径**：Tailscale 故障时用 VPS 服务商网页控制台 / VNC 进入，优先 `sudo tvm unlock`（状态与规则脱节、快照损坏时也会转残留清理）；手动恢复的完整命令见 `docs/安全与影响说明.md` 救援路径一节。锁网前先验证控制台能进。
- **Cloudflare 终止 TLS、能看到明文**。Vaultwarden 本体默认只走 tailnet，不走隧道；隧道只给真正公开的服务。公网模式的防护清单见 `docs/安全与影响说明.md`。
- **控制面依赖**：Tailscale 协调服务器为官方服务（未自建 Headscale）；数据面为 WireGuard，DERP 中继只转发密文。
- **密钥过期**：服务器节点必须在 Tailscale 管理控制台关闭密钥过期（Disable key expiry），否则过期后管理通道断裂。
- 不开 UDP 41641：无入站端口时 Tailscale 经 DERP 中继工作；直连优化与零端口目标冲突时优先零端口。
- **route_localnet 已知限制**：审计不读取 `net.ipv4.conf.*.route_localnet`；若开启，loopback 地址不再按 martian 丢弃，loopback 绑定服务可能经 DNAT/路由从其他接口可达。锁网 INPUT/FORWARD DROP 仍挡普通公网路径，但未锁状态、DNAT 例外与转发规则须人工复核；建议核查 `sysctl net.ipv4.conf.all.route_localnet` 与各接口值，非 Docker/k3s 等确需时关闭。

## 迁移顺序（单台 VPS 从现状到零端口）

1. 装 Tailscale，验证 tailnet SSH 能通，关密钥过期，打 tag。
2. 1Panel 面板改绑 tailnet 地址，验证经 MagicDNS 可达。
3. sshd 改绑 tailnet 地址（在 vhm 里操作），验证。
4. `tvm lock --dry-run` 核对规则后 `tvm lock`，经 tailnet 新连接执行 `sudo --preserve-env=SSH_CONNECTION tvm confirm`。
5. `tvm audit` 复核零公网暴露，外部端口扫描再验一遍。
6. 公开应用逐个迁到 Cloudflare Tunnel。
7. （可选）部署 tailnet WebDAV，地址填给需要用的客户端。

## 使用

```bash
sudo bash ./run.sh            # 安装全局命令 tvm 并进入菜单（仓库须放 /opt，root 所有）
tvm status                    # 综合体检
tvm audit                     # 公网监听审计
tvm lock --dry-run            # 预览锁网规则
sudo tvm lock                 # 锁网（两次显式确认+回滚 guard，须交互终端）
sudo tvm lock --yes-i-have-rescue-console  # 非交互声明救援控制台可用（其余前置校验照常）
sudo --preserve-env=SSH_CONNECTION tvm confirm  # 经 tailnet 实连确认锁网生效
sudo tvm unlock               # 解锁恢复快照
tvm webdav plan               # WebDAV 部署计划
tvm webdav check              # 显式 WebDAV 数据目录检查（词法+信任+内容扫描，只读）
```

配置：复制 `scripts/tvm.conf.example` 到 `/etc/tailscale-vps-manager/tvm.conf`（root:600）。新文件不存在时继续读取原有 `tsm.conf`；显式设置 `TSM_CONF` 时以指定路径为准。配置键仍使用 `TSM_*`。

已有安装更新仓库后执行 `sudo bash ./run.sh help`，即可安装 `/usr/local/bin/tvm`。主入口和公共库分别为 `scripts/tvm-manager.sh`、`scripts/tvm-common.sh`；旧 `scripts/tsm-manager.sh` 保留为受信任转发入口，供旧快捷命令及已安装的回滚服务继续调用。安装器不删除已有 `tsm` 命令；systemd 单元、防火墙表链、状态目录及 WebDAV 用户/数据目录名称保持兼容。

依赖：bash、iptables 与 nftables 工具（锁网/解锁/审计需双后端都可核查，见上）、iproute2（ss）、util-linux（flock）、coreutils（timeout/mktemp/stat/realpath）；systemd 为回滚计时与跨重启重应用的推荐依赖（无 systemd 降级 nohup 并警告不跨重启）；Tailscale 客户端为管理通道前提；cloudflared、rclone + htpasswd（apache2-utils）仅对应功能需要时安装。**python3 为锁网硬依赖**（解析 Tailscale 状态的 online/密钥过期，缺失时锁前明确报缺依赖；nft JSON 交叉校验同样依赖 python3，缺失时 nft 审计/lock_intact fail-closed）；状态/快照 fsync 优先 python3，无 python3 时退化为 `sync`，两者皆无时状态写入失败、拒绝锁网。

## 开发

```bash
bash tests/check.sh           # 全套回归测试
shellcheck -x --source-path=scripts --severity=warning \
  run.sh scripts/*-manager.sh scripts/tvm-common.sh scripts/lib/*.sh tests/*.sh
```

自用项目，MIT 许可。维护 best-effort。
