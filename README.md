<div align="center">

# Tailscale VPS Manager

**零公网入站 · 管理面只走 Tailscale · 公开应用走 Cloudflare Tunnel · 0 基础配置向导**

面向自有 VPS 的管理员：SSH 与 1Panel 只在私人网络里开门，公开网站走隧道，服务器对互联网零入站端口

![Platform](https://img.shields.io/badge/platform-Ubuntu%20%7C%20Debian-blue)
![Management](https://img.shields.io/badge/management-Tailscale-1677ff)
![Public apps](https://img.shields.io/badge/public%20apps-Cloudflare%20Tunnel-f38020)
![Version](https://img.shields.io/badge/version-0.2.0-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![CI](https://github.com/OmenTwwnmfm/tailscale-vps-manager/actions/workflows/ci.yml/badge.svg)

[0 基础快速开始](#0-基础快速开始) · [主菜单预览](#主菜单预览) · [更新日志](CHANGELOG.md)

</div>

---

## 项目简介

`tailscale-vps-manager`（`tvm`）管网络层：管理面（SSH + 1Panel 仪表盘）只走 Tailscale 私人网络（tailnet），对互联网不可见；公开应用走 Cloudflare Tunnel（隧道），同样不开任何入站端口。兄弟项目 vaultwarden-hardening-manager（vhm）管主机层加固，vaultwarden-backup-manager（vbm）管备份；本项目与 vhm 只读联动校验、不改 vhm 配置。

> 状态：**v0.2.0 experimental（首个公开版本（0.1.0 未发布即并入 0.2.0），预发布/未真机验证，未发布前以 main 为准）**。经多轮深度代码审计修复，轮次与明细见 CHANGELOG。锁网/回滚逻辑已用假执行器、固定样本与双机隔离集成测试验证，但真实 Tailscale 登录确认、systemd timer 实际触发、重启重应用与真实 cloudflared **尚未真机验证**（见「支持矩阵与验证口径」）；首次锁网务必在有救援控制台的机器上、按迁移顺序逐步操作。
>
> English summary: [README.en.md](README.en.md)（以中文 README 为准）。安全报告见 [SECURITY.md](SECURITY.md)，贡献见 [CONTRIBUTING.md](CONTRIBUTING.md)。


## 0 基础快速开始

从一台刚装好 Ubuntu/Debian 的 VPS 到零公网端口，照下面走，不需要懂网络术语；每步向导都会用大白话说明在做什么、为什么、需要你做什么。**只有键入 0 才退出/返回；报错停留在当前步，可重试，不会被踢出去。**

### 第 0 步：先确认救援控制台能进（最重要）

在 VPS 服务商网页后台找到「控制台/VNC」并打开一次，确认能看到登录界面。这是把自己锁在外面时的后门，先验证再继续。

### 第 1 步：手机/电脑装 Tailscale 并登录

在手机应用商店或电脑上安装 Tailscale App，注册/登录账号（免费版够用）。后面服务器会加入同一个私人网络，你的手机/电脑就是管理设备。

### 第 2 步：在服务器上装 tvm

SSH 登录服务器后执行（把仓库放到 /opt 并安装全局命令 `tvm`）：

```bash
sudo apt-get update
sudo apt-get install -y git iptables nftables iproute2 util-linux coreutils python3 ca-certificates curl openssh-client sudo
sudo git clone https://github.com/OmenTwwnmfm/tailscale-vps-manager.git /opt/tailscale-vps-manager
sudo chown -R root:root /opt/tailscale-vps-manager
cd /opt/tailscale-vps-manager
sudo bash ./run.sh help
```

> 当前为预发布（无签名 tag）：克隆 main 属试用；正式发布后按「安装」节验签流程走。

### 第 3 步：跑一键完整配置向导（一路回车）

```bash
sudo tvm setup all
```

向导依次带你：装 Tailscale → 点链接浏览器授权登录 → SSH 只绑私人网络 → 检查 1Panel → 端口白名单（回车用推荐值）→ 锁网并确认 →（可选）Cloudflare Tunnel 与公开网站 → 最终体检。一路回车用推荐默认值，只有危险确认需要输入 `yes`；没有公开网站的步输入 `s` 跳过；任何一步输入 `0` 返回，进度自动保存，重跑 `sudo tvm setup all` 从断点续上。

锁网那步注意：锁后要**新开一个窗口**，用私人网络地址 SSH 登录服务器，执行 `sudo --preserve-env=SSH_CONNECTION tvm confirm`；不确认会在窗口到期后自动恢复，不会锁死。

### 第 4 步：验收

```bash
sudo tvm audit
```

结论无 `[暴露]`/`[无法判定]` 即零公网管理面；再从外部网络扫一遍服务器公网 IP 的端口，应无开放入站。日常管理只经 Tailscale 地址进 SSH/面板。

### 常见卡点 FAQ

| 卡点 | 怎么办 |
|---|---|
| 授权链接打不开/过期 | 还停在登录步，输入 `r` 重试会生成新链接；确认手机与服务器登录的是同一 Tailscale 账号 |
| 锁网后 SSH 连不上 | 先等确认窗口到期自动恢复，或用救援控制台登录执行 `sudo tvm unlock`；再检查是不是用了私人网络地址（100.x 开头）连接 |
| confirm 被拒绝 | 必须是锁网后**新建**的私人网络连接；旧窗口不算，关掉重连再执行 confirm 命令 |
| 1Panel 面板打不开 | 用私人网络地址+面板端口访问；向导 panel 步会引导改绑定并回读校验，未改成功不报成功 |
| 公开网站打不开 | 检查域名 DNS 是否已指向隧道（向导 ingress 步有提示），本机先 `curl http://localhost:<端口>` 确认网站本身活着 |
| 向导中途关了窗口 | 重跑 `sudo tvm setup all`，已完成步回读实况校验后跳过（实况不符重做、审计步每次重跑），从断点续；有跳过/失败步时回执列未完成项且退出码非零 |
| 输错了怎么办 | 报错停在当前步：看原因，`r` 重试、`s` 跳过、`0` 返回；只有键入 0 才退出 |

## 架构

```
公网入站：全部拒绝（INPUT 默认 DROP，锁网后）
管理面：  Tailscale（WireGuard）-> SSH / 1Panel，只绑 tailnet 地址
公开面：  Cloudflare Tunnel（cloudflared 主动外连）-> 公开应用
文件面：  tailnet 通用 WebDAV（只绑 tailnet 地址，通用地址）
```

与同系列项目的关系：vaultwarden-hardening-manager（vhm）管主机层加固，本项目管网络层，**只读联动校验、不改 vhm 配置**；WebDAV 只提供通用地址，不联动任何备份工具。

## 主菜单预览

与同系列 vbm/vhm 同一语言：框线分区、状态行常驻顶部、下一步可见、只读与变更分离、两位数编号（一位/两位数等价）。

```
╭──────────────────────────────────────────────────────────────────────╮
│                        Tailscale VPS Manager                         │
│        v0.2.0 experimental（预发布，未真机验证） · 零公网入站        │
│                        Powered by OmenTwwnmfm                        │
│                                                                      │
│                状态：未锁网 · 公网入站未被本项目锁定                 │
├──────────────────────────────────────────────────────────────────────┤
│  01 · 查看（只读）                                                   │
│      [01] 综合状态体检                                               │
│      [02] 公网监听审计                                               │
│      [03] Tailscale 状态                                             │
│      [04] Cloudflare Tunnel 状态                                     │
│      [05] WebDAV 状态 / 部署计划                                     │
│      [06] vhm 联动校验（只读）                                       │
│      [07] 签名自更新状态                                             │
├──────────────────────────────────────────────────────────────────────┤
│  02 · 完整配置向导                                                   │
│      [08] 一键完整配置（绑管理面→锁网→Tunnel→审计）  ← 下一步        │
│      [09] Tailscale 安装/登录/配置                                   │
│      [10] SSH 绑定 tailnet                                           │
│      [11] 1Panel 绑定 tailnet                                        │
│      [12] Cloudflare Tunnel 安装/配置                                │
│      [13] 公开应用接入（ingress）                                    │
├──────────────────────────────────────────────────────────────────────┤
│  03 · 锁网流程（变更防火墙）                                         │
│      [14] 锁网（仅 tailnet 入站，带回滚确认）                        │
│      [15] 确认锁网生效（须 tailnet 新连接）                          │
│      [16] 解锁（恢复快照）                                           │
├──────────────────────────────────────────────────────────────────────┤
│  04 · 维护                                                           │
│      [17] 修复开机 unit / 漂移规则（repair）                         │
│      [18] 卸载（先 unlock）                                          │
├──────────────────────────────────────────────────────────────────────┤
│  [00] 退出                                                           │
╰──────────────────────────────────────────────────────────────────────╯
请选择：
```

状态行随 guard 状态变化：pending 时显示回滚倒计时并把下一步指向 [15] 确认；confirmed 时显示后端；状态损坏明说无法判定，不猜未锁。子命令（`status`/`audit`/`lock`/`confirm`/`unlock`/`repair`/`uninstall` 等）与菜单等价，脚本化调用不受编号影响。

## 功能

- **配置向导（第四十轮）**：菜单 02 · 完整配置向导 [08] 一键完整配置、[09] Tailscale 安装/登录/配置、[10] SSH 绑定、[11] 1Panel 绑定、[12] Tunnel 安装/配置、[13] 公开应用接入（单项可独立进对应步骤），子命令 `tailscale install|login|hostname|set|key-expiry|reauth|logout`、`setup all|sshd|panel|whitelist|cloudflared|app`、`tunnel install|login|create|ingress-add|ingress-remove|service`。串联流程：装 Tailscale→浏览器授权登录→绑 SSH/1Panel→tailnet 端口白名单→锁网 confirm→cloudflared/Tunnel→公开应用 ingress→最终审计，进度落盘（`setup.state`）可中断续跑，已完成步回读实况校验后跳过（第四十四轮：sshd 回读绑定、panel 回读监听分类、whitelist 回读配置、app 回读 ingress，audit 永不凭状态跳过；第四十五轮：whitelist 已锁时回读 guard 生效集、conf 与生效集不一致明说未生效须 unlock→lock 不假完成，cloudflared 回读凭据文件存在、app 回读路由过硬拦截判定，可选步 `n` 记已确认不需要与 `s` 跳过未完成区分、回执分列，空格输入不等同回车；第四十六轮：安装 curl 首参 `-q` 禁读 `.curlrc`、生产中和 `APT_CONFIG`/`TUNNEL_*` 环境改向，ingress 顶层键引号/冒号前空格形态三门统一拒绝自动改写不产重复键，只认 `http_status:404` 为可丢弃终结，面板配置只认生成器形态、非法 YAML 不采信 known 端口；第四十七轮：生产外部命令 `env -i` 白名单环境+入口 PATH 钉死/导出函数净化，ingress 根形态整类分类 fail-closed，面板子键层整文件分类、多文件任一不可信不关 fail-closed；第四十八轮：生产入口 `env -i` 自重 exec 整类封死入口冒充与直调命令环境改向，ingress 只认真实段条目、惰性路由不提升，面板引号键成对/平标量非法/嵌套 flow port 整文件作废；第四十九轮：入口 env NUL 分隔解析不死循环、解释器进程 ld.so 环境边界明说，ingress 条目/段键形态分类器无法判定三门同口径，面板嵌套 port 三形一致/冒号后须空白/block scalar 头全形/平标量 tab 作废；第五十轮：面板冒号后显式 tab 判定不误拒 t 开头合法值、空格后 tab 不采信，ingress 块式跨行 flow 条目（含 originRequest 跨行）分类器无法判定四门同口径 fail-closed；第五十一轮：面板键侧 tab 与 flow port 尾随 tab 整文件作废不采信，ingress 字段 flow 值锚点+标签双前缀/verbatim 标签跨行分类器无法判定、bastionMode 跨行检出，顶层 originRequest bastionMode/proxyType 与条目内同口径四门拒绝；第五十二轮：originRequest 间接形态（别名/锚点+别名、子树合并键）与 proxyType 值空/前缀单独跨行/别名四门同口径拒绝，面板文件不可打印控制字符整文件作废，顶层 originRequest 未闭合/粘连 flow 打标记；第五十三轮：flow 条目显式键 originRequest/合并键剥前缀分类、unsupported 同认显式键形态，origin 子树模式键显式键分行与转义键整段无法判定，面板 C1/U+FFFE/U+FFFF/LS/PS/无效 UTF-8 字节整文件作废（中间 BOM 与正常中文不误杀），非法锚点名与 flow 闭合尾随垃圾四门同口径拒绝；第五十四轮：合并键显式键粘连 `?<<:` 在 origin flow 子树/flow 根同认（值内 `?<<` 字面不误伤）、origin flow 显式键分行带锚点/标签修饰与键后注释整段无法判定、proxyType 双引号转义值 fail-closed 按模式存在（单引号双写解码精确比较、可见非 socks 值不误杀）、跨行 ingress flow 闭合尾随垃圾四门同口径拒绝；第五十五轮：跨行 flow 缓冲注释处理同根修复——合并键/显式键分行/转义键 token 间注释（`{?<< # c` 换行 `: *a}`、`{? # c` 换行 `proxyType` 换行 `: socks}`）先引号感知逐行剥注释再判，顶层/嵌套/第二字段/条目/flow 根四门同拒绝，分类器/模式键/顶层键扫描行式剥注释同改引号感知（note 引号值 `"a # b"` 后模式键不再藏匿、引号 hostname/service 含 `#` 与正常带注释 origin 子树不误杀），修饰+`?` 非法形 fail-closed；第五十六轮：注释/引号状态机整类修复——跨行引号标量闭合行 `#` 不再吞其后 proxyType/bastionMode/合并键（模式键检测改整段引号感知剥离、跨行状态保持，正常跨行引号 note 与 block scalar 字样不误杀）、`ingress: # routes` 与条目 `- # route` 注释-only 值按空处理不再误杀（注释后管理路由/真值仍检出）、平标量中段指示符（`a- "b`/`a{ "b`/`a:"b` 等）不再误开引号误报模式键（scalar_start 只在真标量起始位置置位，三处剥离状态机及同族同口径，真起始引号内 `#` 与引号反转藏匿保持拒绝）、originRequest flow 闭合+注释后缩进 garbage 尾随 fail-closed）；第五十七轮：block scalar 内容未闭合引号误杀修复——整文件剥离与顶层键扫描识别 block scalar 头（chomping/显式缩进/注释尾随/锚点标签前缀）并按精确内容缩进跳过内容行，内容内未闭合引号/模式字样不误杀、条目内 note 仅按既有额外字段口径拒绝自动改写，扫描器段集不二次空白化真行，面板扫描同步精确内容缩进；block 后真模式键/管理路由、假头（`|x` 等）后模式键、缩进不足真键、flow 内非法 block 头保持检出拒绝，正常 note block scalar + 公开路由 add 可行；第五十八轮：origin 扫描器 block 武装文法对齐 bk_parse——裸头父缩进取 prev-key 列（注释/空行/锚点标签独占行不清除、- 独占行以 dash 列为父、无父裸头不武装）、序列项键/-头/双 dash/引号空格键/点键/空格键/冒号键头内容模式字样不再泄漏误报 socks-proxy，整文件剥离/top_keys 同文法且顶层空格/冒号/点键不再 unclassified；面板扫描不做同等对齐，裸头/点键/空格键/冒号键/双 dash 等非生成器形态整文件不采信 fail-closed；假头/缩进边界真键/block 后模式键与管理路由/flow 内非法头保持拒绝，顶层 origin 新头形 + 公开路由 add 可行；第五十九轮：block 武装上下文判定同根修复——裸头与 prev-key 同列合法形态（`|1`/`|2` 同列、seqkey 空值/`-` 独占/锚点独占行后同列、条目 origin、顶层非 origin 未闭合引号）不再误杀，同列武装后真兄弟键仍检出；非空标量/flow 闭合/序列非空项后更深缩进键头/dash 头（空格键/点键/引号键/seqkey/`- &a`/`- -` 同类，PyYAML 非法）不武装、内容可见且分类器无法判定四门同拒绝、add 不写入，兄弟同列/空值嵌套/序列兄弟/plain·引号·flow 多行续行后兄弟头不误杀，伪空值键后同列裸头（A15）与双锚点/双标签独占行不武装；第六十轮：非空节点后 dedent 到非祖先中间列的头形（tls 嵌套列、别名/标签值后、dash 头、嵌套序列、block 序列项后、seqkey/序列项后 dash 列键头、block/裸标量节点后、A15 中间列伪空值键+同列裸头、条目 origin 同形，PyYAML 非法）不再武装藏匿——三份 bk_parse 同步祖先帧栈（合法位置只有祖先帧同类同列兄弟/dedent、空值帧子节点含空值后中间列嵌套与 indentless 序列、裸标量同列续行），中间列/同列异形头形不武装、伪空值不置 prev、节点不替换栈且整文件剥离打 `block-context` 标记四门同拒绝、add 文件不变，dedent 到祖先兄弟列/序列兄弟/同列兄弟不误杀；多行引号独立闭合行与 seqkey flow 独立闭合行后兄弟头不再误杀——扫描器段集副本对引号/flow 续行与闭合行做与整文件剥离 was_clean 同口径惰性处理（闭合行不替换开启行节点祖先栈，闭合时整段查合并/转义/分行键），单引号/tls/条目 origin/序列项独占闭合同口径，闭合后真模式键/更深头/中间列头仍拒绝。能力边界见下表。
- **状态体检**：Tailscale 安装/登录/在线、tag、密钥过期、MagicDNS、tailnet 地址；cloudflared 与隧道配置；WebDAV 监听与磁盘。
- **公网暴露审计**：监听（`ss -tulnp` 逐条分类，解析兼容无 Netid 列形态，格式漂移报无法判定）+ 防火墙规则集（锁定完整性、绕过规则）+ DNAT/REDIRECT/fwd/dup 发布规则三部分。审计范围即此三项（macvlan/ipvlan 直通、Tailscale Funnel、SCTP 监听、NETMAP/tproxy/ebtables/XDP/TEE 转发不在范围内，synproxy 参数两侧同不进指纹、参数篡改交叉校验查不出）；采集失败报「无法判定」，绝不以失败伪造干净结论；iptables 规则集与 iptables-save、nft 规则集与 nft -j JSON 双双第二数据源交叉校验（表/链/hook/policy/priority/逐链有序规则内容指纹，重复表/链声明拒绝），平衡引号换行 comment 藏伪造段（含计数配平藏 eth0 accept）检出报不完整；`table inet tsm` 带 `flags dormant`（基链未注册、锁定实际不存在）、含未知链或链 `flags offload` 等漂移判不完整，重应用时在 hold 保护下整表删重建（不无限退避楔死）；DNAT scope 只认剥引号后的独立 token，log prefix/--string 引号内容不伪造 tailnet 来源，引号串内嵌未转义引号的游离引号 token 形态 fail-closed 报无法判定，filter 规则集校验与空链豁免同样接游离引号检测（伪造首跳/终结 DROP/白名单/空 hold 豁免报 BAD，残留/快照/恢复侧含引号自有链引用按无法判定；合法引号位置 ct helper（含对象体 type 全形）/osf name/--genre/netdev device/socket cgroupv2/命名 counter/quota 带上下文放行，裸 type 等同形尾巴不放行；与合法规则逐字同形的内嵌段单行文本不可区分，nft 靠 JSON 指纹兜底；iptables 侧已收窄：自有关键行（自有跳转/白名单/终结 DROP/hold 跳转）含引号参数直接判 BAD 且重应用删除重插自愈，DNAT scope 降级且行含引号参数时降注意不报正常，非关键行合法引号 comment 不误报）；action 类 expr（fwd/dup/flow add/ct helper set/mangle/notrack/动态 set 更新）捕获进指纹，外部可达链 fwd/dup 按转发发布报出（scope 与 DNAT 同口径）；另一后端 foreign DNAT 一并补查并提示解锁即暴露；锁定完整时 Docker DNAT 注意不使 tailscaled 41641 恒报暴露；JSON 不可用（旧 nft/python3 缺失）fail-closed 不报 OK（前提是文本渲染原样输出 comment，真机未验）。
- **锁网 / 确认 / 解锁**：防火墙切「仅 tailnet 入站 + 默认 DROP」（iptables / nftables），含 Docker 发布端口转发锁定（DOCKER-USER/forward 链）。guard：先快照、先写 pending 状态、武装回滚计时（systemd timer + 开机兜底）、再应用规则；须经 tailnet 新连接执行 `tvm confirm` 才生效（锁规则应用后捕获已建立连接基线并记录 lock_epoch，confirm 只认锁后新建连接：sshd/sshd-session 进程启动时刻须晚于锁网时刻（以 lock_uptime_ticks 与进程 starttime ticks 在 uptime 域直接比较、不经 btime，墙钟前跳/回拨不能把旧会话洗成新连接，lock_uptime_ticks 与 lock_epoch 年龄交叉校验（相差 >60s fail-closed 拒绝）；旧 pending 降级另须元组不在基线）、tailscaled 连接须不在基线内，锁前建立靠 conntrack 存活的旧会话不算数；旧版本 pending 无新连接证明拒绝确认，须等回滚或 unlock 后重新 lock；校验 ss 已建立连接与锁定规则完整性，进程白名单含 sshd-session，环境变量伪造无效；sudo 时用 `sudo --preserve-env=SSH_CONNECTION tvm confirm`；Tailscale SSH 会话同样须能在 ss 已建立连接中核对到 tailscaled 连接，核对不到会被拒绝——此时改用普通 sshd 经 tailnet 登录确认，或等自动回滚后排查），超时自动恢复（回滚判定不早于 deadline；timer 精度钉 1s，等锁最多 30s，失败重试退避 30s 起逐步至 3600s，实际恢复可能晚于 deadline，lock 成功文案会量化披露）。开机 unit/window timer 以 `env -i` 显式环境运行，manager 默认（system.conf.d）、slice/target drop-in（含 target.d 通用目录、default.target.d、带连字符 target 前缀目录、rescue/emergency/shutdown）、.wants/.requires/.upholds 依赖目录一并核对（类型层/前缀层/别名层依赖目录与相关 target/slice/default 的 .requires 任一条目按 Requires 等价物判不就位、.wants 不全判，异名 socket/path/timer 的 Unit=（含 `Unit =` 空白变体）、socket 的 Service=、别名链跟随到尾指向 tsm service 同样判不就位，.upholds 冲突 target 条目（emergency/shutdown/电源系列）判危险，vendor/generator .requires 豁免须条目不在冲突 denylist、解析 basename 一致且落在 vendor/generator 输出目录内，default.target/别名按 readlink -f 解析路径须落在搜索目录全集内判定（basename 同名伪造文件不认）；system-update/initrd 系列 target 不纳入核对（离线升级/initramfs 事务），依赖目录/generator 目录空目录信任同查，777 空目录判不就位），类型 drop-in 危险键为枚举式值感知表、未知键保守判不就位走 nohup 降级并明说；poison 降级时 confirm 必然被拒（开机 unit 不就位），本次只能试运行到确认窗口到期自动回滚，须清除毒化后重新 lock 才能生效（是否给「确认但不跨重启」出路待维护者拍板，现不放行）。drop-in 解析续行并入判定、tab 分隔、mask/空文件/后值覆盖按 systemd 合并语义判定，Restart 只认 on-failure（on-abnormal 非零退出不重试判危险），CapabilityBoundingSet 值感知（空值清空 capability 集判危险、含 CAP_NET_ADMIN 安全、多次赋值按 systemd 合并语义），跨作用域空值重置清掉 unit 钉死值（StartLimitIntervalSec/Type/Restart/Timeout 等）判危险，依赖类键与 Sockets 空赋值是 no-op 不清空先前毒化（先毒化后空值不洗白），TimeoutStartSec/TimeoutSec=infinity 或超长判危险，同名 tsm-guard-rollback.socket/.path unit 纳入遮蔽/残留判定，Exec 克隆判定展开 systemd specifier（%p/%N/%i 等）并认 _guard-rollback token 与 Environment/EnvironmentFile 变量形态（shell 式解析、来源优先级按 systemd、注释块续行与 = 两侧空白/BOM 预筛），transient window 豁免只认自有形态（名字正则+普通文件+内容形状，异名/symlink/硬链接/执行 rollback 不豁免，timer 存活只认自有形态），硬化键显式关闭/空重置、Environment=TZ 等安全全局策略与错段已知键不误报（加载器变量 LD_*/GLIBC_*/MALLOC_* 仍危险）；slice/target 整文件覆盖与 default.target 指向（含 /usr/local/lib/systemd/system 管理员目录）、全局 drop-in 属主/mode 信任一并核对，空作用域目录与祖先信任同查（777 空 service.d 判不就位）；开机 unit 不依赖 network-online/tailscaled（重应用不需要网络就绪，消除重启暴露窗口）；ExecStart 的 env/bash/manager 可执行性与属主/mode/符号链接信任武装前预检。锁定跨重启（须 systemd 可用且开机 unit 就位，confirm 时复查、缺失补装失败则拒绝确认；无 systemd 时明确警告不跨重启）：开机 unit 在 confirmed 时重应用规则，pending 未到期重应用并重新武装，过期回滚；unlock 时卸载 unit。已锁定状态下拒绝重复锁网，另一后端有残留或无法判定时 lock 拒绝以免覆盖原快照（另一后端工具缺失也按无法判定：首次 lock 须 iptables 与 nftables 工具都在，除非状态与快照能证明另一后端从未用过；audit 同样报无法判定不报干净）；未锁网且双后端均无残留规则时 unlock 无操作成功，另一后端无法判定不报解锁成功，状态与规则脱节（状态文件被删/损坏但规则仍锁定、仅 INPUT 策略 DROP、另一后端残留）时 unlock 清理残留规则；快照无/坏或恢复失败时 unlock 再确认转残留清理，不进死路；nft 整表删除 table inet tsm/tsmhold 前一律单独明说确认（含快照解锁时另一后端残留、提示期间模式切换，通用解锁确认不算整表确认），快照显示他人同名表时拒绝整表删除。IPv6 启用但 ip6tables 缺失时锁网与开机重应用都明确失败，不静默假成功（IPv6 禁用且无 ip6tables 才跳过 v6）。配置文件写错时自动回滚/confirm/unlock/repair/uninstall 降级继续（以状态文件为准，配置值重置默认值），不被配置砖掉；菜单入口仍严格校验，坏配置时直接跑子命令（如 `sudo --preserve-env=SSH_CONNECTION tvm confirm`）不要进菜单。`lock --dry-run` 只读预检（不触发回滚、不写任何文件），预检与正式 lock 同口径，降级项（poison/nohup）退出码非零。
- **vhm 联动校验（只读）**：检测 vhm 安装与版本；校验 sshd 与 1Panel 面板只绑 tailnet；面板经反向代理/隧道/通用转发工具（openresty/nginx/caddy/socat/envoy/kong/apisix/varnish/squid/stunnel/ngrok/cloudflared/pomerium/oauth2-proxy/clash/clash-meta/mihomo/ssh/autossh/nps/npc/ssserver/sslocal/trojan-go/nc 等枚举名单（ssh 指客户端转发监听，sshd/sshd-session 服务端不算））公网或内网非管理网转发时 ss 看不到上游，证据不足报无法判定不报干净；另做面板端口×cloudflared ingress 交叉核对：ingress（含 catch-all/path-only）指向本机/内网/tailnet 主机的实际面板端口、或指向强代理/docker-proxy 本地监听端口（任意绑定类别，链式代理使 loopback 代理公网可达）报警告/无法判定，ingress unix socket 路径含 1panel/1-panel/vaultwarden/bitwarden/vw/bw 身份字样（含缩写 token）同口径警告，配置不可靠解析报无法判定，指向其他公开应用不因 cloudflared 存在本身降级；配置不可读/空/无 ingress 段、顶层 url:/unix-socket:/hostname:/token:/token-file:/warp-routing:（含换行值/flow 顶层/BOM/统一缩进/锚点标签 flow、键前锚点/标签/显式键修饰与转义引号键等形态，无法归类的顶层起始形态一律无法判定，warp 显式关闭除外）与 ingress 并存报无法判定；bastion/socks5/hello-world/quick-tunnel 模式（cmdline flag、配置顶层同名键、ingress service: bastion/socks-proxy、originRequest bastionMode，显式 false 除外）同 --url 报无法判定；配置 mtime 晚于 cloudflared 进程启动（改配置未重启）报无法判定；--help/--version 形态进程不算绑定；environ 不可读报无法判定须 root 重跑；配置路径缺失时先探测已知默认路径集（/etc/cloudflared、~/.cloudflared 等）；运行中 cloudflared 须经 /proc cmdline 绑定到被核对配置（只认 `tunnel … run` 形态且全部进程显式 --config 一致，ingress validate/access 等非 run 子命令、flag 取值位置的 --config 字样不算绑定），--url/--hostname/--unix-socket（含 TUNNEL_URL/TUNNEL_HOSTNAME/TUNNEL_UNIX_SOCKET/TUNNEL_BASTION/TUNNEL_HELLO_WORLD 环境）出现无法判定，token/远程管理、未显式 --config、实际配置不一致或 cmdline 不可读无法判定；进程枚举边界：comm 不可读/为空的进程计数且有运行证据时降级，comm 改成其他可读名字的隧道进程与无关进程不可区分、已有绑定进程承接时并存的改名 token 隧道查不出，hidepid/容器 pid 命名空间下枚举不完整同样查不出，须人工核对，未发现面板分支同样降级，未运行且配置缺失不降级；ingress service 无显式端口按 scheme 补默认端口（http/ws=80、https/wss=443）参与核对；面板已发现合规时另有公网通用运行时（python3/node 等）或未知进程监听同样无法判定（误报取舍：确有独立公开应用时面板项长期注意级）；不合规给修复指引，不代改。
- **Cloudflare Tunnel 助手**：cloudflared 检测、ingress 配置解析（白名单文法，见下小节：只接受 tvm 生成形态与 Cloudflare 文档标准形态，白名单外一律拒绝并指出行号与改法）；service 主机名含 vaultwarden/bitwarden（含容器名）同样判定 Vaultwarden 经隧道暴露并警告并给出防护清单；无 hostname 的 catch-all/path-only 条目不静默丢弃（指向 Vaultwarden 警告）；裸 hostname: null/~/Null/NULL 按 catch-all 判定，引号 "null" 是字面主机名；锚点/标签 flow 与统一缩进/BOM 等顶层起始形态先分类再判定，无法归类形态报无法判定；service 指向本地/内网形态（localhost、0.0.0.0、inet_aton 十进制/八进制/十六进制回环、IPv4-mapped 回环、host.docker.internal、docker 网关、私网/tailnet 地址、单标签容器短名等）且未配 TSM_VW_PORTS 时仅常见端口 8080 报注意，非 8080 查不出；重复键/tab 缩进等无法可靠解析形态报无法判定；service 无显式端口按 scheme 补默认端口（http/ws=80、https/wss=443）参与 Vaultwarden 判定，显式非法端口/裸 IPv6/tcp 等不补。
- **tailnet WebDAV 助手**：只绑 tailnet 地址的部署计划文本打印（不执行、不生成文件；地址类别校验，公网地址/facts 畸形拒绝生成；htpasswd 独立目录 /etc/tsm-webdav 750、文件 640 专用组只读（不改 /etc/tailscale-vps-manager 的 root:700，不破坏签名信任检查），默认布局可运行；v6 tailnet 地址方括号形态；状态核对监听进程名；含 systemd 单元示例与 ACL 模板）、通用地址输出、磁盘检查。数据目录内容扫描（敏感子项/符号链接子树）只在 `webdav plan` 与显式 `webdav check` 时做，配置校验只查词法 denylist 与信任，数据正常增长不砖 status/audit/confirm；扫描有超时与清单上限，超限 fail-closed。Tailscale 体检降级（离线/无 tailnet 地址/密钥过期未关闭）退出码非零。
- **签名自更新骨架**：默认开、信任文件源码树外；维护者公钥已登记，但切换点未设、更新执行流程未实现，仍未启用（见 `docs/维护者签名.md`），升级走手动流程（见「升级」）。


### Tunnel 配置白名单文法

tvm 自动改/审计 cloudflared 配置（`tunnel ingress-add`/`ingress-remove`/`ingress-list`/`tunnel status`、面板交叉核对、向导回读）只接受**白名单文法**：tvm 生成形态 + Cloudflare 官方文档标准形态，识别不了的一律 fail-closed 拒绝，并指出**行号与改法**（如「第 N 行：不支持 flow 写法，请改成一行一项的 `- hostname:` / `service:` 形式」），拒绝时不改文件。**这只限 tvm 的自动改/审计口径，cloudflared 本身不受影响**——保留白名单外形态的配置 cloudflared 照常可读，只是不要用 tvm 自动改 ingress，改手动编辑（或按行号提示转换成标准形态后再用 tvm）。

白名单文法要点：

- 纯文本 UTF-8、LF 换行、无 tab/控制字符/BOM；空行、注释行、行尾注释允许。
- 顶层键列 0、一行一个、无重复、大小写精确，只允许 `tunnel`、`credentials-file`（平标量或同行简单引号值）、`ingress`、`originRequest`、`warp-routing`。未知顶层键拒绝——包括 `logfile`、`url`、`token` 等 cloudflared 合法键：删去/移走该键后可用 tvm 自动改，保留则手动改 ingress。
- `warp-routing` 子块恰 `  enabled: true/false`；`originRequest`（顶层 2 空格缩进、条目内 6 空格）只允许官方平标量子键 `connectTimeout`/`tlsTimeout`/`tcpKeepAlive`/`noHappyEyeballs`/`keepAliveConnections`/`keepAliveTimeout`/`httpHostHeader`/`originServerName`/`matchSNItoHost`/`caPool`/`noTLSVerify`/`disableChunkedEncoding`/`bastionMode`/`proxyAddress`/`proxyPort`/`proxyType`/`http2Origin`，无重复；`access`/`ipRules` 等嵌套子块不在白名单，保留时手动改。
- `ingress` 条目 2 空格 `  - hostname: <域名>` 起项，字段 4 空格 `service`（必填）/`path`（可选）/`originRequest`（可选），无重复字段；末项恰为 catch-all `  - service: http_status:404` 且其后无条目/字段；同 hostname+path 重复条目拒绝，同 hostname 不同 `path` 允许且 add/remove 无损保留 `path`/`originRequest`——「无损」限定路由语义（hostname/service/path/originRequest 子键值保留），不保留 ingress 段内注释（含条目行尾注释），顶层块顺序规范化（ingress 段重排至文件末尾、条目字段序规范化）。
- 值只许无空格平标量（字符集受限）或同行闭合简单单/双引号（无反斜杠转义、无单引号双写）；冒号后恰一个空格，行尾无空格，引号/值后只许行尾注释；布尔/时长/整数字键只许平标量标准写法（如 `true`、`30s`）。
- 一律拒绝：flow 风格 `{}`/`[]`、锚点/别名/标签、合并键 `<<`、显式键 `?`、block scalar `|`/`>`、引号键/转义键值、重复键、tab 缩进、未知键、多行标量、缩进不一致、文档标记/多文档、尾随垃圾等一切白名单外形态。
- 白名单内仍硬拦截管理面：hostname/service 命中 1Panel/SSH/Vaultwarden 管理面、`proxyType: socks`、`bastionMode: true`、`warp-routing enabled: true`、service `bastion`/`socks-proxy` 等模式一律拒绝自动改写/不报干净；`tunnel status` report 逐条路由同口径判定管理面（面板/SSH 实际端口、管理域名 token），命中标 `[警告]`（ssh.socket 未核实类标 `[未核实]`）且退出码非零，不标 `[正常]`，普通公开路由仍标 `[正常]`。

手动转换方法：按拒绝信息行号逐行改——flow 条目展开成 `- hostname:`/`service:` 逐行、锚点/别名展开成实际值、合并键展开成标准键、block scalar 改同行平标量、引号键改裸键、未知顶层键删去或移走、缩进统一为顶层列 0/条目 2 空格/字段 4 空格/条目 originRequest 子键 6 空格、末尾补 catch-all；改完跑 `tvm tunnel status` 复核无白名单拒绝后再 add/remove。子命令接口不变。

### 配置向导能力边界

| 事项 | 支持 | 不支持 / 边界 |
|---|---|---|
| Tailscale 安装 | 官方 apt/dnf 仓库包（确切命令确认后执行）、官方 install.sh（风险披露+确认，下载打印 sha256 后二次确认才执行）；下载统一 https-only（curl 首参 `-q` 禁读 `$HOME/.curlrc` 防 insecure/cacert 改向，--proto/--proto-redir 只许 https；生产外部命令 `env -i` 白名单环境，代理/SSL/DBUS 等改向变量一律不继承，第四十七轮）且落盘拒符号链接；装后校验版本与 tailscaled 状态；已装显示版本与升级路径 | 不静默升级；未知发行版拒绝拼仓库 URL，引导手动安装 |
| Tailscale 登录/配置 | `up` 发起+授权链接提示+轮询在线校验（tailnet 地址/MagicDNS）；hostname、accept-routes/accept-dns/shields-up 逐项说明+确认+回读；key expiry 状态与控制台关闭引导；`--force-reauth` 救援确认后执行；logout/down 危险确认，锁网状态拒绝 | **不持有 Tailscale API key/账号凭据**，授权由用户浏览器完成；不代关 key expiry（无 API key，只能引导）；不代改 ACL/tag |
| sshd 绑定 | standalone 写 `sshd_config.d` drop-in ListenAddress、ssh.socket 写 socket drop-in（清空默认+tailnet+FreeBind，保留现有端点端口不写死 22），备份、校验重载、新会话实测确认后生效，失败自动回滚 | 显式公网 ListenAddress 拒绝代改（drop-in 只追加，须人工删旧行）；socket 配置无法解析拒绝（fail-closed） |
| 1Panel | 多信号检测（监听进程/1pctl/已知安装路径/unit 文件）端口与监听地址；公网可达时给绑定 tailnet/授权 IP 白名单引导并回读校验；有安装证据无监听明说未核实不静默跳过，全无证据才明说跳过 | 不代改 1Panel 内部配置（格式随版本变化），引导后回读不符不报成功 |
| cloudflared/Tunnel | 官方仓库包/官方二进制安装（二进制按架构选包并校验官方发布 sha256 digest，取不到校验和拒绝二进制路径；cert 与全部 cloudflared 调用生产统一 `HOME=/root`（第四十五轮）且 `env -i` 白名单环境（第四十七轮），不读调用者 HOME/环境改向）；`tunnel login` 浏览器授权引导；创建隧道生成配置；ingress 增删（校验后重启+回读，失败回滚）；服务启停回读；DNS 路由可选执行 | **不持有 Cloudflare 凭据**（证书由 cloudflared 落盘、内容不读）；远程管理隧道无本地配置时不自动改；无法可靠解析的 YAML 拒绝自动改 ingress |
| 公开应用 | 域名+本地端口录入接入 ingress，公网可达自检提示 | 管理面硬拦截（第四十四轮扩围、第四十五轮残余）：22+`TSM_SSH_PORT`+sshd 实际监听端口、1Panel 已知端口（实际监听+停机配置只认生成器形态 `server:` 段直属 `port`/`server_port` 可信键（单/双引号、flow `{port: ...}` 均认；tab 缩进、flow `{port=...}`、顶层序列混排、锚点/显式键/重复键等非法或非生成器形态整文件不采信并明说只认生成器形态，第四十六轮；子键层锚点/标签/转义/合并/大小写键、他段未定义别名/重复键整文件作废，多文件任一不可信（含符号链接明说）不关 fail-closed，第四十七轮；引号键不成对、server 段序列后端口、序列项首键重复、带点未定义别名、平标量非法形态、嵌套 flow port 整文件作废，第四十八轮；块式 server 子键 flow 值里的嵌套 port 不提取且整文件作废与 flow 嵌套三形一致（块式嵌套映射 port 不提取不作废），键行冒号后须空白/EOL（引号键 flow 合法保留），block scalar 头全形校验，平标量指示符后 tab 作废，第四十九轮；冒号后显式 tab 判定，t 开头合法值不误拒、空格后 tab 与平标量中段 tab 整文件作废，第五十轮；键侧 tab（裸/引号键与冒号之间）与 flow port 尾随 tab 整文件作废，面板区键/值正则收为字面空格，引号/block scalar/注释内 tab 不误杀，第五十一轮），`support`/`transport` 等杂键端口不算可信集；可信集为空且有面板证据时常见端口 fail-closed 不关，杂端口不进白名单默认集）、Vaultwarden 域名/端口、域名 token（my-panel/manage/console/1-panel 及 panel1/admin2 等数字后缀）一律拒绝；ssh.socket 解析失败（rc=2）实际 SSH 端口未核实，ingress/白名单/lock 三处 fail-closed 明说不静默少一源；未配 `TSM_VW_PORTS` 时 8080/8000 强确认身份；既有危险路由/高危 unix socket（含 orphan catch-all 的 panel unix socket）/顶层模式键拒绝自动改写并列出（删该路由本身放行），ingress add/remove 同查 YAML 不可解析，白名单内 `path`/`originRequest` 由 add/remove 按路由语义保留（「无损」限定见白名单节：不保留 ingress 段内注释、顶层块顺序规范化），白名单外形态拒绝自动改写明说人工编辑；ingress 顶层键引号键/冒号前空格/重复键三门统一拒绝不产重复顶层键，只认 `http_status:404` 为可丢弃终结（非 404 计公开路由、拒绝改写丢弃），域名大小写/尾点归一判重（第四十六轮）；根形态整类分类（`---` 统一缩进、flow 根跨行/锚点标签、锚点标签键、ingress flow 值跨行、锚点值+别名、大小写键等无法归类一律三门同集拒绝自动改写，不产重复键/坏配置，第四十七轮）；ingress 解析只认真实 ingress 段条目，他段嵌套/flow/block scalar/引号字符串内的 hostname/service 为惰性文本不解析为路由、不误挡判重、改写不提升，分类器与计数同口径（第四十八轮）；别名/锚点/标签/标量/嵌套序列条目、段键大小写变体与重复段键在块式/flow/flow 根三处一律分类器无法判定，no_public/危险门/unsupported 同口径拒绝，add 不静默丢条目（第四十九轮）；块式跨行 flow 条目（含 originRequest 跨行）分类器无法判定，no_public/危险门/unsupported/面板交叉同口径拒绝，add 不越预检、不静默丢条目，OriginRequest 大小写变体模式键同口径检出（第五十轮）；字段 flow 值双前缀/verbatim 标签跨行与顶层 originRequest 模式键 no_public/危险门/unsupported/面板交叉四门同口径拒绝，add 不静默丢条目（第五十一轮） |
| tailnet 端口白名单 | `TSM_TAILNET_PORTS` 配置锁网规则 tailnet 来源 TCP 端口集（INPUT+FORWARD）；向导步录入+写配置+生成 ACL 模板（tag/端口最小权限，粘贴后台）；默认集并入 sshd 实际监听端口，校验/lock 前置与实际 SSH 端口交叉核对（缺失拒绝，面板端口不在白名单明说） | 默认空=旧形态全端口（迁移不改已锁规则）；非空必须含 SSH 端口与 sshd 实际监听端口（实际读不到明说未核实）；变更只经 unlock→lock pending/confirm 生效（生效集落 guard 状态，repair/bootcheck 按状态集；第四十五轮：生效集读路径逐 token 校验，伪造/畸形集 fail-closed 不落规则、审计不自证；`tailnet_ports` 纳入 state_format=2 证据完整性，剥字段判证据不足不降级全端口；旧集校验以状态集/实际 SSH 端口为准，改 `TSM_SSH_PORT` 不砖 confirm/repair）；UDP tailnet 服务开启白名单后不放行；不代提交 ACL（不持凭据） |
| 串联向导 | 全流程状态可见、步提示仅回车执行/s 跳过/0 返回（其余输入重新选择不执行）、落盘续跑回读校验、fail-closed；全套回执列未完成项且退出码非零；锁网步只调用既有 lock，confirm 仍须 tailnet 新连接 | 不代替 confirm；最终结论以 `tvm audit` + 外部端口扫描为准 |

## 安全边界（先读）

- **绝不把维护者锁在门外是第一原则**：锁网前强制校验 tailnet 通道已通并要求确认救援路径可用；无快照不锁网；超时自动回滚。
- **环境改向不继承（第四十七轮，第四十八轮整类封死）**：生产模式入口先 `env -i` 自重 exec 白名单环境（只保留 PATH/HOME/LANG/LC_ALL/TMPDIR 钉死值、`SSH_CONNECTION`/`SUDO_USER` 与 `TSM_*` 路径变量），全部外部命令——含直调的 systemd-run/iptables/nft/ss/ip/awk/grep/date/stat/sha256sum/flock/getent 等——继承的只有该白名单，`XTABLES_LOCKFILE`/`TZ`/`GLIBC_TUNABLES`/`MALLOC_*`/`OPENSSL_CONF`/`NLSPATH`/`LOCPATH` 等改向变量整类不进子进程；curl/cloudflared/apt-get/dnf/systemctl/tailscale/sshd/python3 另经逐命令 `env -i` 白名单（apt 另钉非交互、cloudflared 另钉 `NO_AUTOUPDATE=true`、python3 另加 `-I`）。shebang/wrapper 以 `env -S` 在 bash 启动前剥 `BASH_ENV`/`LD_*` 并钉 PATH、`bash --posix` 使特殊 builtin 不可被导出函数冒充，wrapper 再 `env -i` 剥 `BASH_FUNC_*`；直跑 `bash` 脚本且 `BASH_ENV`/`LD_PRELOAD` 已毒化时其加载在脚本首行之前、无从撤销（自重 exec 只保证后续进程干净），经 `tvm` wrapper 执行则启动前即剥离。**解释器进程边界（第四十九轮 M-A2）**：shebang 的解释器本体（`/usr/bin/env`）由内核以调用者环境启动，其 ld.so 环境（`LD_PRELOAD`/`LD_AUDIT`/`LD_TRACE_LOADED_OBJECTS`，后者使 ld.so 打印库清单后以 rc0 退出、脚本根本不运行的假成功）在 env 解析 `-u` 参数之前即已作用，脚本无从剥离——不在剥离范围，与直跑 bash 边界同级；依赖 sudo `env_delete`（sudo 默认剥 `LD_*`）或 systemd 干净环境启动，调用者环境已毒化解释器时不宣称防住。代码能收的已收：shebang 长度内 `-u` 增 `LD_TRACE_LOADED_OBJECTS` 护住 bash 本体，guard 卸载认新旧 wrapper 形态；第五十轮 shebang PATH 缩短为系统四目录（判定段只用绝对路径命令，`env -i` 白名单 PATH 仍全集），长度内同时 `-u LD_DEBUG` 与 `LD_TRACE_LOADED_OBJECTS`，wrapper 生成与 guard 卸载识别同步认五形态。入口 env 转储改 NUL 分隔解析（`/proc/self/environ`，无 /proc 时 `env -0`）：值含换行（含换行 cwd）不死循环，重复 env 条目判脏折叠，`SSH_CONNECTION`/`SUDO_USER` 含控制字符丢弃、`TSM_*` 含控制字符拒绝，hostile 父进程子进程跑完后 `kill -KILL` 自杀不继续执行（第四十九轮 M-A1）；**代理环境变量不保留**（`http_proxy`/`https_proxy`/`all_proxy` 等调用者环境可改向下载与隧道连接）——确需代理时写 root 所有的系统配置（apt 的 `apt.conf.d`、dnf 的 `dnf.conf` 代理项仍生效），curl/cloudflared 直连失败会明说不静默绕行；自定义 CA 装系统信任库，不认 `SSL_CERT_FILE`/`CURL_CA_BUNDLE` 等环境指向。
- **救援路径**：Tailscale 故障时用 VPS 服务商网页控制台 / VNC 进入，优先 `sudo tvm unlock`（状态与规则脱节、快照损坏时也会转残留清理）；手动恢复的完整命令见 `docs/安全与影响说明.md` 救援路径一节。锁网前先验证控制台能进。
- **证据绑定**：pending/confirmed 状态与防火墙快照以代次 + sha256 绑定（pending 另含 confirm 基线哈希）。`audit` 做内容级证据校验：快照缺失、代次/哈希不符、证据字段全剥（含无证据标记的旧格式状态，与全剥不可区分）一律报 `[不一致]` 退出码 2，证据不足绝不报干净；开机 bootcheck 证据不符时仍重应用锁定（不因证据问题放弃零端口），但红字以终局码 2 收尾。恢复出口是核查后 `sudo tvm unlock` 再重新 `lock` 升级证据绑定。
- **Cloudflare 终止 TLS、能看到明文**。Vaultwarden 本体默认只走 tailnet，不走隧道；隧道只给真正公开的服务。公网模式的防护清单见 `docs/安全与影响说明.md`。
- **控制面依赖**：Tailscale 协调服务器为官方服务（未自建 Headscale）；数据面为 WireGuard，DERP 中继只转发密文。
- **密钥过期**：服务器节点必须在 Tailscale 管理控制台关闭密钥过期（Disable key expiry），否则过期后管理通道断裂。
- 不开 UDP 41641：无入站端口时 Tailscale 经 DERP 中继工作；直连优化与零端口目标冲突时优先零端口。
- **DHCP 例外**：锁网规则保留 DHCP 客户端回包放行（UDP 67→68、DHCPv6 547→546）与 ICMPv6 错误/ND 必需类型（ND 限 fe80::/10 源），否则地址续租与 IPv6 邻居发现会断；这是「零公网端口」的明示例外，只放行协议回包形态，不开任何服务监听端口。
- **route_localnet 已知限制**：审计不读取 `net.ipv4.conf.*.route_localnet`；若开启，loopback 地址不再按 martian 丢弃，loopback 绑定服务可能经 DNAT/路由从其他接口可达。锁网 INPUT/FORWARD DROP 仍挡普通公网路径，但未锁状态、DNAT 例外与转发规则须人工复核；建议核查 `sysctl net.ipv4.conf.all.route_localnet` 与各接口值，非 Docker/k3s 等确需时关闭。

## 安装

前置：救援控制台/VNC 已验证能进（Tailscale 未装/未登录可用配置向导完成，见「配置向导」；锁网前仍须节点已关密钥过期、能经 tailnet SSH 登录）；有 `sudo`（或以 root shell 执行并去掉命令中的 `sudo` 前缀）。仓库必须放在 root 所有、他人不可写的路径下（安装器会拒绝从普通用户可写目录以 root 运行，防脚本被替换提权）。

> 维护者签名公钥已登记，但首个签名版本仍待发布：下节为首个签名版本发布后的正式流程；现在克隆 `main` 属预发布试用，勿直接上生产锁网。发布后把 `<最新发布 tag>` 换成实际 tag（如 `v0.2.0`）。

```bash
# 0. 安装依赖（Ubuntu/Debian 口径；其他发行版包名自理）
#    iptables 与 nftables 双工具都要（首次 lock 须双后端可核查），
#    python3 为锁网硬依赖。Tailscale 可另行安装登录，或用向导代装（见「配置向导」）。
sudo apt-get update
sudo apt-get install -y git iptables nftables iproute2 util-linux coreutils python3 ca-certificates curl openssh-client diffutils tar gzip findutils grep sed mawk sudo
# systemd 与 openssh-server 为旅程前提（无则先装）；cloudflared、rclone+apache2-utils 仅对应功能可选

# 1. 克隆发布 tag 到 /opt 并收紧属主与权限
#    （/opt/tailscale-vps-manager 已存在时先确认是旧安装，走「升级」节，不要覆盖克隆）
sudo git clone --branch <最新发布 tag> https://github.com/OmenTwwnmfm/tailscale-vps-manager.git /opt/tailscale-vps-manager
sudo chown -R root:root /opt/tailscale-vps-manager
sudo find /opt/tailscale-vps-manager -type d -exec chmod 755 {} +
cd /opt/tailscale-vps-manager
# 验签（完整照做流程见下「下载附件时如何校验并安装」）：
# 先看仓库内公钥指纹，与维护者 GitHub 主页
# （https://github.com/OmenTwwnmfm）公布的指纹逐字核对一致，
# 再验 tag 签名；任一不一致立即停，不要继续安装。
ssh-keygen -lf docs/maintainer-signing.pub
# 输出形如：256 SHA256:<指纹> <注释> (ED25519)
sudo git -c gpg.ssh.allowedSignersFile=docs/maintainer-allowed-signers verify-tag <最新发布 tag>
# 成功输出形如：Good "git" signature for <维护者标识> with ED25519 key SHA256:<同一指纹>

# 2. 配置（可选；不复制则用默认值）
sudo install -d -m 700 /etc/tailscale-vps-manager
sudo install -m 600 scripts/tvm.conf.example /etc/tailscale-vps-manager/tvm.conf
sudoedit /etc/tailscale-vps-manager/tvm.conf   # 按需改后端、确认窗口等

# 3. 安装全局命令 tvm（同时做路径信任检查）
sudo bash ./run.sh help
```

#### 第 4 步：sshd 改绑 tailnet（锁网前必做，不要跳）

锁网前置校验要求 sshd 至少监听一个 tailnet 地址（或启用 Tailscale SSH）；只绑公网/通配地址时 `lock` 会被拒绝。改绑全程保留当前 SSH 会话与救援控制台，先验证新连接再断旧连接。先判本机形态（二选一）：

```bash
tailscale ip -4                       # 记下本机 tailnet IPv4，下称 <tailnet地址>
systemctl status ssh.socket           # 有此 unit 且 active = socket activation 形态
sudo ss -tlnp | grep -E ':22\b'      # sshd 端口非 22 时换成实际端口
```

形态 A（Ubuntu socket activation，`ssh.socket` 决定监听）：按下方「Ubuntu sshd socket activation（ssh.socket）改绑 tailnet」一节写 drop-in（清空默认监听 + 只绑 `<tailnet地址>:22` + `FreeBind=true`）、`daemon-reload`、重启 `ssh.socket`，再从另一台 tailnet 设备新建 SSH 连接验证能登录。

形态 B（sshd 直接监听，改 `sshd_config`）：

```bash
# 先查现有 ListenAddress：此键可多行累积，旧的 0.0.0.0/公网行
# 不删掉的话新行只是追加、公网监听仍在，必须逐行处理
sudo grep -RnE '^[[:space:]]*ListenAddress' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/ 2>/dev/null
sudo cp -a /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak-$(date +%F)"
# 写入专用 drop-in（确认 sshd_config 顶部有 Include sshd_config.d/*.conf，
# 没有则直接改 sshd_config 本体并删掉旧 ListenAddress 行）
sudo install -d -m 755 /etc/ssh/sshd_config.d
printf 'ListenAddress %s\n' '<tailnet地址>' | \
  sudo tee /etc/ssh/sshd_config.d/10-tailnet-only.conf >/dev/null
sudo sshd -t                          # 语法校验，不过不要 reload
sudo systemctl reload ssh             # Debian/Ubuntu 服务名 ssh；RHEL 系为 sshd
sudo ss -tlnp | grep -E ':22\b'      # 应只剩 <tailnet地址>:22，无 0.0.0.0:22 / [::]:22
# 从另一台 tailnet 设备新建连接验证：ssh <用户>@<tailnet地址或 MagicDNS 名>
```

形态 B 注意：开机时 tailnet 地址尚未就绪（tailscaled 未起）时 sshd 绑不上该地址可能启动失败；优先用形态 A 的 `FreeBind=true`，或给 sshd 加 `After=tailscaled.service` 的 systemd drop-in 并在测试机验证重启后 SSH 可达（真机未验项，见支持矩阵）。回滚：删掉 drop-in（或恢复备份）后 `sudo sshd -t && sudo systemctl reload ssh`。用 1Panel 时面板同样先改绑 tailnet 地址并验证 MagicDNS 可达，再进第 5 步。

```bash
# 5. 首次流程：体检 → 审计 → 预览规则 → 锁网 → 经 tailnet 新连接确认
#    （status/audit/dry-run 也用 sudo，非 root 结果可能不完整）
sudo tvm status
sudo tvm audit
sudo tvm lock --dry-run
sudo tvm lock
# 断开当前 SSH，经 tailnet 重新登录（必须是锁网后新建的连接），然后：
sudo --preserve-env=SSH_CONNECTION tvm confirm
sudo tvm audit        # 复核零公网暴露，再从外部端口扫描验一遍
```

注意：`confirm` 只认锁网后新建的 tailnet 连接，锁前建立的旧会话不算数；确认窗口内未确认会自动回滚。锁网前先读「安全边界」与 `docs/安全与影响说明.md` 的救援路径。

### status / audit 怎么判读（什么算正常、什么算异常、下一步做什么）

`sudo tvm status` 是综合体检（Tailscale + audit + 隧道 + WebDAV + vhm 五段聚合），`sudo tvm audit` 只查公网暴露（监听 + 防火墙规则集 + DNAT/转发发布 + guard 状态一致性）。两者退出码同口径：`0` 正常，`1` 注意/未部署/无法判定，`2` 暴露/不合规；行首标签 `[正常]`/`[提示]` 可忽略，`[注意]`/`[警告]` 要逐条确认是否为预期（共存管理器、单来源 tailnet 降级、内网监听都归此类，退出码至少 1），`[暴露]`/`[不一致]`/`[不合规]`/`[错误]` 必须处理，`[无法判定]`/`[未核实]` 按未通过计（证据不足绝不报干净），不许当正常放行。

| 时机 | 正常长相 | 异常长相与下一步 |
|---|---|---|
| 锁网前 `status` | Tailscale 段：状态 Running、在线=1、有 tailnet 地址、密钥过期已关闭 | 未安装/未 Running/离线/无 tailnet 地址/密钥过期未关闭：先修 Tailscale（登录、关 key expiry）再谈锁网，`lock` 前置会拒绝。隧道/WebDAV/vhm 段报未部署属预期时退出码 1 不挡锁网，但要能指出是哪一段、为什么 |
| 锁网前 `audit` | 退出码 2 且 `[暴露]` 只有你已知的公网监听（如尚未改绑的 sshd/面板）——这是未锁网现状，不是工具故障 | `[无法判定]`（工具缺失、非 root 读不全、规则集解析不了）：装齐 iptables+nftables+python3、用 sudo 重跑，仍无法判定不要 lock。出现不认识的 `[暴露]` 进程/端口：先查清归属再 lock |
| `lock --dry-run` | 输出规则计划 + 「dry-run 预检全部通过」、退出码 0 | 退出码非 0 并逐条打印预检未过/降级（poison、nohup、另一后端残留等）：按提示修完再 dry-run；降级项意味着 confirm 必拒或不跨重启，不要硬上正式 lock |
| confirm 后 `audit` | 无 `[暴露]`/`[无法判定]`/`[不一致]`，退出码 0；或退出码 1 且只有可解释的 `[注意]`（如 Docker DNAT/41641「当前被锁定挡住、解锁即暴露」、共存管理器、单来源降级） | `[不一致]`（guard 状态与规则脱节、boot unit 缺失、pending 计时器不存活）：按行内指引跑 `sudo tvm repair` 或 `sudo tvm unlock`，不要重复 lock。仍有 `[暴露]`：锁定不完整，`repair` 后复查，仍暴露则 unlock 排查。再从外部端口扫描复核一遍，audit 绿不等于外部实测绿 |
| `unlock --dry-run` | 输出恢复/残留清理计划 + 「dry-run 预检通过」、退出码 0 | 退出码非 0：非 root、另一后端无法判定、状态损坏、foreign 快照等正式 unlock 会拒绝/不报完全成功的情形，dry-run 同口径非零，按提示处理后再正式 unlock |
| 日常复查 | `status` 各段与部署预期一致；`audit` 同 confirm 后口径 | 新出现 `[注意]`/`[暴露]` 多为新装服务/新 Docker 网络未纳入：新网桥跑 `sudo tvm repair` 纳入，新公网监听改绑 tailnet 或走隧道 |


### 下载附件时如何校验并安装（照做）

从 GitHub Release 下载附件安装时，按下面顺序走完再以 root 运行任何脚本。把 `TAG` 换成实际发布 tag（如 `v0.2.0`）：

```bash
TAG=v0.2.0
mkdir -p ~/tvm-download && cd ~/tvm-download

# 1. 下载附件与校验和（zip 与 tarball 二选一，下例用 tarball）
curl -fLO "https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/download/$TAG/tailscale-vps-manager-$TAG.tar.gz"
curl -fLO "https://github.com/OmenTwwnmfm/tailscale-vps-manager/releases/download/$TAG/SHA256SUMS"

# 2. 校验下载完整性并钉死哈希：tarball 行必须 OK；
#    把输出的 sha256 记下来，第 5 步比对后复算须一致
#    （防校验与解压之间文件被换，TOCTOU）
# 只下 tarball 时只验 tarball 行（zip 行未下载不算
# 失败、也不算已验；两件都下才 sha256sum -c SHA256SUMS）
awk -v f="tailscale-vps-manager-$TAG.tar.gz" '$2==f' SHA256SUMS | sha256sum -c -
sha256sum "tailscale-vps-manager-$TAG.tar.gz" | tee pinned.sha256
```

**局限明说**：`SHA256SUMS` 与附件在同一渠道发布，能替换附件者也能同步替换校验和——它只防传输损坏/下错文件，**不能证明来源真实性**。真实性靠签名 tag + 指纹双渠道核对，继续：

```bash
# 3. 克隆同一 tag，核对公钥指纹（双渠道）
git clone --branch "$TAG" https://github.com/OmenTwwnmfm/tailscale-vps-manager.git ~/tvm-verify
cd ~/tvm-verify
ssh-keygen -lf docs/maintainer-signing.pub
awk '{print $2" "$3}' docs/maintainer-allowed-signers | ssh-keygen -lf -
# 两条命令输出的 SHA256:<指纹> 必须相同，且与维护者 GitHub
# 主页（https://github.com/OmenTwwnmfm）公布的指纹逐字一致；
# 任一不一致立即停，不要安装，并按 SECURITY.md 私密报告。
# 钥匙轮换期 allowed-signers 可含新旧两行：逐行核对，
# verify-tag 实际签名指纹必须是主页公布的现行指纹之一，
# 已退役旧指纹签的 tag 只认其退役前发布的版本。

# 4. 验 tag 签名（指纹须与上一步一致）
git -c gpg.ssh.allowedSignersFile=docs/maintainer-allowed-signers verify-tag "$TAG"
# 成功输出形如：Good "git" signature for <维护者标识> with ED25519 key SHA256:<同一指纹>
# 退出码非 0 或无 Good signature 一律停。

# 5. 解压附件并与已验签的克隆树逐文件比对（附件本身无签名，
#    靠这一步把附件内容钉到签名 tag 上）
cd ~/tvm-download
sha256sum -c pinned.sha256   # 与第 2 步钉死哈希一致才解压
tar -xzf "tailscale-vps-manager-$TAG.tar.gz"
diff -r --exclude=.git ~/tvm-verify "tailscale-vps-manager-$TAG"
# 无输出 = 内容一致；有任何差异立即停，不要安装。
# diff 不比符号链接目标与权限位，另行核对（附件树
# 不应含符号链接；可执行位集合须与克隆树一致）：
find "tailscale-vps-manager-$TAG" -type l -print
# 上行须无输出；有符号链接立即停。
diff <(cd ~/tvm-verify && find . -path ./.git -prune -o -type f -perm /111 -print | sort) \
     <(cd "tailscale-vps-manager-$TAG" && find . -type f -perm /111 -print | sort)
# 无输出 = 可执行位一致；不一致立即停。

# 6. 安装到 /opt 并收紧属主与权限（已存在旧安装时走「升级」节，
#    不要直接覆盖；pending/confirmed 状态下禁止热替换，见「升级」）
sudo install -d -m 755 /opt/tailscale-vps-manager
sudo cp -a "tailscale-vps-manager-$TAG/." /opt/tailscale-vps-manager/
sudo chown -R root:root /opt/tailscale-vps-manager
sudo chmod -R go-w /opt/tailscale-vps-manager
sudo find /opt/tailscale-vps-manager -type d -exec chmod 755 {} +

# 7. 配置与安装全局命令，然后回到安装节第 4 步（sshd 改绑）与第 5 步首次流程
sudo install -d -m 700 /etc/tailscale-vps-manager
sudo install -m 600 /opt/tailscale-vps-manager/scripts/tvm.conf.example /etc/tailscale-vps-manager/tvm.conf
cd /opt/tailscale-vps-manager
sudo bash ./run.sh help
sudo tvm status
```

首个签名版本发布前附件渠道未启用，不要下载来历不明的附件以 root 运行；公钥登记不等于已发布，克隆 `main` 属预发布试用，口径见上节。

## 支持矩阵与验证口径

| 环境 / 场景 | 口径 |
|---|---|
| Ubuntu 26.10（两台测试机） | 已验（2026-12-13 当时口径）：完整 Linux 回归（每台 7 个测试文件、3228 条断言，0 失败；当前树已增至 26 个测试文件，本地断言数见 CHANGELOG，尚未在双机复跑，CI 新门禁未在 GitHub 实跑）+ 每台 44 项隔离命名空间集成检查（真实 iptables/nftables 快照/应用/恢复、他人规则保留、手动 bootcheck 重应用、过期 pending 回滚、nohup 定时自动回滚；宿主防火墙前后一致）。这是隔离集成验证，不是生产真机锁网验收。 |
| 其他 Linux 发行版 / 版本 | 未逐一验证。依赖 bash、iptables+nftables 工具、iproute2、util-linux、coreutils、python3；CI 在 ubuntu-22.04 与 ubuntu-24.04 上跑 ShellCheck 与测试套件，但 CI 通过不等于真机锁网已验。 |
| iptables / nftables 双后端 | 逻辑与样本已覆盖；首次 lock 须双后端工具都在（除非状态与快照证明另一后端从未用过），否则拒绝。 |
| systemd | 回滚计时与跨重启重应用的推荐依赖；无 systemd 降级 nohup 并警告不跨重启。 |
| Docker 发布端口 | 经 DOCKER-USER/forward 链锁定，样本与隔离集成已覆盖；复杂 Docker 网络（macvlan/ipvlan 直通等）不在审计范围内。 |

**尚未真机验证（不要当成已验）**：

- 真实 Tailscale 登录后的新 SSH 会话 `confirm` 全流程；
- systemd timer/service 实际触发回滚与开机重应用（只手动调用过 bootcheck），含 transient unit 文件原文抓取核对；
- ssh.socket 真机改绑 tailnet 全流程（含 disabled/activating 状态语义）；
- 实际重启后锁定规则重应用；
- Docker 重启后规则持久性（DOCKER-USER/forward 锁定不被 Docker 重排覆盖）；
- 外部端口扫描复核零公网暴露；
- 真实 cloudflared 隧道状态与 ingress 实际路由；
- 配置向导真机全程：真实 Tailscale/cloudflared 安装、真实浏览器授权登录、reauth 实际中断时长、tailscaled/cloudflared 真实服务行为、sshd 真机改绑与新会话实测、1Panel 实际绑定操作、Tunnel 真实连通与 DNS 路由（向导逻辑以 stub fixture 覆盖，未真机验证）；
- 签名自更新（维护者公钥已登记，切换点与更新执行流程未就绪，仍未启用）；
- poison 场景维持出口 A：systemd 配置被毒化时 confirm 被拒绝，本次只能试运行到确认窗口到期自动回滚，清除毒化后重新 lock 才能生效。

## 迁移顺序（单台 VPS 从现状到零端口）

1. 装 Tailscale，验证 tailnet SSH 能通，关密钥过期，打 tag。
2. 1Panel 面板改绑 tailnet 地址，验证经 MagicDNS 可达。
3. sshd 改绑 tailnet 地址：按「安装」第 4 步分 socket activation / sshd_config 两种形态操作（或在 vhm 里操作），验证能经 tailnet 新建连接、`ss` 只剩 tailnet 监听。
4. `sudo tvm status` 与 `sudo tvm audit` 按「status / audit 怎么判读」核对锁前长相，`sudo tvm lock --dry-run` 预检全过后 `sudo tvm lock`，经 tailnet 新连接执行 `sudo --preserve-env=SSH_CONNECTION tvm confirm`。
5. `sudo tvm audit` 按判读表复核零公网暴露，外部端口扫描再验一遍。
6. 公开应用逐个迁到 Cloudflare Tunnel。
7. （可选）部署 tailnet WebDAV，地址填给需要用的客户端。

## Ubuntu sshd socket activation（ssh.socket）改绑 tailnet

Ubuntu 上 sshd 可能由 `ssh.socket` 做 socket activation：监听地址由 socket unit 决定，只改 `sshd_config` 的 `ListenAddress` 不生效，本项目的 SSH 绑定校验会解析 `ssh.socket` 本体与 drop-in 的监听映射（`ListenStream=` 清空语义、`Service=` 须映射 ssh/sshd 服务）并与 `ss` 中 systemd 持有的实际监听核对——按下方改绑且重启生效后校验可通过；drop-in 未生效（`ss` 仍有公网/通配监听）或映射异常仍会被拒绝。改绑步骤（把 `<tailnet地址>` 换成本机 tailnet IPv4，如 `tailscale ip -4` 的输出；全程保留救援控制台可用，先验证新连接再断旧连接）：

```bash
# 1. 确认当前是 socket activation
systemctl status ssh.socket ssh.service
ss -tlnp | grep -E ':22\b'

# 2. 写 drop-in：先清空默认监听，再只绑 tailnet 地址
sudo install -d -m 755 /etc/systemd/system/ssh.socket.d
sudo tee /etc/systemd/system/ssh.socket.d/tailnet-only.conf >/dev/null <<'EOF'
[Socket]
ListenStream=
ListenStream=<tailnet地址>:22
FreeBind=true
EOF
```

说明：`ListenStream=`（空值）先清掉发行版默认的 `0.0.0.0:22`/`[::]:22`，再写 tailnet 地址；`FreeBind=true` 允许在 tailscale0 地址尚未就绪时先绑定（开机顺序下 tailnet 地址可能晚于 socket 启动），没有它 socket 可能因地址不存在启动失败。若同时要绑 tailnet IPv6，再加一行 `ListenStream=[<tailnet IPv6>]:22`。

```bash
# 3. 重载并重启 socket（注意：重启 ssh.socket 会断开经它接入的现有连接，
#    先确保救援控制台能进，或在 tmux/screen 里操作并预留回滚命令）
sudo systemctl daemon-reload
sudo systemctl restart ssh.socket

# 4. 验证：只剩 tailnet 地址监听，且能经 tailnet 新建连接
ss -tlnp | grep -E ':22\b'          # 应只见 <tailnet地址>:22，无 0.0.0.0:22 / [::]:22
systemctl status ssh.socket
# 从另一台 tailnet 设备：ssh <用户>@<tailnet地址或 MagicDNS 名>，确认能登录
```

回滚：删掉 drop-in 后 `sudo systemctl daemon-reload && sudo systemctl restart ssh.socket` 即恢复默认监听。改绑完成后再跑 `sudo tvm vhm` 与 `sudo tvm audit` 复核：SSH 绑定校验应报 ssh.socket tailnet 监听实存；若仍报不合规/无法判定，多半是 drop-in 未生效（未 daemon-reload/restart）、`ss` 仍有 `0.0.0.0:22`/`[::]:22`，或 sshd_config 里还留着公网 `ListenAddress`（standalone 启动仍会公网监听，须删掉）——按提示修完再 lock，不要绕过校验。另一条出路是停用 socket activation（`sudo systemctl disable --now ssh.socket && sudo systemctl enable --now ssh`）后走形态 B 改 `sshd_config`——停用（disabled/masked）未启用的 socket 声明不采信（默认公网声明不判不合规、tailnet 改绑也不满足合规），启用未启动仍按声明判，active 即使 disabled 也按实际监听判。采信 socket 声明时，systemd 持有的未声明公网/内网监听任意端口都判不合规（其他 socket-activated 公网服务在此口径 fail-closed）。

## 使用

统一用 `sudo` 运行（root shell 下去掉前缀）：只读命令非 root 也能跑，但监听进程列/防火墙规则集可能读不全，结论降级，不作数。

```bash
sudo bash ./run.sh            # 安装全局命令 tvm 并进入菜单（仓库须放 /opt，root 所有）
sudo tvm status               # 综合体检
sudo tvm audit                # 公网监听审计
sudo tvm lock --dry-run       # 预览锁网规则与预检
sudo tvm lock                 # 锁网（两次显式确认+回滚 guard，须交互终端）
sudo tvm lock --yes-i-have-rescue-console  # 非交互声明救援控制台可用（其余前置校验照常）
sudo --preserve-env=SSH_CONNECTION tvm confirm  # 经 tailnet 实连确认锁网生效
sudo tvm repair               # 修复开机 unit/漂移规则（见下「repair 怎么用」）
sudo tvm unlock               # 解锁恢复快照
sudo tvm setup all            # 零入站全套配置向导（可中断续跑）
sudo tvm tailscale install    # Tailscale 安装/登录配置（菜单 [09]）
sudo tvm tunnel ingress-add app.example.com 8080  # 公开应用接入
sudo tvm webdav plan          # WebDAV 部署计划
sudo tvm webdav check         # 显式 WebDAV 数据目录检查（词法+信任+内容扫描，只读）
sudo tvm update               # 签名自更新状态（未启用时明确报告，见「升级」）
sudo tvm uninstall            # 卸载（先 unlock，清单式清理，见「卸载」）
```

### repair 怎么用

`sudo tvm repair` 修「已锁定但兜底/规则漂移」，不代替 confirm、不代替 unlock。典型触发：`audit` 报 `[不一致]` 开机 unit 缺失或损坏、锁定规则不完整、锁后新建 Docker 网络（新网桥未纳入放行集）、pending 确认窗口内回滚计时器不存活。

- confirmed 状态：核对锁定规则（含 Docker 网桥集），漂移则在 hold 罩护下重应用；补装/复检开机 unit。任一失败退出码非零并明说哪项没修好。
- pending 状态：查 deadline/计时器存活/规则完整性，漂移或计时死亡时重应用并按剩余时间重新武装（deadline 不延长）；修完仍须经 tailnet 新连接 `confirm`，窗口到期照样自动回滚。
- 拒绝情形：未锁定（直接 `lock`）、rollback-failed、状态损坏、快照/confirm 基线缺失或损坏、另一后端有残留或无法判定——按报错指引先 `audit`/`unlock`/救援控制台处理，不要反复 repair 硬冲。
- 降级：无 systemd 时只能修当前规则、不跨重启，退出码 1 不按完全修复计；poison 未清除时 boot unit 补装必失败，报错带肇事定位，清毒后重跑。
- 修完立即 `sudo tvm audit` 复核（判读见「status / audit 怎么判读」）。

配置：复制 `scripts/tvm.conf.example` 到 `/etc/tailscale-vps-manager/tvm.conf`（root:600）。新文件不存在时继续读取原有 `tsm.conf`；显式设置 `TSM_CONF` 时以指定路径为准。配置键仍使用 `TSM_*`。

已有安装更新仓库后执行 `sudo bash ./run.sh help`，即可安装 `/usr/local/bin/tvm`。主入口和公共库分别为 `scripts/tvm-manager.sh`、`scripts/tvm-common.sh`；旧 `scripts/tsm-manager.sh` 保留为受信任转发入口，供旧快捷命令及已安装的回滚服务继续调用。安装器不删除已有 `tsm` 命令；systemd 单元、防火墙表链、状态目录及 WebDAV 用户/数据目录名称保持兼容。

依赖：bash、iptables 与 nftables 工具（锁网/解锁/审计需双后端都可核查，见上）、iproute2（ss/ip）、util-linux（flock）、coreutils（timeout/mktemp/stat/realpath/sha256sum）、grep/sed/awk/findutils；git 仅安装/手动升级用、非运行时依赖；systemd 为回滚计时与跨重启重应用的推荐依赖（无 systemd 降级 nohup 并警告不跨重启）；Tailscale 客户端为管理通道前提；cloudflared、rclone + htpasswd（apache2-utils）仅对应功能需要时安装。**python3 为锁网硬依赖**（解析 Tailscale 状态的 online/密钥过期，缺失时锁前明确报缺依赖；nft JSON 交叉校验同样依赖 python3，缺失时 nft 审计/lock_intact fail-closed）；状态/快照 fsync 优先 python3，无 python3 时退化为 `sync`，两者皆无时状态写入失败、拒绝锁网。

## 开发

```bash
bash tests/check.sh           # 全套回归测试
shellcheck -x --source-path=scripts --severity=warning \
  run.sh scripts/*-manager.sh scripts/tvm-common.sh scripts/lib/*.sh tests/*.sh .github/scripts/*.sh
```

内存受限环境（如小内存沙箱）全量 ShellCheck 可能 OOM，可分块等价验证：逐文件或按 scripts/lib、tests 分组跑同一命令（参数不变），全部零告警才算通过；分块结果须在报告注明，不得以分块冒充全量单次运行。

## 升级

签名自更新尚未启用（维护者公钥已登记，但切换点未设、更新执行流程未实现，`tvm update` 只报告状态），升级走手动流程：

```bash
# 1. 先确认当前状态：pending/confirmed 时不要直接覆盖脚本（见下方热替换警告）
sudo tvm status
sudo tvm audit

# 2. 拉取新版本 tag 并先验签后 checkout（信任链不能断在
#    checkout 前：未验签的代码不落盘执行）。或下载 Release
#    附件，按「下载附件时如何校验并安装」做 sha256 与签名
#    tag 双渠道核对后解压到新目录。
cd /opt/tailscale-vps-manager
TAG=<新版本 tag>                    # 不要在生产机上直接跟 main
sudo git fetch --tags
# 从目标 tag 取出公钥与 allowed-signers 到临时文件核对：
# 仓库内文件本身不是信任根，指纹必须与维护者 GitHub 主页
# （https://github.com/OmenTwwnmfm）公布的指纹逐字一致，
# 不一致立即停，不要 checkout、不要继续升级。
sudo git show "$TAG:docs/maintainer-signing.pub" > /tmp/tvm-maintainer-signing.pub
sudo git show "$TAG:docs/maintainer-allowed-signers" > /tmp/tvm-allowed-signers
ssh-keygen -lf /tmp/tvm-maintainer-signing.pub
# 输出形如：256 SHA256:<指纹> <注释> (ED25519)，须与主页一致
sudo git -c gpg.ssh.allowedSignersFile=/tmp/tvm-allowed-signers verify-tag "$TAG"
# 成功输出形如：Good "git" signature for <维护者标识> with ED25519 key SHA256:<同一指纹>
# 验签通过且指纹双渠道一致后才切换到新版本：
sudo git checkout "$TAG"

# 3. 把已验签树内的 allowed-signers 落盘为用户侧信任文件
#    （源码树外，root:600、父目录 root:700、非符号链接）。
#    签名自更新启用后 tvm update 只认这份；不落盘会报
#    「信任文件缺失」。永不自动用未验签目标树的文件替换它，
#    换钥匙时同样先双渠道核对新指纹再手动更新。
sudo install -d -m 700 /etc/tailscale-vps-manager
sudo install -m 600 docs/maintainer-allowed-signers \
  /etc/tailscale-vps-manager/allowed_signers

# 4. 重新安装全局命令并复核
sudo bash ./run.sh help
sudo tvm status
sudo tvm audit
sudo tvm update    # 报告签名自更新状态（未启用时明说，不假装已签名）
```

**热替换警告**：处于 pending（确认窗口内）或 confirmed（已锁定）状态时，**禁止直接覆盖/更新脚本**。回滚计时、开机 unit 与已安装入口都指向当前脚本路径，窗口内换脚本可能让回滚/重应用执行到半新半旧的代码，confirmed 状态下换脚本则让开机重应用的规则逻辑与快照口径脱节。正确顺序：先 `sudo tvm unlock`（或等确认窗口到期自动回滚）→ 升级 → 重新 `sudo tvm lock --dry-run` 核对 → `sudo tvm lock` → 经 tailnet 新连接 `confirm`。升级前留一份旧目录或记下旧 tag，出问题可退回旧版再 unlock。

## 卸载

```bash
# 1. 先解锁（恢复锁前快照、卸载开机 unit）；解锁失败先按救援路径处理，不要强删
sudo tvm unlock
sudo tvm audit        # 确认无残留锁定规则

# 2. 清单式清理（打印完整清单、一次总确认后执行；--yes 跳过确认）
sudo tvm uninstall
```

`tvm uninstall` 先查双后端防火墙残留：任一后端有 TSM 锁定残留、仅 INPUT 策略 DROP 或无法判定（工具缺失且无从未用过证明）一律拒绝并指引先 `tvm unlock`——状态与规则脱节时卸载会销毁恢复依据。放行后按清单清理：回滚计时器、开机/回滚 systemd unit 与 timer（含 socket/path 与 enable 链接）、confirm 基线、全局命令 `/usr/local/bin/tvm`（仅当与安装器生成形态逐字节一致，他人脚本保留并警告）、恢复取证文件、防火墙快照与 guard 状态（最后删除，前置步骤失败保留）。它**不删除**：仓库目录本身（确认无误后手动 `sudo rm -rf /opt/tailscale-vps-manager`）、配置文件 `/etc/tailscale-vps-manager/`、日志及轮转、单实例锁文件、状态/配置目录本身、旧 `tsm` 入口、tailnet WebDAV 的用户/数据目录与 htpasswd（数据去留由你决定，见 WebDAV 部署计划）、Tailscale 与 cloudflared 本身、sshd/1Panel 的绑定改动（那是你在 vhm/面板里做的，卸载本项目不会自动改回公网监听——如需恢复，按「Ubuntu sshd socket activation」一节的回滚步骤与面板设置手动处理）。卸载后从外部端口扫描复核一次实际暴露面，不要假设「卸了就等于恢复原状」。

## 许可与维护

MIT 许可（见 LICENSE）。个人维护，best-effort，无 SLA；安全报告走 [SECURITY.md](SECURITY.md) 的私密渠道。
