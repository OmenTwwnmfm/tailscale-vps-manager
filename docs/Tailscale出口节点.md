# Tailscale 出口节点

从 v0.3.3 开始，主菜单 `[11] Tailscale 出口节点` 用于将**运行 TVM 的这台 VPS 通告为出口节点**。支持启用、停用和状态回读。

```bash
sudo tvm tailscale exit-node status
sudo tvm tailscale exit-node on
sudo tvm tailscale exit-node off
```

`on` 和 `off` 都须在终端输入完整的 `yes` 确认。命令不会为这台 VPS 选择其他出口，也不会自动切换其他设备的流量。

## 启用与使用

1. 确认 VPS 已登录 Tailscale 并在线，打开 `tvm` 选择 `[11]`，再选择 `[1]`。查看变更说明后输入 `yes`。
2. TVM 检查 guard 状态和有效的 tailnet 端口白名单，启用 IPv4/IPv6 系统转发，并写入 `/etc/sysctl.d/99-tvm-exit-node.conf`。随后执行 `tailscale set --advertise-exit-node=true`，通过 prefs 中两条默认路由回读通告状态。保留原有子网路由和其他 Tailscale 选项。
3. 打开 [Tailscale 管理后台](https://login.tailscale.com/admin/machines)，找到本机，在 **Edit route settings** 中批准 **Use as exit node**。已配置 `autoApprovers` 时可能自动批准。TVM 不持有管理 API 凭据，也不代为批准。
4. 在需要使用出口的每台设备上，打开 Tailscale 客户端，选择本机为 Exit Node。Linux 客户端可运行 `sudo tailscale set --exit-node=<VPS 的 Tailscale IP>`。停止使用时在客户端取消出口，或运行 `sudo tailscale set --exit-node=`。局域网访问是否保留由各客户端的 Allow LAN access 设置决定。
5. 从该客户端验证互联网访问和公网出口 IP。TVM 的 prefs 回读仅证明本机已配置通告，不能证明后台批准、ACL/grants、NAT、其他防火墙或客户端访问正常。

官方说明：[Exit nodes](https://tailscale.com/kb/1103/exit-nodes)。

## 与锁网、转发配置的关系

TVM 的非空 `TSM_TAILNET_PORTS` 白名单同时限制 INPUT 和 FORWARD，只允许指定 TCP 目标端口，不能支撑通用互联网出口。因此存在有效白名单时拒绝启用出口通告。请先规划该 VPS 是否适合承担出口；如确需取消白名单，已锁网机器应在保留管理连接和救援通道的前提下，经既有 `unlock` → 修改配置 → `lock` → 新 tailnet 连接 `confirm` 流程应用。不要只改配置文件就假定已生效。以后再收紧白名单也会影响出口客户端。

本功能不修改防火墙或 NAT。允许通告不代表与其他防火墙管理器、Docker 或现有路由一定兼容，须实际验证。系统转发影响所有接口；启用前应确认服务器的转发策略符合预期。guard 为 pending、损坏或回滚失败时拒绝变更。

已有同名 sysctl 文件内容不属于本功能时拒绝覆盖；不可信路径、符号链接、缺失 IPv6 转发键和回读失败均不报成功。配置写入后的后续步骤失败可能留下转发已启用、通告未完成的状态，错误会明确指出；重新运行状态命令核查。

停用只执行 `tailscale set --advertise-exit-node=false` 并回读，保留系统转发和上述 sysctl 文件，避免中断 Docker、其他子网路由或其他出口服务。卸载 TVM 也不会自动关闭系统转发。彻底移除时，先核查其他服务依赖，再由管理员处理该文件及运行时转发值；不要盲目把转发设为 0。
