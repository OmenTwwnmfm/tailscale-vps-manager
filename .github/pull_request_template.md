<!-- 安全漏洞不要用 PR 公开披露，先按 SECURITY.md 私密报告。
     改防火墙/guard/审计/信任逻辑的 PR 必须配攻击/回归样本，见 CONTRIBUTING.md。 -->

## 改动说明

改了什么、为什么：

## 影响范围

- [ ] 仅文档
- [ ] scripts/（防火墙 / guard / 审计 / 信任检查 / 其他：）
- [ ] tests/
- [ ] CI / 发布流程

## 验证

- 测试：`bash tests/check.sh --full` 结果（通过/失败/跳过数与环境；未跑请说明原因）
- ShellCheck：全量 / 分块（注明）/ 未跑（说明原因）
- 并发数、总耗时与慢项：可使用 `TVM_REPORT_DIR=test-results bash tests/check.sh --full`，附脱敏报告或 Actions Summary

## 安全自检（改 scripts/ 时必填）

- [ ] 未削弱回滚（先快照、先写 pending、武装计时后才应用规则）
- [ ] 未削弱 confirm 新连接证明；poison 出口 A 未变
- [ ] 未放宽信任检查（属主/权限/符号链接）
- [ ] 证据不足仍 fail-closed，不把无法判定改成干净/放行（放宽判定已逐项论证）
- [ ] 已配攻击/回归样本，证明改动前失败、改动后通过（样本覆盖整类形态）
- [ ] 无真实 IP、tailnet 名称、主机名、token、密钥进入提交
