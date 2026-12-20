# shellcheck shell=bash
# shellcheck disable=SC2034
# 签名自更新骨架（照 vbm/vhm 模式）：
# 默认开、信任文件在源码树外、确认前后验两次、切换点锚定。
# 尚无正式签名钥匙与切换点：明确标注未启用，绝不假装已签名。
# 维护者生成钥匙并发布首个签名版本后，按 docs/维护者签名.md 填入切换点。
# 由 tvm-common.sh 加载。

TSM_OFFICIAL_REPO=OmenTwwnmfm/tailscale-vps-manager
# 切换点：首个签名提交的完整哈希。为空 = 签名更新未启用（当前现状）。
TSM_UPDATE_CUTOVER=""
# 更新执行流程是否已实现（下载/验签/切换）。骨架阶段为 0：
# 即使填了切换点、装了信任文件，也绝不假报已启用（第八轮审计
# 低危）。实现更新流程的提交须同批把这里改成 1 并补齐验签。
TSM_UPDATE_IMPLEMENTED=0

tsm_update_status() {
  printf '== 签名自更新 ==\n'
  printf 'UPDATE_REQUIRE_SIGNED=%s（默认开）\n' "$TSM_UPDATE_REQUIRE_SIGNED"
  printf '信任文件：%s（须 root:600、父目录 root:700、非符号链接，永不自动替换）\n' "$TSM_TRUST_FILE"
  if [[ -z $TSM_UPDATE_CUTOVER ]]; then
    printf '状态：未启用。尚无维护者签名钥匙与切换点，更新功能不开放；请按 README 手动升级（先 unlock、换版、再 lock）。\n'
    printf '启用步骤见 docs/维护者签名.md：生成独立钥匙、注册 GitHub Signing Key、发布首个签名版本后填入切换点。\n'
    return 1
  fi
  printf '切换点：%s\n' "$TSM_UPDATE_CUTOVER"
  if [[ ! $TSM_UPDATE_CUTOVER =~ ^[0-9a-f]{40}$ ]]; then
    printf '状态：未启用。切换点不是完整提交哈希（40 位十六进制），签名更新不开放。\n'
    return 1
  fi
  if [[ $TSM_UPDATE_REQUIRE_SIGNED != 1 ]]; then
    printf '状态：未启用。UPDATE_REQUIRE_SIGNED 未开启，签名校验关闭时不开放更新。\n'
    return 1
  fi
  if [[ ! -f $TSM_TRUST_FILE ]]; then
    printf '状态：未启用。信任文件缺失，无签名钥匙可用。请按 docs/维护者签名.md 核对指纹后安装。\n'
    return 1
  fi
  if ! tsm_update_trust_file_ok; then
    printf '状态：未启用。信任文件权限不合规（须 root:600、父目录 root:700、非符号链接），签名更新不可用。\n'
    return 1
  fi
  # 注意（第十二轮低危）：此处子串 grep 仅骨架阶段粗筛「有没有
  # 公钥字样」，不是信任判定；实现更新流程时必须按 allowed_signers
  # 格式逐行解析并与维护者指纹比对，绝不能沿用子串判定放行。
  if ! grep -qE 'ssh-(ed25519|rsa)|ecdsa-sha2-' "$TSM_TRUST_FILE"; then
    printf '状态：未启用。信任文件中无签名公钥，签名更新不可用。\n'
    return 1
  fi
  if [[ $TSM_UPDATE_IMPLEMENTED != 1 ]]; then
    printf '状态：未启用。切换点与信任文件已就位，但更新执行流程尚未实现（骨架阶段），更新功能不开放。\n'
    return 1
  fi
  printf '状态：已启用（确认前后各验一次，目标须为切换点后代且标签签名有效）。\n'
}

# 信任文件权限检查（启用后更新流程调用；骨架先行，逻辑与 vbm 一致）
tsm_update_trust_file_ok() {
  local f=$TSM_TRUST_FILE dir owner mode downer dmode
  [[ -f $f && ! -L $f ]] || return 1
  dir=$(dirname "$f")
  [[ -d $dir && ! -L $dir ]] || return 1
  read -r owner mode <<<"$(stat -c '%u %a' "$f")"
  read -r downer dmode <<<"$(stat -c '%u %a' "$dir")"
  if tsm_test_mode; then
    [[ $mode == 600 && $dmode == 700 ]]
  else
    [[ $owner == 0 && $mode == 600 && $downer == 0 && $dmode == 700 ]]
  fi
}
