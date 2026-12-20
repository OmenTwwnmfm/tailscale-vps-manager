#!/usr/bin/env bash
# CI 签名门禁（push main 时）：验本次 push 引入 main 的
# 全部提交均可被维护者 allowed-signers 验证。口径与
# CONTRIBUTING「签名与合并」/ docs/维护者签名.md 对齐
# （第二十七轮中危 13），改这里必须同步改文档，反之亦然。
#
# allowed-signers 来源：优先 push 前提交（BEFORE）的树
# ——删文件/换钥匙自拆门禁不生效，钥匙轮换须先用旧钥匙
# 签名把新钥匙行加进去（见维护者签名.md 轮换流程）；
# BEFORE 树无此文件而当前树有（首次引入）时用当前树，
# 引入提交本身也要能被新钥匙验证；两处都无且历史
# 从未有过才警告跳过，历史曾有而被删则 fail
# （删文件自拆堵死，第二十九轮中危 9）。
#
# 验签范围：
# - BEFORE 是 HEAD 祖先（普通 push）：BEFORE..HEAD 全部。
# - BEFORE 对象存在但非祖先（强推改写）：HEAD 中不属于
#   BEFORE 历史的全部提交（rev-list HEAD ^BEFORE）——
#   此前只验 HEAD，强推可把未签名提交埋进历史中段。
# - BEFORE 全零（首推）：只能验 HEAD 并警告。
# - BEFORE 空/未设置：fail-closed（第三十二轮 A4），
#   首推口径只认全零 SHA，空值不当首推放行。
# - BEFORE 非零但对象不在克隆内（强推后旧历史被
#   孤立、checkout 未 fetch 到）：先尝试按 SHA
#   fetch before（第二十八轮中危），仍取不到时
#   fail-closed 拒绝（第三十一轮 A4：不论
#   allowed-signers 是否存在，BEFORE 畸形/取不到
#   都先于 signers 缺失警告跳过），不再只验
#   HEAD 放行埋藏的未签名提交。
# 这是纪律门禁不是信任根：能推 main 者也能改本脚本。
set -uo pipefail

before=${BEFORE:-}
signers=""
signers_tmp=""
cleanup() {
  [[ -n $signers_tmp ]] && rm -f "$signers_tmp"
}
trap cleanup EXIT

before_valid=0
before_nonzero=0
if [[ $before =~ ^[0-9a-f]{40}$ &&
      $before != 0000000000000000000000000000000000000000 ]]; then
  before_nonzero=1
  if ! git cat-file -e "$before^{commit}" 2>/dev/null; then
    # fetch before（强推孤立旧历史时 checkout 的
    # fetch-depth 0 也取不到 before 对象）
    git fetch --no-tags origin "$before" \
      >/dev/null 2>&1 || true
  fi
  if git cat-file -e "$before^{commit}" 2>/dev/null; then
    before_valid=1
  fi
fi

if ((before_valid)) &&
   git cat-file -e "$before:docs/maintainer-allowed-signers" \
     2>/dev/null; then
  signers_tmp=$(mktemp)
  git show "$before:docs/maintainer-allowed-signers" \
    >"$signers_tmp"
  signers=$signers_tmp
elif [[ -f docs/maintainer-allowed-signers ]]; then
  signers=docs/maintainer-allowed-signers
fi

# BEFORE 异常检查前移（第三十一轮 A4）：畸形/
# 取不到先 fail-closed，再谈 signers 缺失警告
# 跳过——此前 signers 缺失警告在前，强推改写删
# signers（HEAD 历史从未有过）+ 旧 BEFORE 不可
# fetch 时警告放行，fail-closed 分支不可达。
if [[ -z $before ]]; then
  echo "::error::push before 为空或未设置，签名门禁 fail-closed 拒绝（首推须传全零 SHA）"
  exit 1
fi
if [[ -n $before && $before_nonzero == 0 &&
      $before != 0000000000000000000000000000000000000000 ]]; then
  echo "::error::push before 格式异常，签名门禁 fail-closed 拒绝"
  exit 1
fi
if ((before_nonzero && ! before_valid)); then
  echo "::error::push before 对象取不到（fetch 后仍不可用），无法确认强推改写范围，签名门禁 fail-closed 拒绝；维护者须本地逐提交验签并核查强推原因"
  exit 1
fi
if [[ -z $signers ]]; then
  # 删文件自拆堵死（第二十九轮中危 9）：当前树与
  # BEFORE 树都缺失，但 HEAD 历史曾有此文件 =
  # 删除已进 main，fail；从未有过才警告跳过。
  if [[ -n $(git rev-list -1 HEAD -- \
        docs/maintainer-allowed-signers 2>/dev/null) ]]; then
    echo "::error::docs/maintainer-allowed-signers 已被删除（历史中曾存在），签名门禁 fail-closed 拒绝；钥匙轮换只能追加/替换行，不得删文件"
    exit 1
  fi
  echo "::warning::docs/maintainer-allowed-signers 不存在，签名门禁未启用（待维护者完成签名设置）"
  exit 0
fi
if [[ ! -s $signers ]]; then
  echo "::error::allowed-signers 为空，签名门禁 fail-closed 拒绝"
  exit 1
fi

commits=""
if ((before_valid)) &&
   git merge-base --is-ancestor "$before" HEAD 2>/dev/null; then
  commits=$(git rev-list "$before..HEAD")
elif ((before_valid)); then
  echo "::warning::push before 非 HEAD 祖先（强推改写），签名门禁验 HEAD 中不属于 before 历史的全部提交"
  commits=$(git rev-list HEAD "^$before")
else
  echo "::warning::push before 为全零（首推），签名门禁只能验 HEAD；首推前维护者须本地逐提交验签（见 CONTRIBUTING）"
  commits=$(git rev-parse HEAD)
fi
if [[ -z ${commits//[[:space:]]/} ]]; then
  echo "本次 push 无新提交，签名门禁通过"
  exit 0
fi

fail=0
for c in $commits; do
  if ! git -c gpg.ssh.allowedSignersFile="$signers" \
       verify-commit "$c" >/dev/null 2>&1; then
    echo "::error::main 提交 $c 未通过维护者签名验证"
    fail=1
  fi
done
((fail == 0))
