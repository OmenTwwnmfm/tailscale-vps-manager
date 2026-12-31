# shellcheck shell=bash
# shellcheck disable=SC2034
# 安装器与菜单共用签名发布版更新流程；运行数据不参与替换。
TSM_OFFICIAL_REPO=OmenTwwnmfm/tailscale-vps-manager
TSM_UPDATE_CUTOVER="e5dfd8f667ba248952b53ad8cad0a019511b4774"
TSM_UPDATE_IMPLEMENTED=1
TSM_UPDATE_WORK="" TSM_UPDATE_TARGET="" TSM_UPDATE_TAG=""
TSM_UPDATE_TRUST_HASH="" TSM_UPDATE_PROGRAM_HASH=""

tsm_update_git() {
  GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_NO_REPLACE_OBJECTS=1 \
    git -c core.hooksPath=/dev/null -c core.fsmonitor=false \
    -c credential.helper= -c core.askPass=false \
    -c protocol.ext.allow=never -c protocol.file.allow=never \
    -c gpg.format=ssh -c gpg.ssh.program=ssh-keygen \
    -c gpg.openpgp.program=false -c gpg.x509.program=false "$@"
}

tsm_update_trust_file_ok() {
  local f=${1:-$TSM_TRUST_FILE} dir owner mode links downer dmode
  [[ $f == /* && $f != "$TSM_ROOT/"* && -f $f && ! -L $f ]] || return 1
  tsm_path_trusted "$f" || return 1
  dir=${f%/*}
  read -r owner mode links < <(stat -c '%u %a %h' -- "$f")
  read -r downer dmode < <(stat -c '%u %a' -- "$dir")
  [[ $mode == 600 && $dmode == 700 && $links == 1 ]] || return 1
  tsm_test_mode || [[ $owner == 0 && $downer == 0 ]]
}

tsm_update_cleanup() {
  if [[ -n $TSM_UPDATE_WORK && -d $TSM_UPDATE_WORK && ! -L $TSM_UPDATE_WORK ]]; then
    case ${TSM_UPDATE_WORK##*/} in .tvm-update.*) rm -rf -- "$TSM_UPDATE_WORK" ;; esac
  fi
  TSM_UPDATE_WORK=""
}

tsm_update_helper() {
  tsm_path_trusted "$TSM_SCRIPTS_DIR/tvm-program.py" || return 1
  tsm_python3 "$TSM_SCRIPTS_DIR/tvm-program.py" "$@"
}

tsm_update_verify() { # 裸仓库 tag 固定提交 信任文件
  local repo=$1 tag=$2 target=$3 trust=$4 actual commit version commits
  [[ $target =~ ^[0-9a-f]{40}$ && $tag =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]] || return 1
  tsm_update_trust_file_ok "$trust" || { printf '[更新] 缺少安全的源码树外信任文件：%s（文件 600、父目录 700）。\n' "$trust" >&2; return 1; }
  [[ $(tsm_update_git -C "$repo" cat-file -t "refs/tags/$tag") == tag ]] || { printf '[更新] 发布标签不是签名注释标签。\n' >&2; return 1; }
  actual=$(tsm_update_git -C "$repo" rev-parse --verify "refs/tags/$tag^{commit}") || return 1
  [[ $actual == "$target" ]] || return 1
  version=$(tsm_update_git -C "$repo" show "$target:VERSION") || return 1
  [[ $tag == "v$version" ]] || return 1
  tsm_update_git -C "$repo" merge-base --is-ancestor "$TSM_UPDATE_CUTOVER" "$target" || return 1
  tsm_update_git -C "$repo" merge-base --is-ancestor "$target" refs/heads/main || return 1
  tsm_update_git -C "$repo" -c "gpg.ssh.allowedSignersFile=$trust" verify-tag "refs/tags/$tag" >/dev/null 2>&1 || { printf '[更新] 发布标签未通过受信任的 SSH 签名校验。\n' >&2; return 1; }
  commits=$(tsm_update_git -C "$repo" rev-list "$TSM_UPDATE_CUTOVER..$target") || return 1
  while IFS= read -r commit; do
    [[ -n $commit ]] || continue
    tsm_update_git -C "$repo" -c "gpg.ssh.allowedSignersFile=$trust" verify-commit "$commit" >/dev/null 2>&1 || { printf '[更新] 提交 %s 未通过 SSH 签名校验。\n' "$commit" >&2; return 1; }
  done <<<"$TSM_UPDATE_CUTOVER${commits:+$'\n'$commits}"
}

tsm_update_status() {
  printf '== 签名程序更新 ==\n当前版本：%s\n来源：https://github.com/%s（签名发布标签）\n' "$TSM_VERSION_LABEL" "$TSM_OFFICIAL_REPO"
  printf '信任文件：%s（不随程序更新替换）\n' "$TSM_TRUST_FILE"
  if [[ $TSM_UPDATE_IMPLEMENTED != 1 || $TSM_UPDATE_REQUIRE_SIGNED != 1 ||
        ! $TSM_UPDATE_CUTOVER =~ ^[0-9a-f]{40}$ ]] || ! tsm_update_trust_file_ok; then
    printf '状态：未启用；须开启签名要求并按 docs/维护者签名.md 安装受信任公钥。\n'
    return 1
  fi
  if ! ssh-keygen -lf "$TSM_TRUST_FILE" >/dev/null 2>&1; then
    printf '状态：未启用；信任文件中无签名公钥或公钥无法解析。\n'
    return 1
  fi
  printf '状态：已启用；打开交互菜单时检查，输入 yes 更新，0 跳过；tvm update 可手动检查。\n'
}

tsm_update_new_work() {
  tsm_update_cleanup
  local parent=${1%/*}
  tsm_path_trusted "$parent" target || return 1
  TSM_UPDATE_WORK=$(mktemp -d "$parent/.tvm-update.XXXXXXXX") || return 1
  chmod 700 "$TSM_UPDATE_WORK" || return 1
}

tsm_update_prepare() { # 网络超时秒数
  local budget=${1:-20} tags tag repo
  tsm_require_root || return 1
  [[ $TSM_UPDATE_REQUIRE_SIGNED == 1 ]] && tsm_update_trust_file_ok || { tsm_update_status; return 1; }
  tsm_have git && tsm_have timeout && tsm_have python3 && tsm_have ssh-keygen || { printf '[更新] 缺少 git/timeout/python3/ssh-keygen。\n' >&2; return 1; }
  tsm_update_new_work "$TSM_ROOT" || return 1
  repo=$TSM_UPDATE_WORK/repository
  tsm_update_git init --bare --quiet "$repo" || return 1
  if ! GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 \
      timeout --kill-after=1 "$budget" git -c credential.helper= -c core.askPass=false \
      -c protocol.ext.allow=never -c protocol.file.allow=never -C "$repo" fetch --quiet --no-tags \
      "https://github.com/$TSM_OFFICIAL_REPO.git" \
      'refs/heads/main:refs/heads/main' 'refs/tags/*:refs/tags/*' </dev/null; then
    printf '[更新] 暂时无法连接发布源，继续使用本地程序。\n' >&2
    return 1
  fi
  tags=$(tsm_update_git -C "$repo" for-each-ref --format='%(refname:strip=2)' refs/tags) || return 1
  tag=$(printf '%s\n' "$tags" | grep -E '^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$' | sort -V | tail -n 1) || return 1
  [[ -n $tag ]] || { printf '[更新] 发布源没有有效版本标签。\n' >&2; return 1; }
  TSM_UPDATE_TAG=$tag
  TSM_UPDATE_TARGET=$(tsm_update_git -C "$repo" rev-parse --verify "refs/tags/$tag^{commit}") || return 1
  tsm_update_verify "$repo" "$tag" "$TSM_UPDATE_TARGET" "$TSM_TRUST_FILE" || return 1
  TSM_UPDATE_TRUST_HASH=$(sha256sum -- "$TSM_TRUST_FILE") || return 1
  TSM_UPDATE_PROGRAM_HASH=$(tsm_update_helper fingerprint --target "$TSM_ROOT") || return 1
  tsm_update_helper prepare --repo "$repo" --commit "$TSM_UPDATE_TARGET" \
    --tag "$tag" --target "$TSM_ROOT" --stage "$TSM_UPDATE_WORK"
}

tsm_update_guard_ok() {
  local status
  status=$(tsm_guard_status) || return 1
  case $status in
    none|unlocked|rolled-back) return 0 ;;
    *) printf '[更新] 当前锁网状态为 %s；保留当前程序，请先按原流程 tvm unlock 后更新。\n' "$status" >&2; return 1 ;;
  esac
}

tsm_update_protected_apply() { # 目标目录
  tsm_update_helper apply --target "$1" --stage "$TSM_UPDATE_WORK" \
    --commit "$TSM_UPDATE_TARGET" --tag "$TSM_UPDATE_TAG" \
    --protect "$TSM_STATE" --protect "$TSM_CONF" --protect "$TSM_LOG" \
    --protect "$TSM_GUARD_STATE" --protect "$TSM_FW_SNAPSHOT" \
    --protect "$TSM_LOCK" --protect "$TSM_TRUST_FILE" \
    --protect "$TSM_CLOUDFLARED_CONF" --protect "$TSM_WEBDAV_DIR"
}

tsm_update_apply() {
  local rc=0 hash
  tsm_require_root && tsm_update_guard_ok || return 1
  tsm_lock_acquire || return $?
  if ! tsm_update_guard_ok || ! tsm_update_trust_file_ok; then
    rc=1
  else
    hash=$(sha256sum -- "$TSM_TRUST_FILE") || hash=""
    if [[ $hash != "$TSM_UPDATE_TRUST_HASH" ||
          $(tsm_update_helper fingerprint --target "$TSM_ROOT") != "$TSM_UPDATE_PROGRAM_HASH" ]]; then
      printf '[更新] 确认期间程序或信任文件发生变化，请重新检查。\n' >&2
      rc=1
    elif ! tsm_update_verify "$TSM_UPDATE_WORK/repository" "$TSM_UPDATE_TAG" "$TSM_UPDATE_TARGET" "$TSM_TRUST_FILE"; then
      rc=1
    else
      tsm_update_protected_apply "$TSM_ROOT" || rc=$?
    fi
  fi
  tsm_lock_release
  return "$rc"
}

tsm_update_prompt() {
  local answer
  [[ -t 0 && -t 1 ]] || { printf '[更新] 当前不是交互终端，仅检查，不替换程序。\n'; return 1; }
  while :; do
    printf '输入 yes 更新程序，输入 0 跳过并进入控制台：'
    IFS= read -r answer || return 1
    case $answer in
      yes) return 0 ;;
      0|00) return 1 ;;
      *) printf '请输入 yes 或 0；当前尚未更新。\n' ;;
    esac
  done
}

tsm_update_offer() { # startup|manual|check
  local mode=${1:-manual} rc=0 budget=20
  [[ $mode != startup ]] || budget=6
  printf '[更新] 正在检查签名发布版本……\n'
  tsm_update_prepare "$budget" || rc=$?
  case $rc in
    0) ;;
    3) printf '[更新] 当前程序已是最新签名发布版。\n'; tsm_update_cleanup; return 0 ;;
    *) tsm_update_cleanup; return 1 ;;
  esac
  printf '[更新] 当前 v%s → %s；发布标签与提交签名均已校验。\n' "$TSM_VERSION" "$TSM_UPDATE_TAG"
  printf '只替换程序；配置、状态、快照、日志和其他额外文件保留。\n'
  if [[ $mode == check ]] || ! tsm_update_guard_ok || ! tsm_update_prompt; then
    tsm_update_cleanup
    return 0
  fi
  if ! tsm_update_apply; then tsm_update_cleanup; return 1; fi
  tsm_update_cleanup
  printf '[更新] 程序已更新，重新打开控制台。\n'
  exec /bin/bash --posix "$TSM_ROOT/scripts/tvm-manager.sh" _updated-menu
}

tsm_update_startup() {
  [[ -t 0 && -t 1 ]] || return 0
  tsm_update_offer startup || true
}

tsm_update_bootstrap_trust() { # 已验签的首次信任文件；调用方须持有安装锁
  local source=$1 parent=${TSM_TRUST_FILE%/*} owner mode
  [[ ! -e $TSM_TRUST_FILE && ! -L $TSM_TRUST_FILE ]] || return 1
  tsm_path_trusted "$TSM_TRUST_FILE" target || return 1
  # mkdir 不修改已有目录权限；拒绝把 /etc 等共享目录改成 700。
  (umask 077; mkdir -p -- "$parent") || return 1
  read -r owner mode < <(stat -c '%u %a' -- "$parent")
  [[ $mode == 700 ]] && { tsm_test_mode || [[ $owner == 0 ]]; } || return 1
  (umask 077; set -o noclobber; cat -- "$source" >"$TSM_TRUST_FILE") || return 1
  tsm_update_trust_file_ok
}

tsm_update_install() { # 独立源码目录 -> 已有或新目标目录
  local target=${1:-/opt/tailscale-vps-manager} tag repo trust main_ref trust_hash bootstrap=0 rc=0
  tsm_require_root || return 1
  [[ $target == /* && $target != / && $target != "$TSM_ROOT" &&
     $target != "$TSM_ROOT/"* && $TSM_ROOT != "$target/"* &&
     $target != *"'"* && $target != *[[:cntrl:]]* ]] || { printf '[安装] 请从独立的源码目录运行 run.sh install /opt/tailscale-vps-manager；目录不能重叠，目标路径不能含单引号或控制字符。\n' >&2; return 1; }
  [[ $TSM_TRUST_FILE != "$target" && $TSM_TRUST_FILE != "$target/"* ]] || { printf '[安装] 信任文件必须放在目标程序目录之外。\n' >&2; return 1; }
  tsm_path_trusted "$target" target && tsm_update_guard_ok || return 1
  tsm_update_new_work "$target" || return 1
  repo=$TSM_UPDATE_WORK/repository
  main_ref=refs/heads/main
  tsm_update_git -C "$TSM_ROOT" rev-parse --verify "$main_ref" >/dev/null 2>&1 || main_ref=refs/remotes/origin/main
  tsm_update_git init --bare --quiet "$repo" || rc=1
  if ((rc == 0)); then
    GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null \
      git -c protocol.file.allow=always -C "$repo" fetch --quiet --no-tags "$TSM_ROOT" \
      "$main_ref:refs/heads/main" 'refs/tags/*:refs/tags/*' || rc=1
  fi
  tag=v$TSM_VERSION
  TSM_UPDATE_TAG=$tag
  TSM_UPDATE_TARGET=$(tsm_update_git -C "$TSM_ROOT" rev-parse HEAD) || rc=1
  trust=$TSM_TRUST_FILE
  if [[ ! -e $trust && ! -L $trust ]]; then
    trust=$TSM_UPDATE_WORK/allowed_signers
    # 首次安装只引导已公布的固定公钥，不从目标树自动信任新钥匙。
    printf 'OmenTwwnmfm ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIL05OqbXWnQrGD6ORaR2spqA8Sa55TuQTzm9N+M9AOsE\n' >"$trust"
    chmod 600 "$trust" || rc=1
    bootstrap=1
  fi
  if ((rc == 0)); then
    tsm_update_verify "$repo" "$tag" "$TSM_UPDATE_TARGET" "$trust" || rc=1
    trust_hash=$(sha256sum -- "$trust") || rc=1
  fi
  if ((rc == 0)); then
    tsm_update_helper prepare --repo "$repo" --commit "$TSM_UPDATE_TARGET" --tag "$tag" \
      --target "$target" --stage "$TSM_UPDATE_WORK" || rc=$?
    ((rc != 3)) || rc=0
  fi
  if ((rc == 0)); then
    tsm_lock_acquire || rc=$?
    if ((rc == 0)); then
      if tsm_update_guard_ok && tsm_update_trust_file_ok "$trust" &&
          [[ $(sha256sum -- "$trust") == "$trust_hash" ]] &&
          tsm_update_verify "$repo" "$tag" "$TSM_UPDATE_TARGET" "$trust"; then
        if ((bootstrap == 1)); then
          tsm_update_bootstrap_trust "$trust" || rc=1
        fi
        if ((rc == 0)); then tsm_update_protected_apply "$target" || rc=$?; fi
      else
        rc=1
      fi
      tsm_lock_release
    fi
  fi
  tsm_update_cleanup
  ((rc == 0)) || return "$rc"
  exec /bin/bash --posix "$target/run.sh"
}
