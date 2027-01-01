# shellcheck shell=bash
# 受信任加载：路径必须为 root 所有、不可被他人写入、不是符号链接。
# 由 tvm-common.sh 加载，不要单独执行。
# 测试模式（tsm_test_mode，状态目录须在临时目录下）时允许当前用户
# 所有的路径（隔离测试用）；生产路径下测试模式被忽略。

tsm_path_trusted() { # tsm_path_trusted 路径 [file|target]
  tsm_paths_trusted "${2:-file}" "$1"
}

tsm_paths_trusted() { # tsm_paths_trusted file|target 路径...
  local kind=$1 path metadata owner mode count=0
  shift
  local paths=()
  local -A seen=()
  for path in "$@"; do
    [[ $path == /* && $path != *[[:cntrl:]]* && $path != *'/../'* && $path != */.. &&
      $path != *'/./'* && $path != */. && $path != *'//'* && ( $path == / || $path != */ ) ]] || return 1
    [[ $kind != file || ( -f $path && ! -L $path ) ]] || return 1
    while :; do
      [[ -z ${seen[$path]:-} ]] || break
      seen[$path]=1
      [[ ! -L $path ]] || return 1
      if [[ -e $path ]]; then
        paths+=("$path")
      elif [[ $kind == file ]]; then
        return 1
      fi
      [[ $path != / ]] || break
      [[ $kind != file ]] || ! tsm_test_mode || break
      path=${path%/*}
      [[ -n $path ]] || path=/
    done
  done
  ((${#paths[@]})) || return 0
  metadata=$(stat -c '%u %a' -- "${paths[@]}") || return 1
  while read -r owner mode; do
    [[ $owner == 0 ]] || { tsm_test_mode && [[ $owner == "$EUID" ]]; } || return 1
    [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || return 1
    count=$((count + 1))
  done <<<"$metadata"
  ((count == ${#paths[@]}))
}

# 专用服务用户属主的路径信任检查（第九轮审计 10）：WebDAV 数据
# 目录按部署计划属主为 tsm-webdav、cloudflared 配置常属主为
# cloudflared，要求全链 root 属主会让部署后所有非恢复命令被砖。
# 放宽到：每一已存在组件属主为 root 或该专用用户、不可被组/他人
# 写入、非符号链接；普通用户属主、宽权限、符号链接仍拒绝。
# 专用用户不存在时只认 root。尚不存在的组件只查已存在祖先
# （与 target 语义一致，部署前校验不误拒）。
tsm_path_trusted_dedicated() { # tsm_path_trusted_dedicated 路径 专用用户名
  local path=$1 user=$2 dedicated_uid="" p metadata owner mode
  [[ $path == /* && $path != *[[:cntrl:]]* && $path != *'/../'* && $path != */.. &&
    $path != *'/./'* && $path != */. && $path != *'//'* && ( $path == / || $path != */ ) ]] || return 1
  if command -v getent >/dev/null 2>&1; then
    dedicated_uid=$(getent passwd "$user" 2>/dev/null | awk -F: 'NR==1{print $3}')
    [[ $dedicated_uid =~ ^[0-9]+$ ]] || dedicated_uid=""
  fi
  p=$path
  while :; do
    [[ ! -L $p ]] || return 1
    if [[ -e $p ]]; then
      metadata=$(stat -c '%u %a' -- "$p") || return 1
      read -r owner mode <<<"$metadata"
      [[ $owner == 0 || ( -n $dedicated_uid && $owner == "$dedicated_uid" ) ]] || return 1
      [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || return 1
    fi
    [[ $p != / ]] || break
    p=${p%/*}
    [[ -n $p ]] || p=/
  done
}

# 环境变量给出的路径覆盖必须通过同样的信任检查，防止用环境变量把
# 状态/配置/快照路径指向普通用户可写位置再以 root 写入。
tsm_validate_environment() {
  # 测试注入钩子只许在有效测试模式下出现；生产环境出现即拒绝启动，
  # 防止控制 root 进程环境者把锁网/回滚命令执行换成任意程序。
  if ! tsm_test_mode; then
    local hook
    for hook in TSM_SYSCTL_CMD TSM_SETUP_EXIT_SYSCTL; do
      if [[ -n ${!hook:-} ]]; then
        printf '错误：%s 是测试注入钩子，生产模式下禁止设置。\n' "$hook" >&2
        return 1
      fi
    done
    for hook in TSM_FW_EXEC TSM_GUARD_TIMER_CMD TSM_TAILSCALE_CMD TSM_CLOUDFLARED_CMD TSM_SYSTEMCTL_CMD TSM_APT_GET_CMD TSM_DNF_CMD TSM_CURL_CMD TSM_SSHD_CMD TSM_SETUP_OS_RELEASE TSM_SETUP_KEYRING_DIR TSM_SETUP_SOURCES_DIR TSM_SETUP_SSHD_DROPIN TSM_SETUP_SSH_SOCKET_DROPIN TSM_SETUP_CF_CERT TSM_SETUP_CF_CRED_DIR TSM_SETUP_CF_BIN TSM_SETUP_YUM_REPOS_DIR; do
      if [[ -n ${!hook:-} ]]; then
        printf '错误：%s 是测试注入钩子，生产模式下禁止设置。\n' "$hook" >&2
        return 1
      fi
    done
  else
    return 0
  fi
  local name value
  # 可写状态类路径不得指向系统关键目录（防 TSM_LOCK=/etc/passwd
  # 截断、TSM_STATE=/etc 被 chmod）；配置/信任文件在 /etc 下正常。
  for name in TSM_STATE TSM_LOG TSM_LOCK TSM_GUARD_STATE TSM_FW_SNAPSHOT; do
    value=${!name:-}
    [[ -n $value ]] || continue
    local kind="file"
    [[ $name == TSM_STATE ]] && kind=state
    if ! tsm_path_writable_ok "$value" "$kind"; then
      printf '错误：环境路径 %s=%s 不是合理的可写路径（宽目录/系统关键/敏感文件），拒绝启动。\n' "$name" "$value" >&2
      return 1
    fi
  done
  for name in TSM_CONF TSM_STATE TSM_LOG TSM_LOCK TSM_GUARD_STATE \
    TSM_FW_SNAPSHOT TSM_TRUST_FILE TSM_CLOUDFLARED_CONF TSM_WEBDAV_DIR; do
    value=${!name:-}
    [[ -n $value ]] || continue
    # WebDAV 数据目录/cloudflared 配置按部署布局属主为专用用户
    # 合法（第九轮审计 10），其余路径仍须全链 root 属主。
    case $name in
      TSM_WEBDAV_DIR|TSM_CLOUDFLARED_CONF)
        local dedicated_user=tsm-webdav
        [[ $name == TSM_CLOUDFLARED_CONF ]] && dedicated_user=cloudflared
        tsm_path_trusted_dedicated "$value" "$dedicated_user" || {
          printf '错误：环境路径 %s 未通过 root/%s 属主、权限或符号链接检查；任意路径仅可用于 TSM_TEST_MODE=1 隔离测试。\n' "$name" "$dedicated_user" >&2
          return 1
        } ;;
      *)
        tsm_path_trusted "$value" target || {
          printf '错误：环境路径 %s 未通过 root 属主、权限或符号链接检查；任意路径仅可用于 TSM_TEST_MODE=1 隔离测试。\n' "$name" >&2
          return 1
        } ;;
    esac
    [[ ! -e $value || -f $value || -d $value ]] || return 1
    [[ $name != TSM_WEBDAV_DIR || ! -e $value || -d $value ]] || return 1
    [[ $name != TSM_CLOUDFLARED_CONF || ! -e $value || -f $value ]] || return 1
  done
}
