#!/usr/bin/env bash
# tailscale-vps-manager 安装/启动入口
# 用法：sudo bash ./run.sh [子命令]
set -Eeuo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
BIN=/usr/local/bin/tsm

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  echo "[错误] 请使用 root 运行：sudo bash ./run.sh" >&2
  exit 1
fi

# 拒绝从普通用户可写的目录以 root 运行（防止被替换脚本提权）
check_path_safe() {
  local p="$1"
  while [[ -n "$p" && "$p" != "/" ]]; do
    local owner mode
    owner=$(stat -c '%u' "$p")
    mode=$(stat -c '%a' "$p")
    if [[ "$owner" != "0" ]] || (( (8#$mode & 8#022) != 0 )); then
      echo "[错误] $p 不是 root 所有或可被他人写入；请将仓库放到 /opt 下（root 所有、755）。" >&2
      exit 1
    fi
    p=$(dirname "$p")
  done
}
check_path_safe "$REPO_DIR"
[[ -f $REPO_DIR/scripts/tsm-manager.sh && ! -L $REPO_DIR/scripts/tsm-manager.sh ]] || exit 1
check_path_safe "$REPO_DIR/scripts/tsm-manager.sh"

# 路径将嵌入生成的入口脚本，含单引号/控制字符直接拒绝，防注入。
case $REPO_DIR in
  *"'"*|*[[:cntrl:]]*)
    echo "[错误] 仓库路径含单引号或控制字符：$REPO_DIR" >&2
    exit 1
    ;;
esac
install -d -m 755 /usr/local/bin
install -d -m 700 /etc/tailscale-vps-manager /var/lib/tailscale-vps-manager
BIN_TMP=$(mktemp /usr/local/bin/.tsm.XXXXXX)
trap 'rm -f "$BIN_TMP"' EXIT
cat >"$BIN_TMP" <<EOF
#!/usr/bin/env bash
exec bash '$REPO_DIR/scripts/tsm-manager.sh' "\$@"
EOF
chmod 755 "$BIN_TMP"
mv -f "$BIN_TMP" "$BIN"
trap - EXIT
echo "[信息] 已安装/修复全局命令：$BIN"

exec bash "$REPO_DIR/scripts/tsm-manager.sh" "$@"
