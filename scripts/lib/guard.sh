# shellcheck shell=bash
# 确认+超时自动回滚 guard（照 vhm 模式，审计 H3/H4 修复版）：
# 快照 -> 先写 pending 状态（含 deadline）-> 启动回滚计时 -> 应用规则
# -> 维护者经 tailnet 新连接 confirm 才生效；超时自动恢复快照。
# 计时器优先 systemd（transient timer + 开机兜底 unit），不可用时
# 降级 nohup 并明确警告（重启后计时消失）。
# 绝不把维护者锁在门外是第一原则。由 tvm-common.sh 加载。

# guard 状态文件键值：backend, deadline_epoch, timer_pid, timer_kind,
# status(pending|confirmed|rolled-back|unlocked|rollback-failed),
# lock_epoch（第十五轮中危 3：锁规则应用时刻+1s 的新连接
# 证明阈值；0/缺失表示尚未应用或旧状态，confirm fail-closed）、
# lock_boot_epoch（第十六轮中危 2：同一时刻在 boot 域的
# 阈值 btime+uptime+1；第十七轮中危 2 起只作旧 pending
# 兼容字段保留——btime 随墙钟跳变漂移，墙钟前跳后
# btime+starttime/CLK_TCK 会把旧 sshd 进程时刻抬过旧
# 阈值，故不再单独采信，见 confirm 降级口径）、
# lock_uptime_ticks（第十七轮中危 2：同一时刻在 uptime
# 域的阈值，单位 CLK_TCK ticks，含 +1s 余量；与 sshd
# 进程 /proc/<pid>/stat starttime 直接比较，不经 btime，
# 墙钟回拨/前跳都不改变先后关系。0/缺失为旧 pending，
# confirm 对 sshd 另须元组不在基线）
tsm_guard_write_state() {
  local backend=$1 deadline=$2 pid=$3 status=$4 kind=${5:-}
  local lock_epoch=${6:-0} lock_boot_epoch=${7:-0}
  local lock_uptime_ticks=${8:-0}
  # 代次/证据哈希（第二十八轮中危）+ 状态格式标记
  # （第二十九轮中危 2）：state_format=2 表示本状态
  # 承诺证据字段完整（pending 三证据齐全；
  # confirmed/rollback-failed 代次+快照哈希齐全且
  # 基线哈希为空；第四十五轮追加2 起另含
  # tailnet_ports 字段绑定，剥字段降级全端口判
  # 证据不足）。标记由写入后完整性派生，不接受
  # 调用方传参；lock 中间态/legacy 不完整不写标记，
  # 终态证据与标记一并清除。畸形证据报错不清零；
  # 带标记状态写入后不完整拒绝（防剥字段降级洗白）。
  local generation=${9:-} snapshot_sha256=${10:-}
  local baseline_sha256=${11:-}
  # tailnet 端口白名单生效集（第四十一轮）：pending/
  # confirmed/rollback-failed 落盘，旧状态无字段按空
  # （旧形态）迁移；首次 pending 取配置值，后续保留
  # 状态集（改配置不直接改已锁规则，变更走 unlock->
  # lock pending/confirm）；终态清除。
  local tailnet_ports=${12:-} _old_ports=""
  local _old_status="" _old_ports_present=0
  _old_ports=$(tsm_guard_read tailnet_ports 2>/dev/null || true)
  _old_status=$(tsm_guard_read status 2>/dev/null || true)
  _old_status=${_old_status,,}
  # 重复 status 键（第四十九轮低危）：同名多行
  # 取末值口径歧义，旧状态按 unknown 处理，
  # pending/confirmed 写盘拒绝洗白，
  # rollback-failed 记录不砖。
  if [[ $(_tsm_guard_key_count status) -gt 1 ]]; then
    _old_status=unknown
  fi
  _tsm_guard_key_present tailnet_ports && _old_ports_present=1
  case $status in
    pending|confirmed|rollback-failed)
      [[ -n $tailnet_ports ]] || tailnet_ports=$_old_ports
      [[ -n $tailnet_ports ]] ||
        tailnet_ports=${TSM_TAILNET_PORTS:-}
      ;;
    *) tailnet_ports="" ;;
  esac
  tailnet_ports=$(tsm_tailnet_ports_normalize "$tailnet_ports")
  # 旧集只做形态校验（第四十五轮追加4）：状态集
  # 以落盘集为准，配置 TSM_SSH_PORT 变更不得砖
  # confirm/repair 写盘；新集含 SSH 由配置校验+
  # lock 前置实际端口核对把关。
  if [[ -n $tailnet_ports ]] &&
     ! tsm_tailnet_ports_shape_validate "$tailnet_ports"; then
    printf '错误：guard 状态 tailnet_ports 畸形（%s），拒绝写入。经救援控制台核查后 tvm unlock/重新 lock。\n' \
      "$(tsm_strip_ctrl "$tailnet_ports")" >&2
    return 1
  fi
  local _old_gen="" _old_snap="" _old_base=""
  local _old_fmt="" _old_fmt_present=0
  _old_gen=$(tsm_guard_read generation 2>/dev/null || true)
  _old_snap=$(tsm_guard_read snapshot_sha256 2>/dev/null || true)
  _old_base=$(tsm_guard_read baseline_sha256 2>/dev/null || true)
  _old_fmt=$(tsm_guard_read state_format 2>/dev/null || true)
  _tsm_guard_key_present state_format && _old_fmt_present=1
  case $status in
    pending|confirmed|rollback-failed)
      if [[ -z $generation ]]; then
        generation=$_old_gen
        [[ -n $snapshot_sha256 ]] || snapshot_sha256=$_old_snap
        [[ -n $baseline_sha256 ]] || baseline_sha256=$_old_base
      elif [[ $generation == "$_old_gen" ]]; then
        [[ -n $snapshot_sha256 ]] || snapshot_sha256=$_old_snap
        [[ -n $baseline_sha256 ]] || baseline_sha256=$_old_base
      fi
      ;;
    *)
      generation="" snapshot_sha256="" baseline_sha256=""
      ;;
  esac
  [[ $status == pending ]] || baseline_sha256=""
  # 畸形报错不清零（终态已清全部证据，恢复出口不砖）。
  if [[ -n $generation &&
        ! $generation =~ ^[A-Za-z0-9._-]{1,128}$ ]]; then
    printf '错误：guard 状态 generation 畸形（%s），拒绝写入且不清零。经救援控制台核查状态文件后 tvm unlock/重新 lock。\n' \
      "$(tsm_strip_ctrl "$generation")" >&2
    return 1
  fi
  if [[ -n $snapshot_sha256 &&
        ! $snapshot_sha256 =~ ^[0-9a-f]{64}$ ]]; then
    printf '错误：guard 状态 snapshot_sha256 畸形（非 64 位小写 hex），拒绝写入且不清零。经救援控制台核查状态文件后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  if [[ -n $baseline_sha256 &&
        ! $baseline_sha256 =~ ^[0-9a-f]{64}$ ]]; then
    printf '错误：guard 状态 baseline_sha256 畸形（非 64 位小写 hex），拒绝写入且不清零。经救援控制台核查状态文件后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  # 完整性派生标记 + 防降级写入。tailnet_ports
  # 纳入派生（第四十五轮追加2）：旧状态为已锁且
  # 带证据标记/痕迹时字段缺失即剥离，完整性不
  # 成立、拒绝降级写入洗白（空值字段在场合法，
  # 是显式全端口旧形态）；首次 pending 自未锁
  # 状态迁移无此要求，新状态恒写字段绑定。
  local _complete=0 _fmt_line="" _ports_stripped=0
  local _old_locked=0 _trace=0
  case $_old_status in
    pending|confirmed|rollback-failed) _old_locked=1 ;;
    unlocked|rolled-back|none|"")
      # 终态/无状态：首次 pending 合法迁移。
      # 空状态仅当状态文件不存在（无痕迹时下方
      # 痕迹判定不触发）；文件存在但 status
      # 缺失/为空属未知旧状态，见下。
      if [[ -z $_old_status &&
            ( -e $TSM_GUARD_STATE || -L $TSM_GUARD_STATE ) ]]; then
        _old_locked=1
      fi
      ;;
    *)
      # 未知旧状态洗白面（第四十八轮低危）：
      # status 畸形/未知版本不是终态，核心证据
      # 剥离后写 pending/confirmed 同样拒绝，
      # rollback-failed 记录放行但保留证据标记。
      _old_locked=1
      ;;
  esac
  _tsm_guard_evidence_trace_present && _trace=1
  if ((_old_locked && _old_ports_present == 0 && _trace)); then
    _ports_stripped=1
  fi
  case $status in
    pending)
      [[ -n $generation && -n $snapshot_sha256 &&
         -n $baseline_sha256 ]] && _complete=1 ;;
    confirmed|rollback-failed)
      [[ -n $generation && -n $snapshot_sha256 ]] &&
        _complete=1 ;;
  esac
  ((_ports_stripped)) && _complete=0
  # 旧状态已锁且有证据痕迹（含快照 generation）
  # 时，核心证据（generation/snapshot_sha256）
  # 缺失的写后不完整拒绝降级洗白，与 shape
  # 校验同一痕迹集（第四十六轮低危）；第四十
  # 七轮低危扩到跨状态迁移：confirmed 剥核心
  # 后写 pending、pending 剥核心后写 confirmed
  # 同样拒绝，不靠换状态洗白。例外只有
  # rollback-failed 记录（回滚已失败时拒绝落盘
  # 会留下与实况不符的 pending/confirmed，比
  # 洗白更危险）：放行记录但强制保留
  # state_format=2 标记，形态校验仍判证据
  # 不足、后续 pending/confirmed 写盘仍被拒，
  # 不洗白。lock 中间态 pending 基线未捕获
  # （gen/snap 齐、baseline 空）核心不缺失，
  # 不在此拒；首次 pending 自未锁迁移不受此
  # 限（旧快照痕迹是上一周期残留，新证据由
  # 本次 lock 重新钉死）；终态 unlocked/
  # rolled-back 是救援出口，证据清除合法。
  local _core_missing=0 _new_locked=0
  [[ -z $generation || -z $snapshot_sha256 ]] &&
    _core_missing=1
  case $status in
    pending|confirmed|rollback-failed) _new_locked=1 ;;
  esac
  if ((_old_fmt_present || _ports_stripped ||
       (_old_locked && _trace && _core_missing))); then
    case $status in
      pending|confirmed)
        if ((_old_fmt_present)) && [[ $_old_fmt != 2 ]]; then
          printf '错误：guard 状态 state_format 畸形或为未知版本（%s），拒绝写入洗白。经救援控制台核查后 tvm unlock/重新 lock。\n' \
            "$(tsm_strip_ctrl "${_old_fmt:-空}")" >&2
          return 1
        fi
        if ((_complete == 0)); then
          printf '错误：带证据标记/痕迹的状态证据不完整（字段被剥离/清空，含 tailnet_ports），拒绝降级写入。经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
          return 1
        fi
        ;;
      rollback-failed)
        if ((_old_fmt_present)) && [[ $_old_fmt != 2 ]]; then
          printf '错误：guard 状态 state_format 畸形或为未知版本（%s），拒绝写入洗白。经救援控制台核查后 tvm unlock/重新 lock。\n' \
            "$(tsm_strip_ctrl "${_old_fmt:-空}")" >&2
          return 1
        fi
        ;;
    esac
  fi
  if ((_complete)) ||
     ((_old_locked && _trace && _new_locked &&
       (_core_missing || _ports_stripped ||
        _old_fmt_present))); then
    _fmt_line="state_format=2"
  fi
  tsm_epoch_valid "$lock_epoch" || lock_epoch=0
  tsm_epoch_valid "$lock_boot_epoch" || lock_boot_epoch=0
  _tsm_guard_ticks_valid "$lock_uptime_ticks" ||
    lock_uptime_ticks=0
  if [[ $status != pending ]]; then
    lock_epoch=0
    lock_boot_epoch=0
    lock_uptime_ticks=0
  fi
  tsm_state_init || return 1
  if [[ -L $TSM_GUARD_STATE ]] || { [[ -e $TSM_GUARD_STATE ]] && [[ ! -f $TSM_GUARD_STATE ]]; }; then
    printf '错误：guard 状态路径 %s 是符号链接或非普通文件，拒绝写入。\n' "$TSM_GUARD_STATE" >&2
    return 1
  fi
  local tmp
  tmp=$(mktemp "$TSM_STATE/.guard.state.XXXXXX") || return 1
  {
    [[ -n $_fmt_line ]] && printf '%s\n' "$_fmt_line"
    printf 'backend=%s\n' "$backend"
    printf 'deadline_epoch=%s\n' "$deadline"
    printf 'timer_pid=%s\n' "$pid"
    printf 'timer_kind=%s\n' "$kind"
    printf 'status=%s\n' "$status"
    printf 'lock_epoch=%s\n' "$lock_epoch"
    printf 'lock_boot_epoch=%s\n' "$lock_boot_epoch"
    printf 'lock_uptime_ticks=%s\n' "$lock_uptime_ticks"
    printf 'generation=%s\n' "$generation"
    printf 'snapshot_sha256=%s\n' "$snapshot_sha256"
    printf 'baseline_sha256=%s\n' "$baseline_sha256"
    printf 'tailnet_ports=%s\n' "$tailnet_ports"
  } >"$tmp" && chmod 600 "$tmp" && tsm_fsync_path "$tmp" &&
    mv -f "$tmp" "$TSM_GUARD_STATE" || {
    rm -f "$tmp"
    return 1
  }
  tsm_fsync_path "$TSM_STATE" ||
    log_warn "guard 状态目录 fsync 失败（状态已写入，断电时可能丢失）。"
}

# 窄口径更新 timer 记录（第三十五轮 M1）：证据失败
# 完整状态写盘被防降级拒绝时，新武装的计时仍须落
# 记录，否则 audit/repair/unlock 按陈旧 kind/pid
# 误判、停不到实际计时。只替换/补齐 timer_pid/
# timer_kind 两行，其余行（含空值/畸形证据）逐字
# 保留，不洗白证据、不延长 deadline。重复/变体键
# 归一为唯一 canonical 两行（读口径取最后一行，
# 留重复即歧义）。
# 读失败绝不截断（第三十六轮）：旧实现 while 循环
# 输入重定向打开失败/读中途 I/O 错误时循环提前
# 结束与正常 EOF 不可分，tmp 只剩 timer 两行仍
# mv 覆盖，销毁 status/deadline/证据等回滚依据。
# 现先显式打开校验（fd 与路径同 inode，防打开后
# 被删/换/换链接冒充），cat 快照传播读 rc（cat
# 读错误返非零，与 EOF 可分；while read 的 EOF
# 非零不再承担错误判定），只在自有快照上改写；
# mv 前独立复数 tmp：status/deadline_epoch 行
# 须存在、非 timer 行数须与原文件一致、timer
# 两行恰一行且逐字等于入参（第三十七轮：改写
# 块退出码只反映最后一条命令，timer 行 printf
# 瞬时失败/截断/重复而后续行成功时，只数非
# timer 行会假成功 mv 出缺/错 timer 记录），
# 且路径仍为同一 inode（读后被删不复活、被换
# 不覆盖新文件）。同 inode 原地改写/截断/追加
# -ef 查不出（第三十七轮）：mv 前经 fd 重读与
# 快照逐字节比对（cmp），内容变即拒绝。取舍：
# 状态文件不足 1KB、快照已在盘上，逐字节比对
# 成本可忽略且无漏检；stat 大小/mtime 会漏同
# 大小改写与恢复 mtime，哈希多一层工具依赖与
# 碰撞面，均不如 cmp。同内容原地重写比对相等
# 不误拒（无内容损失）；真变化拒绝后调用方退
# 避重读新内容。任一失败不 mv、返 1 走调用方
# 退避，原文件不动。
# 残余窗口（第三十七轮明说边界）：chmod/fsync
# 已前移到最终校验之前、fd 保持打开到 mv 之后，
# 最终 -ef/重读比对与 mv 之间只剩 mv 本身；但
# POSIX rename 无 compare-and-swap，该窗口不可
# 消除——恰在此刻同 inode 改写/换文件仍可能被
# mv 覆盖，不宣称已封死。状态目录 root:700、
# 状态文件 600 为信任界，能在此窗口写入者已具
# root 级写权限；不抗 root 竞态与第29轮口径一致。
_tsm_guard_update_timer_record() { # kind pid
  local kind=$1 pid=$2
  case $kind in
    systemd) [[ $pid == 0 ]] || return 1 ;;
    nohup|test)
      [[ $pid =~ ^[1-9][0-9]*$ ]] || return 1 ;;
    *) return 1 ;;
  esac
  [[ -f $TSM_GUARD_STATE && ! -L $TSM_GUARD_STATE ]] ||
    return 1
  tsm_state_init || return 1
  local fd snap tmp
  { exec {fd}<"$TSM_GUARD_STATE"; } 2>/dev/null ||
    return 1
  # fd 与路径须同一文件（-ef 比 dev+inode；不用
  # stat /proc/PID/fd，magic link 的 stat 结果
  # 环境相关）。fd 保持打开到 mv 前复核：期间
  # 文件被删/换/换链接，-ef 即不成立。
  if [[ ! /proc/$BASHPID/fd/$fd -ef $TSM_GUARD_STATE ||
        -L $TSM_GUARD_STATE ]]; then
    exec {fd}<&-
    return 1
  fi
  snap=$(mktemp "$TSM_STATE/.guard.state.orig.XXXXXX") ||
    { exec {fd}<&-; return 1; }
  if ! cat <&"$fd" >"$snap"; then
    exec {fd}<&-
    rm -f "$snap"
    return 1
  fi
  tmp=$(mktemp "$TSM_STATE/.guard.state.XXXXXX") ||
    { exec {fd}<&-; rm -f "$snap"; return 1; }
  local line key seen_pid=0 seen_kind=0
  local non_timer_in=0 build_rc=0
  {
    while IFS= read -r line || [[ -n $line ]]; do
      if [[ $line == *=* ]]; then
        key=${line%%=*}
        key=${key#$'\xef\xbb\xbf'}
        key=${key#"${key%%[![:space:]]*}"}
        key=${key%"${key##*[![:space:]]}"}
        case ${key,,} in
          timer_pid)
            ((seen_pid)) || printf 'timer_pid=%s\n' "$pid"
            seen_pid=1
            continue ;;
          timer_kind)
            ((seen_kind)) || printf 'timer_kind=%s\n' "$kind"
            seen_kind=1
            continue ;;
        esac
      fi
      non_timer_in=$((non_timer_in + 1))
      printf '%s\n' "$line"
    done <"$snap"
    ((seen_pid)) || printf 'timer_pid=%s\n' "$pid"
    ((seen_kind)) || printf 'timer_kind=%s\n' "$kind"
  } >"$tmp" || build_rc=$?
  # snap 保留到 mv 前重读比对（原地改写检出），
  # 各失败出口一并清理。
  # mv 前独立复数 tmp（不复用改写循环的计数）：
  # status/deadline_epoch 存在、非 timer 行数与
  # 原文件一致、timer 两行恰一行且逐字等于入参
  # 才许落盘。timer 行按规范化键计数（变体/重复
  # 都算），逐字相等另计：printf 瞬时失败丢行、
  # 截断值、重复行都会使两计数不合而拒绝。
  local non_timer_out=0 tmp_status=0 tmp_deadline=0
  local pid_lines=0 pid_exact=0 kind_lines=0 kind_exact=0
  if ((build_rc == 0)); then
    while IFS= read -r line || [[ -n $line ]]; do
      if [[ $line == *=* ]]; then
        key=${line%%=*}
        key=${key#$'\xef\xbb\xbf'}
        key=${key#"${key%%[![:space:]]*}"}
        key=${key%"${key##*[![:space:]]}"}
        case ${key,,} in
          timer_pid)
            pid_lines=$((pid_lines + 1))
            [[ $line == "timer_pid=$pid" ]] &&
              pid_exact=$((pid_exact + 1))
            continue ;;
          timer_kind)
            kind_lines=$((kind_lines + 1))
            [[ $line == "timer_kind=$kind" ]] &&
              kind_exact=$((kind_exact + 1))
            continue ;;
          status) tmp_status=1 ;;
          deadline_epoch) tmp_deadline=1 ;;
        esac
      fi
      non_timer_out=$((non_timer_out + 1))
    done <"$tmp"
  fi
  if ((build_rc != 0 || tmp_status == 0 ||
       tmp_deadline == 0 ||
       non_timer_out != non_timer_in ||
       pid_lines != 1 || pid_exact != 1 ||
       kind_lines != 1 || kind_exact != 1)); then
    exec {fd}<&-
    rm -f "$tmp" "$snap"
    return 1
  fi
  # chmod/fsync 在最终校验之前做完（第三十七轮
  # 收窄窗口）：旧顺序校验后 chmod/fsync 再 mv，
  # fsync 耗时全在窗口内；现最终校验后只剩 mv。
  if ! chmod 600 "$tmp" || ! tsm_fsync_path "$tmp"; then
    exec {fd}<&-
    rm -f "$tmp" "$snap"
    return 1
  fi
  if [[ ! /proc/$BASHPID/fd/$fd -ef $TSM_GUARD_STATE ||
        -L $TSM_GUARD_STATE ]]; then
    exec {fd}<&-
    rm -f "$tmp" "$snap"
    return 1
  fi
  # 经 fd 路径重读（读的正是打开的 inode，不跟随
  # 路径侧符号链接/FIFO 冒充），与快照逐字节比
  # 对：快照后同 inode 原地改写/截断/追加、快照
  # 读取中途被改出的撕裂快照，都会在此不合而拒
  # 绝；路径被换由前后 -ef 拦。重读失败同样拒绝。
  local snap2
  snap2=$(mktemp "$TSM_STATE/.guard.state.orig.XXXXXX") || {
    exec {fd}<&-
    rm -f "$tmp" "$snap"
    return 1
  }
  if ! cat "/proc/$BASHPID/fd/$fd" >"$snap2" ||
     ! cmp -s -- "$snap" "$snap2"; then
    exec {fd}<&-
    rm -f "$tmp" "$snap" "$snap2"
    return 1
  fi
  rm -f "$snap" "$snap2"
  if [[ ! /proc/$BASHPID/fd/$fd -ef $TSM_GUARD_STATE ||
        -L $TSM_GUARD_STATE ]]; then
    exec {fd}<&-
    rm -f "$tmp"
    return 1
  fi
  # fd 保持到 mv 之后再关；mv 与上行校验间的残余
  # 窗口不可消除，边界见函数头注释。
  if ! mv -f "$tmp" "$TSM_GUARD_STATE"; then
    exec {fd}<&-
    rm -f "$tmp"
    return 1
  fi
  exec {fd}<&-
  tsm_fsync_path "$TSM_STATE" ||
    log_warn "guard 状态目录 fsync 失败（timer 记录已写入，断电时可能丢失）。"
}

# 状态键是否存在（第二十九轮中危 2）：键规范化与
# tsm_guard_read 同口径，区分无标记与空值/畸形标记。
_tsm_guard_key_present() { # 键
  [[ -f $TSM_GUARD_STATE && ! -L $TSM_GUARD_STATE ]] ||
    return 1
  local want=${1,,} line key
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    [[ $line == *=* ]] || continue
    key=${line%%=*}
    key=${key#$'\xef\xbb\xbf'}
    key=${key#"${key%%[![:space:]]*}"}
    key=${key%"${key##*[![:space:]]}"}
    [[ ${key,,} == "$want" ]] && return 0
  done <"$TSM_GUARD_STATE"
  return 1
}

# 键出现次数（第四十九轮低危）：规范化键名
# （大小写/键侧空格变体）计数，重复 status
# 等歧义键判定用。
_tsm_guard_key_count() { # 键
  [[ -f $TSM_GUARD_STATE && ! -L $TSM_GUARD_STATE ]] || {
    printf '0'; return 0; }
  local want=${1,,} line key count=0
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    [[ $line == *=* ]] || continue
    key=${line%%=*}
    key=${key#$'\xef\xbb\xbf'}
    key=${key#"${key%%[![:space:]]*}"}
    key=${key%"${key##*[![:space:]]}"}
    [[ ${key,,} == "$want" ]] && count=$((count + 1))
  done <"$TSM_GUARD_STATE"
  printf '%s' "$count"
}

# 证据痕迹集（第四十六轮低危统一口径）：state_
# format 标记键在场，或 generation/snapshot_
# sha256/baseline_sha256 任一非空，或快照
# generation 元数据非空。shape 校验、write_state
# 防降级、pending 重应用预检三处共用同一集——
# 此前 write_state 不认快照痕迹，状态字段全剥
# 只剩快照 generation 时写盘可洗白降级。
_tsm_guard_evidence_trace_present() {
  _tsm_guard_key_present state_format && return 0
  [[ -n $(tsm_guard_read generation 2>/dev/null || true) ]] &&
    return 0
  [[ -n $(tsm_guard_read snapshot_sha256 2>/dev/null || true) ]] &&
    return 0
  [[ -n $(tsm_guard_read baseline_sha256 2>/dev/null || true) ]] &&
    return 0
  [[ -n $(tsm_fw_snapshot_meta generation 2>/dev/null || true) ]] &&
    return 0
  return 1
}

tsm_guard_read() { # tsm_guard_read 键
  # 符号链接/目录/字符设备/FIFO 不读（第八轮低危）：跟随符号链接
  # 会读到他人文件，FIFO 会阻塞；一律按无法判定返回失败。
  [[ -f $TSM_GUARD_STATE && ! -L $TSM_GUARD_STATE ]] || return 1
  # 键名规范化（审计 M8）：大小写/键侧空格变体（STATUS=pending、
  # "status =pending"）不许读成空值绕过未知状态 fail-closed；
  # 重复键取最后一行；值含 = 不截断。
  local want=${1,,} line key value found=""
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line#$'\xef\xbb\xbf'}
    [[ $line == *=* ]] || continue
    key=${line%%=*}
    key=${key#$'\xef\xbb\xbf'}
    key=${key#"${key%%[![:space:]]*}"}
    key=${key%"${key##*[![:space:]]}"}
    [[ ${key,,} == "$want" ]] || continue
    value=${line#*=}
    value=${value%$'\r'}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    found=$value
  done <"$TSM_GUARD_STATE"
  printf '%s' "$found"
}

tsm_guard_status() {
  # 无状态文件才是 none；文件存在但 status 缺失/为空属损坏，
  # 按 unknown fail-closed，不伪装未锁（低危）。状态路径是目录/
  # 字符设备（如 /dev/null）/符号链接（含悬空）同样按 unknown
  # 报错，不读成 none 静默无操作（第八轮低危）。
  if [[ ! -e $TSM_GUARD_STATE && ! -L $TSM_GUARD_STATE ]]; then
    printf 'none'
    return 0
  fi
  if [[ -L $TSM_GUARD_STATE || ! -f $TSM_GUARD_STATE ]]; then
    printf 'unknown'
    return 0
  fi
  local status
  # 重复 status 键判 unknown（第四十九轮低
  # 危）：pending+unlocked 双行取末值会把已锁
  # 状态读成未锁，歧义一律 fail-closed。
  if [[ $(_tsm_guard_key_count status) -gt 1 ]]; then
    printf 'unknown'
    return 0
  fi
  status=$(tsm_guard_read status 2>/dev/null) || status=""
  status=${status#$'\xef\xbb\xbf'}
  [[ -n $status ]] || status=unknown
  printf '%s' "${status,,}"
}

# 状态/后端白名单（审计 M3）：未知值一律 fail-closed。
tsm_guard_status_valid() {
  case $1 in
    pending|confirmed|rolled-back|unlocked|rollback-failed|none) return 0 ;;
    *) return 1 ;;
  esac
}

tsm_guard_backend_valid() {
  case $1 in
    iptables|nftables) return 0 ;;
    *) return 1 ;;
  esac
}

# 有效后端：状态文件优先；状态后端损坏/缺失时回退快照记录的后端，
# 恢复路径不因状态一处写坏而砖掉。
tsm_guard_effective_backend() {
  local backend
  backend=$(tsm_guard_read backend 2>/dev/null || true)
  backend=${backend,,}
  if tsm_guard_backend_valid "$backend"; then
    printf '%s' "$backend"
    return 0
  fi
  if declare -F tsm_fw_snapshot_backend >/dev/null; then
    backend=$(tsm_fw_snapshot_backend 2>/dev/null || true)
    if tsm_guard_backend_valid "$backend"; then
      printf '%s' "$backend"
      return 0
    fi
  fi
  return 1
}

# epoch 校验：纯数字且长度合理，防超大数值算术溢出回绕。
tsm_epoch_valid() {
  [[ $1 =~ ^(0|[1-9][0-9]*)$ ]] && ((${#1} <= 11))
}

# uptime ticks 校验：纯数字且长度合理（13 位足够
# CLK_TCK=1000 时约 317 年开机时长），防超大数值算术
# 溢出回绕成小阈值让旧进程冒充新连接。
_tsm_guard_ticks_valid() {
  [[ $1 =~ ^(0|[1-9][0-9]*)$ ]] && ((${#1} <= 13))
}

# deadline 判定（审计 M9）：0=未到期，1=已过期/无效，2=远未来不合理
# （状态损坏/时钟回拨写入）。确认窗口最长 86400s，留 300s 容差；
# 远未来 deadline 按损坏处理走回滚，不许 pending 永不过期。
tsm_guard_deadline_check() { # deadline now
  local deadline=$1 now=$2
  tsm_epoch_valid "$deadline" || return 1
  ((10#$deadline > now + 86700)) && return 2
  ((now > 10#$deadline)) && return 1
  return 0
}

# 状态分类（审计 M10）：合法状态原样；pending*/confirmed* 形似损坏
# 归 pending-like/confirmed-like，各命令统一出路；其余 unknown。
tsm_guard_status_class() {
  case $1 in
    pending|confirmed|rolled-back|unlocked|rollback-failed|none) printf '%s' "$1" ;;
    pending*) printf 'pending-like' ;;
    confirmed*) printf 'confirmed-like' ;;
    *) printf 'unknown' ;;
  esac
}

tsm_guard_pending() {
  [[ $(tsm_guard_status) == pending ]]
}

# confirm 新连接基线（第十五轮中危 3）：锁规则应用后立即
# 捕获已建立 tailnet SSH 连接元组，confirm 时基线内旧会话
# 不算新连接（conntrack 存活的锁前会话不能证明新连接可达）。
_tsm_guard_baseline_path() {
  printf '%s.baseline' "$TSM_GUARD_STATE"
}

_tsm_guard_baseline_clear() {
  local path
  path=$(_tsm_guard_baseline_path)
  if [[ -L $path ]] || { [[ -e $path ]] && [[ ! -f $path ]]; }; then
    return 1
  fi
  rm -f -- "$path"
}

# stdin ss 输出 -> 基线行：peer_host peer_port local_host
# local_port process。只收 tailnet 本地/对端 + sshd/
# sshd-session/tailscaled 已建立连接；解析口径与 confirm
# 连接匹配一致（两种 ss 形态）。
_tsm_guard_baseline_from_ss() {
  local line first _recv _send local_addr peer_addr rest
  local lhost lport phost pport users_rest name
  while IFS= read -r line; do
    read -r first _recv _send local_addr peer_addr rest <<<"$line"
    case $first in
      Recv-Q|State) continue ;;
      ESTAB) ;;
      [0-9]*)
        rest=$peer_addr
        peer_addr=$local_addr
        local_addr=$_send
        ;;
      *) continue ;;
    esac
    [[ -n ${peer_addr:-} && $peer_addr == *:* ]] || continue
    lport=${local_addr##*:}; lhost=${local_addr%:*}
    pport=${peer_addr##*:}; phost=${peer_addr%:*}
    lhost=${lhost#[}; lhost=${lhost%]}
    phost=${phost#[}; phost=${phost%]}
    [[ $(tsm_addr_class "$lhost") == tailnet ]] || continue
    [[ $(tsm_addr_class "$phost") == tailnet ]] || continue
    users_rest=${rest:-}
    while [[ $users_rest =~ \(\"([^\"]+)\" ]]; do
      name=${BASH_REMATCH[1]}
      case $name in
        sshd|sshd-session|tailscaled)
          printf '%s %s %s %s %s\n' "$phost" "$pport" "$lhost" \
            "$lport" "$name"
          ;;
      esac
      users_rest=${users_rest#*"\"$name\""}
    done
  done
}

# 捕获基线并原子落盘（600+fsync）。ss 采集失败返回 1，
# 调用方不得留下无新连接证明的 pending 假绿。
_tsm_guard_baseline_capture() {
  local ss_text baseline path tmp
  declare -F tsm_confirm_ss_established >/dev/null || return 1
  ss_text=$(tsm_confirm_ss_established) || return 1
  baseline=$(printf '%s\n' "$ss_text" | _tsm_guard_baseline_from_ss)
  path=$(_tsm_guard_baseline_path)
  if [[ -L $path ]] || { [[ -e $path ]] && [[ ! -f $path ]]; }; then
    printf '错误：confirm 基线路径 %s 是符号链接或非普通文件，拒绝写入。\n' "$path" >&2
    return 1
  fi
  tsm_state_init || return 1
  tmp=$(mktemp "$TSM_STATE/.guard.baseline.XXXXXX") || return 1
  if [[ -n $baseline ]]; then
    printf '%s\n' "$baseline" >"$tmp" || { rm -f "$tmp"; return 1; }
  else
    : >"$tmp" || { rm -f "$tmp"; return 1; }
  fi
  chmod 600 "$tmp" && tsm_fsync_path "$tmp" &&
    mv -f "$tmp" "$path" || { rm -f "$tmp"; return 1; }
  tsm_fsync_path "$TSM_STATE" ||
    log_warn "confirm 基线目录 fsync 失败（基线已写入，断电时可能丢失）。"
  return 0
}

_tsm_guard_baseline_present() {
  local path owner group mode
  path=$(_tsm_guard_baseline_path)
  [[ -f $path && ! -L $path ]] || return 1
  # 读取信任（第二十三轮低危）：基线决定旧会话是否
  # 算新连接，他人可写/非属主文件可被掏空洗白旧
  # 会话。须属主为当前 euid（生产 root）、他人不可
  # 写、组写仅限属主组；不合规按基线缺失拒绝。
  read -r owner group mode <<<"$(stat -c '%u %g %a' -- "$path" 2>/dev/null)" ||
    return 1
  [[ $owner == "$(id -u)" ]] || return 1
  [[ $mode =~ ^[0-7]{3,4}$ ]] || return 1
  (( (8#$mode & 8#002) == 0 )) || return 1
  if (( (8#$mode & 8#020) != 0 )); then
    [[ $group == "$(id -g)" ]] || return 1
  fi
  return 0
}

# CLK_TCK（第十七轮中危 2）：uptime 域阈值与进程
# starttime 都以此为单位。读不到/不合理返回 1，调用方
# 落 0 走旧 pending 降级口径——绝不猜 100：实际
# CLK_TCK 若为 1000，猜小会把阈值压低十倍、旧进程
# starttime 轻易越过阈值冒充新连接。
_tsm_guard_clk_tck() {
  local clk
  clk=$(getconf CLK_TCK 2>/dev/null) || return 1
  [[ $clk =~ ^[1-9][0-9]*$ ]] && ((${#clk} <= 6)) ||
    return 1
  printf '%s' "$clk"
}

# 当前 uptime 的 ticks 值（第十七轮中危 2）：解析
# /proc/uptime 的秒.百分秒并换算到 CLK_TCK 域，与
# /proc/<pid>/stat 的 starttime 同单位可直接比较，
# 全程不经 btime/墙钟。读不到返回 1。
_tsm_guard_uptime_ticks_raw() {
  local uptime _ int_part frac_part clk
  read -r uptime _ </proc/uptime 2>/dev/null || return 1
  [[ $uptime =~ ^([0-9]+)\.([0-9]+)$ ]] || return 1
  int_part=${BASH_REMATCH[1]} frac_part=${BASH_REMATCH[2]}
  ((${#int_part} <= 11)) || return 1
  frac_part=${frac_part}00
  frac_part=${frac_part:0:2}
  clk=$(_tsm_guard_clk_tck) || return 1
  printf '%s' $((10#$int_part * clk +
    10#$frac_part * clk / 100))
}

# lock 时刻的 uptime 域阈值（第十七轮中危 2）：当前
# uptime ticks + 1 秒余量，避开同秒旧进程误判，与
# lock_epoch 的 +1s 口径一致。读不到返回 1，调用方
# 落 0，confirm 按旧 pending 口径（sshd 另须元组不在
# 基线）fail-closed，不假绿。
_tsm_guard_lock_uptime_ticks_now() {
  local raw clk
  raw=$(_tsm_guard_uptime_ticks_raw) || return 1
  clk=$(_tsm_guard_clk_tck) || return 1
  printf '%s' $((raw + clk))
}

# 当前时刻的 boot 域 epoch（第十六轮中危 2，第十七轮
# 中危 2 起仅作旧 pending 兼容字段写入）：btime +
# uptime 整秒 +1。btime 随墙钟跳变漂移，confirm 不再
# 单独采信此阈值（见 tsm_confirm_verify_channel 的
# 合理性校验与降级口径），新连接证明以
# lock_uptime_ticks 为准。读不到返回 1，调用方落 0。
_tsm_guard_boot_epoch_now() {
  local btime raw clk
  btime=$(awk '/^btime /{print $2; exit}' /proc/stat 2>/dev/null)
  [[ $btime =~ ^[0-9]+$ ]] && ((${#btime} <= 11)) || return 1
  raw=$(_tsm_guard_uptime_ticks_raw) || return 1
  clk=$(_tsm_guard_clk_tck) || return 1
  printf '%s' $((10#$btime + raw / clk + 1))
}

tsm_systemd_available() {
  tsm_have systemctl && [[ -d /run/systemd/system ]]
}

# systemd 不可用原因（第三十三轮 A1 文案）：systemctl
# 命令缺失与 systemd 未运行（容器/chroot 无
# /run/systemd/system）是两种处境，文案不混淆；
# unit 查询超时/报错判 unknown 是第三种（见
# _tsm_unit_state），不冒充「无 systemd」。
_tsm_systemd_unavailable_reason() {
  if ! tsm_have systemctl; then
    printf 'systemctl 命令缺失'
  elif [[ ! -d /run/systemd/system ]]; then
    printf 'systemd 未运行（/run/systemd/system 不存在）'
  else
    printf 'systemd 查询失败'
  fi
}

# ExecStart 可执行性预检（第十四轮 7）：boot unit、window
# transient 与 nohup worker 都经 env -i + bash + manager 脚本
# 启动；任一不可执行时武装计时/判定 unit 就位都是假绿——
# 到期无人回滚、重启无人重应用。env 路径与 bash 解析路径
# 做成函数注入点（测试可覆写为 fixture），manager 路径由
# TSM_SCRIPTS_DIR 注入。bash 只认 env -i 钉死的 PATH 目录
# 顺序解析，与 ExecStart 里裸 bash 的实际查找一致；PATH
# 外的 bash 找不到就是找不到，不拿调用方 PATH 冒充。
_tsm_guard_exec_env_path() {
  printf '/usr/bin/env'
}

_tsm_guard_exec_bash_path() {
  local dir
  for dir in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin \
             /sbin /bin; do
    if [[ -f $dir/bash && -x $dir/bash ]]; then
      printf '%s/bash' "$dir"
      return 0
    fi
  done
  return 1
}

# Exec 文件信任（第十五轮低危）：生产模式 env/bash/manager
# 本体与祖先须 root 所有、不可组/他人写、非符号链接
# （tsm_path_trusted）；测试模式只查本体非符号链接、属主
# root/当前用户、非他人可写（沙箱脚本常组可写，不因组位
# 砖掉全部 fixture，他人可写 777 仍拒绝）。
_tsm_guard_exec_file_trusted() { # 路径
  local path=$1 owner mode
  [[ -f $path && ! -L $path ]] || return 1
  if ! tsm_test_mode; then
    declare -F tsm_path_trusted >/dev/null || return 1
    tsm_path_trusted "$path" file
    return $?
  fi
  read -r owner mode <<<"$(stat -c '%u %a' -- "$path" 2>/dev/null)" ||
    return 1
  [[ $owner == 0 || $owner == "$EUID" ]] || return 1
  [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#002) == 0 ))
}

_tsm_guard_exec_system_file_trusted() {
  local path=$1 remaining resolved=/ component target owner mode links=0
  [[ $path == /* && $path != *[[:cntrl:]]* ]] || return 1
  if [[ ! -L $path ]]; then
    _tsm_guard_exec_file_trusted "$path"
    return $?
  fi
  remaining=${path#/}
  read -r owner mode <<<"$(stat -c '%u %a' -- / 2>/dev/null)" || return 1
  [[ $owner == 0 && $mode =~ ^[0-7]{3,4}$ ]] &&
    (( (8#$mode & 8#022) == 0 )) || return 1
  while [[ -n $remaining ]]; do
    component=${remaining%%/*}
    if [[ $remaining == */* ]]; then
      remaining=${remaining#*/}
    else
      remaining=''
    fi
    case $component in
      ''|.) continue ;;
      ..) resolved=${resolved%/*}; resolved=${resolved:-/}; continue ;;
    esac
    path=${resolved%/}/$component
    if [[ -L $path ]]; then
      links=$((links + 1))
      ((links <= 40)) || return 1
      [[ $(stat -c '%u' -- "$path" 2>/dev/null) == 0 ]] || return 1
      target=$(readlink -- "$path") || return 1
      [[ -n $target && $target != *[[:cntrl:]]* ]] || return 1
      if [[ $target == /* ]]; then
        resolved=/
        target=${target#/}
      fi
      remaining=$target${remaining:+/$remaining}
      continue
    fi
    read -r owner mode <<<"$(stat -c '%u %a' -- "$path" 2>/dev/null)" || return 1
    [[ $owner == 0 && $mode =~ ^[0-7]{3,4}$ ]] &&
      (( (8#$mode & 8#022) == 0 )) || return 1
    [[ -z $remaining || -d $path ]] || return 1
    resolved=$path
  done
  _tsm_guard_exec_file_trusted "$resolved"
}

# 预检失败明确报错并返回 1，调用方拒绝武装/拒绝判定就位，
# 不降级成无计时锁网。manager 脚本虽经 bash 调用，仍要求
# 可执行位：安装形态本应带 +x，丢了执行位说明安装已损坏，
# 不在锁网临界路径上猜它还能不能读。存在/可执行之外还查
# 属主/mode/符号链接信任（第十五轮低危）：不可信 env/bash
# 被 ExecStart 真执行，预检不许假绿。bash 只认钉死 PATH
# 首个命中，不跳过不可信首项去找后面的（裸 bash 查找
# 语义就是首项）。
_tsm_guard_exec_precheck() {
  local env_path bash_path manager tool
  # coreutils 预检（第二十四轮低危）：bootcheck 判定
  # 链依赖 stat/readlink/tr/date/mktemp/grep/awk，
  # 缺失时判定会以空结果假绿或假红，武装前先验齐。
  for tool in stat readlink tr date mktemp grep awk; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      printf '错误：ExecStart 预检失败：coreutils 工具 %s 缺失，拒绝武装回滚计时/判定开机 unit 就位。请修复 coreutils 后重试。\n' \
        "$tool" >&2
      return 1
    fi
  done
  env_path=$(_tsm_guard_exec_env_path)
  manager=$TSM_SCRIPTS_DIR/tvm-manager.sh
  if [[ ! -f $env_path || ! -x $env_path ]] ||
     ! _tsm_guard_exec_system_file_trusted "$env_path"; then
    printf '错误：ExecStart 预检失败：%s 不存在、不可执行或未通过属主/mode/符号链接信任检查，拒绝武装回滚计时/判定开机 unit 就位（假绿防护）。请修复 coreutils env 后重试。\n' \
      "$env_path" >&2
    return 1
  fi
  if ! bash_path=$(_tsm_guard_exec_bash_path) ||
     [[ ! -f $bash_path || ! -x $bash_path ]] ||
     ! _tsm_guard_exec_system_file_trusted "$bash_path"; then
    printf '错误：ExecStart 预检失败：钉死 PATH（/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin）内首个 bash 不存在、不可执行或未通过属主/mode/符号链接信任检查，拒绝武装回滚计时/判定开机 unit 就位（假绿防护）。请修复 bash 安装后重试。\n' >&2
    return 1
  fi
  if [[ ! -f $manager || ! -r $manager || ! -x $manager ]] ||
     ! _tsm_guard_exec_file_trusted "$manager"; then
    printf '错误：ExecStart 预检失败：manager 脚本 %s 不存在、不可读、不可执行或未通过属主/mode/符号链接信任检查，拒绝武装回滚计时/判定开机 unit 就位（假绿防护）。请修复安装（脚本须带可执行位）后重试。\n' \
      "$manager" >&2
    return 1
  fi
  return 0
}

# systemd ExecStart 参数引用：双引号包裹并转义反斜杠/双引号/
# 百分号（specifier）/美元符（变量展开，$$ 为字面 $，第十轮低危：
# 路径含 $变量 时不转义会展开跑错而 unit 判定假绿）。
tsm_systemd_quote() {
  local v=$1
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  v=${v//%/%%}
  v=${v//\$/\$\$}
  printf '"%s"' "$v"
}

# Environment= 专用引用（第十一轮低危）：Environment 值不做
# $ 变量展开，$$ 会原样保留使含 $ 的自定义路径跨重启错位；
# 只转义反斜杠/双引号/百分号（specifier）。
tsm_systemd_env_quote() {
  local v=$1
  v=${v//\\/\\\\}
  v=${v//\"/\\\"}
  v=${v//%/%%}
  printf '"%s"' "$v"
}

# 非默认路径环境（审计 M14）：boot unit/transient timer 不继承
# 调用方环境，自定义 TSM_STATE 等路径必须写进 unit，否则重启后
# bootcheck 看默认路径、pending 不回滚/confirmed 不重应用且无警告。
tsm_guard_custom_env() {
  if [[ $TSM_STATE != /var/lib/tailscale-vps-manager ]]; then
    printf 'TSM_STATE=%s\n' "$TSM_STATE"
  fi
  if [[ $TSM_CONF != /etc/tailscale-vps-manager/tvm.conf ]]; then
    printf 'TSM_CONF=%s\n' "$TSM_CONF"
  fi
  if [[ $TSM_LOG != "$TSM_STATE/manager.log" ]]; then
    printf 'TSM_LOG=%s\n' "$TSM_LOG"
  fi
  if [[ $TSM_LOCK != "$TSM_STATE/manager.lock" ]]; then
    printf 'TSM_LOCK=%s\n' "$TSM_LOCK"
  fi
  if [[ $TSM_GUARD_STATE != "$TSM_STATE/guard.state" ]]; then
    printf 'TSM_GUARD_STATE=%s\n' "$TSM_GUARD_STATE"
  fi
  if [[ $TSM_FW_SNAPSHOT != "$TSM_STATE/firewall.snapshot" ]]; then
    printf 'TSM_FW_SNAPSHOT=%s\n' "$TSM_FW_SNAPSHOT"
  fi
  if [[ $TSM_TRUST_FILE != /etc/tailscale-vps-manager/allowed_signers ]]; then
    printf 'TSM_TRUST_FILE=%s\n' "$TSM_TRUST_FILE"
  fi
  return 0
}

# guard 子进程显式全集环境（第十三轮 3）：boot unit、window
# transient 与 nohup worker 一律经 env -i 只带下列最小集启动，
# 不继承 manager 的 DefaultEnvironment/ManagerEnvironment 与
# 调用方环境——DefaultEnvironment 里的 TSM_STATE/BASH_ENV/
# LD_PRELOAD 等毒化变量在 env 进程之后被整体剥离，bash 与
# tsm-manager 只看见这里逐项写明的 PATH/HOME/TSM_* 全集
# （含默认值，不只写自定义值，免得默认项被全局环境顶替）。
# HOME 固定 /root（root 运行的最小集，不吃全局 HOME 指向）。
# TSM_TEST_MODE 只在有效测试模式下带入（测试 unit 只写测试
# 状态目录；生产生成时恒不带）。含换行/CR 的路径无法安全
# 编码为逐行赋值，整体失败，不生成半截环境。
# 注：LD_* 对 env 二进制自身的动态加载在 env -i 生效之前，
# 故 system.conf 层另行核对 DefaultEnvironment/ManagerEnvironment
# 的 LD_*/GLIBC_*/MALLOC_*（见 manager 配置核对），env -i
# 本身不冒充已消除该层。
_tsm_guard_exec_env_assignments() {
  local kv
  local -a assignments=(
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    "HOME=/root"
    "TSM_STATE=$TSM_STATE"
    "TSM_CONF=$TSM_CONF"
    "TSM_LOG=$TSM_LOG"
    "TSM_LOCK=$TSM_LOCK"
    "TSM_GUARD_STATE=$TSM_GUARD_STATE"
    "TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT"
    "TSM_TRUST_FILE=$TSM_TRUST_FILE"
  )
  if tsm_test_mode; then
    assignments+=("TSM_TEST_MODE=1")
  fi
  for kv in "${assignments[@]}"; do
    case $kv in
      *$'\n'*|*$'\r'*)
        printf '错误：路径环境含换行，无法编码 guard 子进程环境：%s\n' \
          "$(tsm_strip_ctrl "$kv")" >&2
        return 1
        ;;
    esac
    printf '%s\n' "$kv"
  done
}

# 开机 unit 期望内容（第九轮 1）：install 与就位判定共用同一
# 生成器，就位判定做全文逐字节比对——额外指令（ConditionPathExists
# 使 unit 永不运行、ExecStartPre=/bin/false、User=nobody 无权限、
# 后行 Restart=no 覆盖等）一律判不就位，不再只查存在性/子串。
_tsm_guard_boot_unit_dir() {
  if tsm_test_mode; then
    printf '%s/systemd' "$TSM_STATE"
  else
    printf '/etc/systemd/system'
  fi
}

_tsm_guard_boot_service_text() {
  local manager=$TSM_SCRIPTS_DIR/tvm-manager.sh
  local env_args="" kv assignments
  assignments=$(_tsm_guard_exec_env_assignments) || return 1
  while IFS= read -r kv; do
    [[ -n $kv ]] || continue
    env_args+=" $(tsm_systemd_quote "$kv")"
  done <<<"$assignments"
  # StartLimitIntervalSec=0 显式钉死（第八轮 3 + 第十二轮低危）：
  # confirmed 重应用/pending 回滚持久失败（rc=1）时无限重试，
  # unit 进 failed 后不再重应用等于静默放弃、公网长期暴露；
  # 不写则吃 system.conf 的 DefaultStartLimit*，与 RestartSec
  # 叠加的实际语义随机器配置漂移，钉 0 明确关闭速率限制。
  # 终局码 2 由 RestartPreventExitStatus 保证不重试（状态未知/
  # foreign 表等须人工核查，第九轮 4）。
  # 真退避（第九轮 4）：RestartSteps/RestartMaxDelaySec 让重试
  # 间隔从 60s 逐步增至上限 3600s，不固定间隔无限打日志/取证；
  # 旧 systemd 不认识这两键时忽略（仅警告），退化为固定 60s。
  # 不依赖 network-online/tailscaled（第十五轮中危 4）：
  # confirmed 重应用/pending 回滚只改本地防火墙规则，不需
  # 网络就绪；等 network-online 会在重启后留公网暴露窗口，
  # 且 tailscaled 起不来时重应用被无限拖延。WantedBy
  # multi-user.target 拉起即可，越早执行暴露窗口越小。
  # TimeoutStartSec=300 显式钉死（第十二轮低危）：不写吃
  # DefaultTimeoutStartSec（常见 90s），等锁 30s + 规则重应用/
  # 回滚计划可能被中途杀掉靠 Restart 兜底，300s 给足单次判定
  # 时间又不至于挂死无界。Environment PATH 固定值仅作 unit 层
  # 兜底；ExecStart 经 env -i 显式全集环境启动（第十三轮 3），
  # DefaultEnvironment/ManagerEnvironment 注入的 TSM_STATE/
  # BASH_ENV/LD_PRELOAD 等不进 bash/tsm-manager，防火墙工具
  # PATH 钉全集防 bootcheck 找不到 iptables/nft。
  cat <<EOF
[Unit]
Description=tailscale-vps-manager guard boot check (rollback or reapply lock)
StartLimitIntervalSec=0

[Service]
Type=oneshot
Environment=PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
ExecStart=$(_tsm_guard_exec_env_path) -i${env_args} bash $(tsm_systemd_quote "$manager") _guard-bootcheck
TimeoutStartSec=300
Restart=on-failure
RestartSec=60
RestartSteps=6
RestartMaxDelaySec=3600
RestartPreventExitStatus=2

[Install]
WantedBy=multi-user.target
EOF
}

_tsm_guard_boot_timer_text() {
  # AccuracySec=1s/RandomizedDelaySec=0 钉死（第十二轮低危）：
  # 默认 AccuracySec=1min 会把 OnBootSec=30s 的回滚判定合并
  # 延迟最多一分钟，全局 timer.d 的随机延迟同理，不许漂移。
  cat <<'EOF'
[Unit]
Description=tailscale-vps-manager guard rollback boot check

[Timer]
OnBootSec=30s
AccuracySec=1s
RandomizedDelaySec=0
Unit=tsm-guard-rollback.service

[Install]
WantedBy=timers.target
EOF
}

# systemd unit 搜索路径全集（第十轮 1，systemd.unit 的 system
# 实例顺序）：只查 /etc + /run + /usr/lib + /lib 会漏掉更高优先级
# 的 system.control（set-property 持久 drop-in 落点）、transient、
# generator 输出目录与 system.attached——在高优先级目录放同名
# unit 即遮蔽被全文比对的那份，systemd 加载遮蔽份而判定全绿。
# 测试模式只查状态目录（测试可覆写本函数注入 fixture 目录表）。
# 生产搜索目录全集（第十八轮 1 抽出，第三十一轮
# A2 上移 common 为单一数据源）：default.target/
# 别名解析与 ssh.socket 解析复用同一清单，
# 本函数只委托 _tsm_systemd_prod_search_dirs，
# 不另维护一份字面清单防再次分叉。
_tsm_guard_systemd_prod_search_dirs() {
  _tsm_systemd_prod_search_dirs
}

_tsm_guard_systemd_unit_search_dirs() {
  if tsm_test_mode; then
    _tsm_guard_boot_unit_dir
    printf '\n'
    return 0
  fi
  _tsm_guard_systemd_prod_search_dirs
}

# generator 可执行目录：同名 generator 下次开机可生成遮蔽 unit，
# 出现即判不就位（普通系统 generator 不受影响，只认本项目名）。
_tsm_guard_systemd_generator_dirs() {
  tsm_test_mode && return 0
  printf '%s\n' \
    /run/systemd/system-generators \
    /etc/systemd/system-generators \
    /usr/local/lib/systemd/system-generators \
    /usr/lib/systemd/system-generators \
    /lib/systemd/system-generators
}

# 就位/残留扫描结果缓存（第二十轮低危）：全量扫描在生产
# 量级（vendor unit 数千）单遍可达数十秒，而 bootcheck/
# install/start_timer/uninstall 一次逻辑判定内会重复扫
# 同一作用域（install 预检与 start_timer poison 分类、
# 终态 residual 与 uninstall 复检等）。缓存只在显式作用
# 域内生效：顶层操作（bootcheck/install/uninstall/
# start_timer）begin/end 包裹，嵌套操作共享同一缓存；
# 作用域外（confirm/audit/菜单直接调 boot_units_ok/
# residual）不缓存、每次现扫，外部改动（管理员移除或
# 新增 poison）不会被过期判定吞掉。键含扫描函数名与
# 全部参数（unit_dir/include_enable 不同不混）；本进程
# 写 unit 目录（install 写文件/enable、uninstall
# disable/删文件、install 新建 unit_dir）前显式
# invalidate，写后复检现扫——install 预检与装后复检
# 的双扫因此保留，不拿写前结果冒充写后就位。状态文件/
# 防火墙写入不改变 unit 搜索目录内容，不失效；
# transient timer 武装/停止则会增删搜索目录
# /run/systemd/transient 内的 window unit 文件
# （第二十一轮 H1：旧注释声称不改变与事实不符），
# 但通用触发扫描对该目录内的 window 名 unit 定向
# 豁免（见 _tsm_guard_own_transient_window），扫描
# 结论对自有 window 文件的增删不变，缓存因此仍
# 有效、无须为武装/停止失效；transient 目录内的
# 规范名遮蔽/drop-in/依赖条目不豁免，仍现扫判定，
# 本进程也不写那几类落点。子 shell（如 start_timer
# 经 $() 调用）内的
# 缓存随子 shell 结束消亡，不回传父进程，父进程后续
# ensure 仍现扫一次（独立复检，不靠子 shell 结论）。
_TSM_GUARD_SCAN_CACHE_DEPTH=0
_TSM_GUARD_POISON_AGGREGATE=0

_tsm_guard_scan_cache_clear() {
  unset _TSM_GUARD_SCAN_CACHE _TSM_GUARD_SCAN_CACHE_REASON
  declare -gA _TSM_GUARD_SCAN_CACHE=()
  declare -gA _TSM_GUARD_SCAN_CACHE_REASON=()
}

_tsm_guard_scan_scope_begin() {
  if ((_TSM_GUARD_SCAN_CACHE_DEPTH == 0)); then
    _tsm_guard_scan_cache_clear
    _TSM_GUARD_POISON_REASON=""
  fi
  _TSM_GUARD_SCAN_CACHE_DEPTH=$((_TSM_GUARD_SCAN_CACHE_DEPTH + 1))
}

_tsm_guard_scan_scope_end() {
  _TSM_GUARD_SCAN_CACHE_DEPTH=$((_TSM_GUARD_SCAN_CACHE_DEPTH - 1))
  if ((_TSM_GUARD_SCAN_CACHE_DEPTH <= 0)); then
    _TSM_GUARD_SCAN_CACHE_DEPTH=0
    _tsm_guard_scan_cache_clear
  fi
}

# 本进程即将写 unit 目录时调用：作用域内已缓存的扫描
# 结果全部作废，写后判定现扫。
_tsm_guard_scan_cache_invalidate() {
  if ((_TSM_GUARD_SCAN_CACHE_DEPTH > 0)); then
    _tsm_guard_scan_cache_clear
  fi
  return 0
}

# 作用域内按 key 复用 impl 的退出码；作用域外直通现扫。
_tsm_guard_scan_cached() { # key impl [args...]
  local key=$1 rc=0
  shift
  if ((_TSM_GUARD_SCAN_CACHE_DEPTH > 0)) &&
     [[ -n ${_TSM_GUARD_SCAN_CACHE[$key]+x} ]]; then
    # 肇事定位随结论一并缓存（第二十六轮中危 2）：其间
    # 安全扫描清了 reason 时，缓存危险结论的 suffix
    # 不变空、不挂别处定位。
    if ((_TSM_GUARD_POISON_AGGREGATE)); then
      # 聚合多报：缓存肇事逐行并入当前累积，不覆盖
      # 本轮其他作用域已收集的定位。
      local cached_line
      while IFS= read -r cached_line; do
        [[ -n $cached_line ]] &&
          _tsm_guard_poison_note "$cached_line"
      done <<<"${_TSM_GUARD_SCAN_CACHE_REASON[$key]:-}"
    else
      _TSM_GUARD_POISON_REASON=${_TSM_GUARD_SCAN_CACHE_REASON[$key]:-}
    fi
    return "${_TSM_GUARD_SCAN_CACHE[$key]}"
  fi
  "$@" || rc=$?
  if ((_TSM_GUARD_SCAN_CACHE_DEPTH > 0)); then
    _TSM_GUARD_SCAN_CACHE[$key]=$rc
    _TSM_GUARD_SCAN_CACHE_REASON[$key]=${_TSM_GUARD_POISON_REASON:-}
  fi
  return $rc
}

# 高优先级同名 unit 遮蔽检查（第十轮 1）：搜索顺序中排在规范
# unit 目录之前的任一目录存在同名 service/timer（含指向
# /dev/null 的 mask 符号链接），systemd 加载的就不是被比对的
# 那份，判不就位；同名 generator 同理。同名 .socket/.path
# unit 同样纳入（第十六轮低危）：socket 与 service 同名会
# 把连接激活到本 service、path 变化会拉起本 service，
# 都是预置的异路触发面，出现即判不就位。
_tsm_guard_boot_shadow_present() { # unit_dir
  _tsm_guard_scan_cached "shadow"$'\x1f'"$1" \
    _tsm_guard_boot_shadow_present_impl "$1"
}

_tsm_guard_boot_shadow_present_impl() {
  local unit_dir=$1 dir name
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    [[ $dir == "$unit_dir" ]] && break
    for name in tsm-guard-rollback.service tsm-guard-rollback.timer \
                tsm-guard-rollback.socket tsm-guard-rollback.path; do
      [[ -e $dir/$name || -L $dir/$name ]] && return 0
    done
  done <<<"$(_tsm_guard_systemd_unit_search_dirs)"
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    for name in tsm-guard-rollback tsm-guard-rollback.service \
                tsm-guard-rollback.timer tsm-guard-rollback.socket \
                tsm-guard-rollback.path; do
      [[ -e $dir/$name || -L $dir/$name ]] && return 0
    done
  done <<<"$(_tsm_guard_systemd_generator_dirs)"
  return 1
}

# Limit* 单个 soft/hard 分量解析（第十二轮中危 3）：输出数值
# 或 infinity，无法解析返回 1。支持 systemd 的 K/M/G/T/P/E
# 后缀；超长数字截断到阈值之上防算术溢出回绕成小值假危险/
# 假安全。
_tsm_guard_limit_part_value() { # 分量
  local part=$1 num suffix mult=1
  part=${part#"${part%%[![:space:]]*}"}
  part=${part%"${part##*[![:space:]]}"}
  if [[ $part == infinity ]]; then
    printf 'infinity'
    return 0
  fi
  [[ $part =~ ^([0-9]+)([KMGTPEkmgtpe])?$ ]] || return 1
  num=${BASH_REMATCH[1]}
  suffix=${BASH_REMATCH[2]:-}
  suffix=${suffix^^}
  num=${num##"${num%%[!0]*}"}
  [[ -n $num ]] || num=0
  ((${#num} > 12)) && num=999999999999
  case $suffix in
    K) mult=1024 ;;
    M) mult=1048576 ;;
    G) mult=1073741824 ;;
    T) mult=1099511627776 ;;
    P|E)
      # num>=1 时乘 P/E 必远超一切阈值，直接报大数防溢出
      if ((10#$num > 0)); then
        printf '999999999999999999'
        return 0
      fi
      ;;
  esac
  if [[ $suffix == T ]] && ((10#$num > 1000000)); then
    printf '999999999999999999'
    return 0
  fi
  printf '%s' $((10#$num * mult))
}

# Limit* 值感知（第十二轮中危 3）：整键危险会误报全局
# LimitNOFILE=65536 这类常见策略，故按阈值判定——soft/hard
# 任一分量过低才危险。计数类（NOFILE/NPROC/LOCKS/SIGPENDING）
# 阈值 1024；字节类（FSIZE/DATA/AS/RSS/STACK/MEMLOCK/MSGQUEUE）
# 阈值 64MiB（更低会截断状态/日志写入或让 bash 起不来）；
# LimitCPU 单位秒，阈值 1024（> TimeoutStartSec=300）；
# LimitRTTIME 单位微秒，阈值 300s。LimitCORE 只影响 core
# dump，任意值不影响判定，恒安全。其余 Limit*（NICE/RTPRIO
# 等小数值本身合法、单位各异无法统一阈值）整键危险，误报
# 取舍：全局 drop-in 极少设这些键，命中走 poison 降级并
# 明说，不静默。空值（重置为默认）按危险计。
_tsm_guard_limit_value_safe() { # key value
  local key=$1 value=$2 threshold part parsed
  [[ $key == LimitCORE ]] && return 0
  case $key in
    LimitNOFILE|LimitNPROC|LimitLOCKS|LimitSIGPENDING|LimitCPU)
      threshold=1024 ;;
    LimitFSIZE|LimitDATA|LimitAS|LimitRSS|LimitSTACK|\
    LimitMEMLOCK|LimitMSGQUEUE)
      threshold=67108864 ;;
    LimitRTTIME) threshold=300000000 ;;
    *) return 1 ;;
  esac
  [[ -n $value ]] || return 1
  case $value in
    :*|*:|*::*) return 1 ;;
  esac
  local -a parts=()
  IFS=: read -r -a parts <<<"$value"
  ((${#parts[@]} >= 1 && ${#parts[@]} <= 2)) || return 1
  for part in "${parts[@]}"; do
    parsed=$(_tsm_guard_limit_part_value "$part") || return 1
    [[ $parsed == infinity ]] && continue
    ((10#$parsed >= threshold)) || return 1
  done
  return 0
}

# 任一本工具路径是否落在给定前缀下（值感知路径敏感判定用）。
_tsm_guard_paths_under() { # 前缀...
  local prefix path
  for path in "${TSM_STATE:-}" "${TSM_SCRIPTS_DIR:-}" \
              "${TSM_CONF:-}" "${TSM_LOG:-}" "${TSM_LOCK:-}" \
              "${TSM_GUARD_STATE:-}" "${TSM_FW_SNAPSHOT:-}"; do
    [[ -n $path ]] || continue
    for prefix in "$@"; do
      [[ $path == "$prefix" || $path == "$prefix"/* ]] && return 0
    done
  done
  return 1
}

# systemd 时长值解析（第十三轮 2 值感知）：只认单分量
# 数字+单位（us/ms/s/min/h/d/w，裸数字为秒）与 infinity，
# 输出毫秒；复合时长/百分比/无法解析返回 1，调用方按危险计，
# 不猜 systemd 复合语义。超长数字截断防溢出回绕成小值。
_tsm_guard_duration_ms() { # 值
  local value=${1,,} part num frac unit mult total=0 seen=0
  value=${value//[[:space:]]/ }
  value=${value# }; value=${value% }
  if [[ $value == infinity ]]; then
    printf '999999999999999'
    return 0
  fi
  [[ -n $value ]] || return 1
  # 复合分量（第二十四轮 M1）：systemd 序列化可能把
  # 300 写成 5min、3600 写成 1h、90 写成 1min 30s，
  # 长单位名（seconds/minutes/hours...）同认；逐分量
  # 求和，任一分量无法解析整体返回 1 不猜。
  for part in $value; do
    [[ $part =~ ^([0-9]+)(\.([0-9]+))?(usec|us|msec|ms|seconds|second|sec|s|minutes|minute|min|hours|hour|hr|h|days|day|d|weeks|week|w|months|month|years|year|y)?$ ]] || return 1
    num=${BASH_REMATCH[1]} frac=${BASH_REMATCH[3]:-} unit=${BASH_REMATCH[4]:-s}
    num=${num##"${num%%[!0]*}"}
    [[ -n $num ]] || num=0
    ((${#num} > 12)) && num=999999999999
    case $unit in
      usec|us) mult=0 ;;
      msec|ms) mult=1 ;;
      seconds|second|sec|s) mult=1000 ;;
      minutes|minute|min) mult=60000 ;;
      hours|hour|hr|h) mult=3600000 ;;
      days|day|d) mult=86400000 ;;
      weeks|week|w) mult=604800000 ;;
      months|month) mult=2592000000 ;;
      years|year|y) mult=31536000000 ;;
    esac
    if ((mult == 0)); then
      total=$((total + 10#$num / 1000))
    elif ((10#$num > 999999999999 / mult)); then
      printf '999999999999999'
      return 0
    else
      total=$((total + 10#$num * mult))
    fi
    if [[ -n $frac && $mult -gt 0 ]]; then
      frac=${frac}000
      total=$((total + 10#${frac:0:3} * mult / 1000))
    fi
    ((total > 999999999999999)) && total=999999999999999
    seen=1
  done
  ((seen)) || return 1
  printf '%s' "$total"
}

# 整数值感知辅助：输出规范化整数，无法解析/超长返回 1。
_tsm_guard_int_value() { # 值
  local value=$1 sign=1
  [[ $value =~ ^-?[0-9]+$ ]] || return 1
  if [[ $value == -* ]]; then sign=-1; value=${value#-}; fi
  value=${value##"${value%%[!0]*}"}
  [[ -n $value ]] || value=0
  ((${#value} > 9)) && return 1
  printf '%s' $((sign * 10#$value))
}

# 字节/计数上限值感知：infinity 或 >= 阈值才安全（复用
# Limit* 分量解析的 K/M/G 后缀语义；百分比无法证明绝对量，
# 按不安全计）。
_tsm_guard_size_at_least() { # 值 阈值
  local parsed
  parsed=$(_tsm_guard_limit_part_value "$1") || return 1
  [[ $parsed == infinity ]] && return 0
  ((10#$parsed >= $2))
}

# 值是否引用本项目 unit 或关键 target（target/slice 层
# Before/After/Conflicts/Wants 等值感知用）。
_tsm_guard_value_refs_tsm_or_essential() { # 值（小写）
  local target value
  value=$(_tsm_guard_dep_value_decode "$1")
  case " $value " in
    *' tsm-guard-rollback'*) return 0 ;;
  esac
  # 相关 target 全集（第十七轮中危 3 补齐开机事务
  # target 后与 _tsm_guard_related_targets 同步，
  # Conflicts=getty.target 之类同样连带阻断开机事务）
  while IFS= read -r target; do
    [[ -n $target ]] || continue
    case " $value " in
      *" $target.target "*) return 0 ;;
    esac
  done <<<"$(_tsm_guard_related_targets)"
  return 1
}

# Environment 赋值名安全判定（第十五轮中危 5）：只拒动态
# 加载器变量（LD_*/GLIBC_*/MALLOC_*，大小写敏感，它们在
# env -i 生效前作用于 env 本体）；TZ/locale/PATH/BASH_ENV/
# TSM_* 等被 env -i 剥离，不判 poison。引号内赋值同样认
# 名字，引号值里的 LD_PRELOAD= 字样不冒充赋值。
_tsm_guard_env_name_dangerous() { # 变量名（原样大小写）
  case $1 in
    LD_*|GLIBC_*|MALLOC_*) return 0 ;;
    *) return 1 ;;
  esac
}

_tsm_guard_environment_value_safe() { # Environment 值（原样）
  local value=$1 i ch name="" state=name quote=""
  local len=${#value}
  for ((i = 0; i < len; i++)); do
    ch=${value:i:1}
    if [[ $state == value ]]; then
      if [[ -n $quote ]]; then
        if [[ $quote == '"' && $ch == '\\' ]]; then
          i=$((i + 1))
        elif [[ $ch == "$quote" ]]; then
          quote=""
        fi
      elif [[ $ch == '"' || $ch == "'" ]]; then
        quote=$ch
      elif [[ $ch == '\\' ]]; then
        i=$((i + 1))
      elif [[ $ch == [[:space:]] ]]; then
        state=name name=""
      fi
      continue
    fi
    # state=name：赋值名收集阶段
    if [[ -z $name && $ch == [[:space:]] ]]; then
      continue
    fi
    if [[ -z $name && ( $ch == '"' || $ch == "'" ) ]]; then
      quote=$ch
      continue
    fi
    if [[ $ch == '=' ]]; then
      [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
      _tsm_guard_env_name_dangerous "$name" && return 1
      state=value name=""
      continue
    fi
    if [[ $ch == [[:space:]] ]]; then
      # 裸变量名：加载器名保守拒绝，其余无害
      if [[ -n $name ]]; then
        [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
        _tsm_guard_env_name_dangerous "$name" && return 1
        name=""
      fi
      quote=""
      continue
    fi
    if [[ -n $quote && $ch == "$quote" ]]; then
      quote=""
      continue
    fi
    name+=$ch
  done
  if [[ $state == name && -n $name ]]; then
    [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
    _tsm_guard_env_name_dangerous "$name" && return 1
  fi
  return 0
}

# CapabilityBoundingSet 值感知（第十五轮 H2）：空赋值重置
# 为空集（危险），~ 重置为全集，多次赋值按 systemd 语义
# 合并（正向 OR、~ 前缀 AND 去除）。收集阶段以 | 保留
# 赋值边界传入。只问最终是否保留 CAP_NET_ADMIN；未知
# capability token fail-closed。manager 层同理：PID1 丢掉
# 的 capability 子 unit 无法找回。
_tsm_guard_capability_bounding_safe() { # 合并值（| 分隔赋值）
  local value=$1 segment token lower explicit=0 present=1
  local inverted contains rest
  rest=$value
  while :; do
    if [[ $rest == *'|'* ]]; then
      segment=${rest%%'|'*}
      rest=${rest#*'|'}
    else
      segment=$rest
      rest=""
    fi
    segment=${segment#"${segment%%[![:space:]]*}"}
    segment=${segment%"${segment##*[![:space:]]}"}
    if [[ -z $segment ]]; then
      present=0 explicit=1
    elif [[ $segment == '~' ]]; then
      present=1 explicit=1
    else
      inverted=0 contains=0
      if [[ $segment == '~'* ]]; then
        inverted=1
        segment=${segment#'~'}
        segment=${segment#"${segment%%[![:space:]]*}"}
        [[ -n $segment ]] || return 1
      fi
      for token in $segment; do
        lower=${token,,}
        case $lower in
          cap_net_admin|net_admin) contains=1 ;;
          cap_audit_control|audit_control|cap_audit_read|audit_read|\
          cap_audit_write|audit_write|cap_block_suspend|block_suspend|\
          cap_bpf|bpf|cap_checkpoint_restore|checkpoint_restore|\
          cap_chown|chown|cap_dac_override|dac_override|\
          cap_dac_read_search|dac_read_search|cap_fowner|fowner|\
          cap_fsetid|fsetid|cap_ipc_lock|ipc_lock|cap_ipc_owner|\
          ipc_owner|cap_kill|kill|cap_lease|lease|\
          cap_linux_immutable|linux_immutable|cap_mac_admin|mac_admin|\
          cap_mac_override|mac_override|cap_mknod|mknod|\
          cap_net_bind_service|net_bind_service|\
          cap_net_broadcast|net_broadcast|cap_net_raw|net_raw|\
          cap_perfmon|perfmon|cap_setfcap|setfcap|cap_setgid|setgid|\
          cap_setpcap|setpcap|cap_setuid|setuid|cap_sys_admin|\
          sys_admin|cap_sys_boot|sys_boot|cap_sys_chroot|sys_chroot|\
          cap_sys_module|sys_module|cap_sys_nice|sys_nice|\
          cap_sys_pacct|sys_pacct|cap_sys_ptrace|sys_ptrace|\
          cap_sys_rawio|sys_rawio|cap_sys_resource|sys_resource|\
          cap_sys_time|sys_time|cap_sys_tty_config|sys_tty_config|\
          cap_syslog|syslog|cap_wake_alarm|wake_alarm) ;;
          *) return 1 ;;
        esac
      done
      if ((inverted)); then
        ((contains)) && present=0
        explicit=1
      elif ((explicit == 0)); then
        present=$contains explicit=1
      elif ((contains)); then
        present=1
      fi
    fi
    [[ -n $rest || $value == *'|'* ]] || break
    # 末尾空赋值段也要处理：rest 为空且刚处理的是分隔符前段时，
    # 下一轮 segment 为空；用哨兵避免无限循环
    if [[ -z $rest ]]; then
      if [[ $value == *'|' ]]; then
        value=${value%'|'}
        rest=$'\x01'
        # 直接处理末尾空段后结束
        present=0 explicit=1
      fi
      break
    fi
    [[ $rest == $'\x01' ]] && break
  done
  ((present == 1))
}

# 类型/manager/slice/target drop-in 值感知安全表（第十二轮
# 中危 3 + 第十三轮 2/3/4）：能证明不影响 bootcheck 的安全
# 值不报，其余一律落回危险判定；未知键同样保守判危险
# （见解析器末尾），安全面是本表 + 注释键的显式枚举，
# 不是 denylist 之外默认放行。布尔加固键只认开启值安全，
# 显式关闭（=no/空值重置）按削弱危险计；反之功能性毒化键
# （PrivateNetwork/Delegate 等，开启才毒化）只认关闭/空值
# 重置为基线时安全。ProtectSystem 只认 =yes；=full 挡
# /etc、=strict 连 /var 一并只读，功能性危险。PrivateTmp/
# ProtectHome/ProtectSystem 的安全值还须本工具路径不在被
# 遮蔽/只读的树下。资源键按阈值：Nice<=0、CPU/IO 权重
# >=100（默认）、MemoryHigh/Max/SwapMax >=256MiB 或
# infinity、TasksMax>=64、CPUQuota>=50%——低于阈值可在
# 竞争/OOM 时饿死或杀掉 bootcheck，按危险计。
_tsm_guard_type_dropin_value_safe() { # section key value [kind]
  local section=$1 key=$2 value=${3,,} kind=${4:-type}
  local raw_value=$3 num ms token
  raw_value=${raw_value//$'\t'/ }
  # 列表型安全值 tab 也是分隔符（第十四轮 1）：systemd 列表
  # 按空白切分，Wants=foo<TAB>tsm-guard-rollback.service
  # 不许因只认空格边界漏检；值内 tab 一律归一为空格再判定。
  value=${value//$'\t'/ }
  # [Slice]/[Scope] 资源键与 [Service] 同表判定
  # （slice/scope 层毒化面相同，第十九轮 1 补 scope）
  [[ $section == Slice || $section == Scope ]] &&
    section=Service
  case $key in
    Description|Documentation) return 0 ;;
  esac
  case $section:$key in
    Service:SyslogIdentifier|Service:SyslogFacility|\
    Service:SyslogLevel|Service:SyslogLevelPrefix)
      return 0 ;;
    Service:*Accounting)
      case $value in yes|true|on|1|no|false|off|0) return 0 ;;
        *) return 1 ;; esac
      ;;
    Manager:LogLevel|Manager:LogTarget|Manager:LogColor|\
    Manager:LogLocation|Manager:LogTime|Manager:LogFormat|\
    Manager:ShowStatus|\
    Manager:StatusUnitFormat|Manager:RuntimeWatchdogSec|\
    Manager:ShutdownWatchdogSec|Manager:RebootWatchdogSec|\
    Manager:KExecWatchdogSec|Manager:WatchdogDevice|\
    Manager:ProtectHostname|Manager:DumpCore|\
    Manager:DefaultDeviceTimeoutSec|Manager:DefaultRestartSec|\
    Manager:DefaultTimeoutStartSec|Manager:DefaultTimeoutAbortSec|\
    Manager:DefaultStartLimitIntervalSec|\
    Manager:DefaultStartLimitBurst)
      # 上列 manager 默认已被 unit 内显式钉死字段覆盖
      # （TimeoutStartSec/RestartSec/StartLimitIntervalSec=0）
      # 或只影响 PID1 日志/watchdog，不改变 bootcheck 语义。
      return 0 ;;
    Manager:DefaultTimeoutStopSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 10000)) ;;
    Manager:DefaultTimerAccuracySec)
      # boot/window timer 都显式钉 AccuracySec=1s，manager
      # 默认精度被覆盖；可解析的时长值不改变回滚判定时刻。
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 0)) ;;
    Manager:RuntimeDirectorySize)
      # /run tmpfs 上限：百分比 >=10% 或绝对 >=256MiB 才
      # 不至于挤爆运行时目录；更小可能让 unit 起不来。
      if [[ $value =~ ^([0-9]+)%$ ]]; then
        ((10#${BASH_REMATCH[1]} >= 10))
      else
        _tsm_guard_size_at_least "$value" 268435456
      fi ;;
    Manager:DefaultLimit*)
      _tsm_guard_limit_value_safe "Limit${key#DefaultLimit}" "$value" ;;
    Manager:DefaultTasksMax)
      [[ $value == infinity ]] && return 0
      # 百分比形态（第十四轮 5）：占 pid_max，>=10% 足够。
      if [[ $value =~ ^([0-9]+)%$ ]]; then
        ((10#${BASH_REMATCH[1]} >= 10))
        return
      fi
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 64)) ;;
    Manager:Default*Accounting)
      case $value in yes|true|on|1|no|false|off|0) return 0 ;;
        *) return 1 ;; esac
      ;;
    Manager:DefaultEnvironment|Manager:ManagerEnvironment|\
    Service:Environment)
      # env -i 已剥离 TSM_*/BASH_ENV/PATH/HOME 等继承毒化；
      # 唯动态加载器变量在 env 二进制启动前生效，含之判危险。
      # TZ/locale 等安全全局策略不误报（第十五轮中危 5）；
      # 变量名大小写敏感，引号值内字样不冒充赋值。
      _tsm_guard_environment_value_safe "$raw_value" ;;
    Service:UnsetEnvironment)
      # 只从服务环境删变量；ExecStart 用 env -i 显式赋值，
      # 删什么都不影响 bootcheck，不判 poison。
      return 0 ;;
    Service:PassEnvironment)
      # 透传变量在 env 本体启动时在场，加载器名判危险；
      # 其余名字被 env -i 剥离，安全。
      for token in $raw_value; do
        [[ $token =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || return 1
        _tsm_guard_env_name_dangerous "$token" && return 1
      done
      return 0 ;;
    Service:StandardInput)
      # null（及 file:/dev/null）不阻塞不失败，安全全局
      # 策略；tty/file/socket 形态可阻塞或起不来，判危险。
      case $value in null|file:/dev/null) return 0 ;;
        *) return 1 ;; esac ;;
    Service:CapabilityBoundingSet|Manager:CapabilityBoundingSet)
      _tsm_guard_capability_bounding_safe "$raw_value" ;;
    Install:WantedBy)
      # 只认与 kind 对应的正常拉起 target；指向别处/混入
      # 其他 target 可能改变拉起时机，判危险。空值在空值表。
      for token in $value; do
        case $kind:$token in
          service:multi-user.target|type:multi-user.target|\
          type:timers.target|timer:timers.target|\
          slice:slices.target|socket:sockets.target|\
          path:paths.target|swap:swap.target|\
          mount:local-fs.target|automount:local-fs.target) ;;
          *) return 1 ;;
        esac
      done
      [[ -n $value ]] ;;
    Manager:CrashShell|Manager:CrashReboot|Manager:NoNewPrivileges)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Manager:SystemCallArchitectures)
      case $value in native) return 0 ;; *) return 1 ;; esac ;;
    Manager:DefaultOOMPolicy)
      case $value in continue) return 0 ;; *) return 1 ;; esac ;;
    Manager:DefaultMemoryPressureWatch)
      case $value in off|no|false|0) return 0 ;; *) return 1 ;; esac ;;
    Manager:DefaultStandardOutput|Manager:DefaultStandardError)
      # null 只丢弃输出不阻塞；file:/tty 形态可阻塞/失败。
      case $value in journal|journal+console|inherit|socket|null)
        return 0 ;; *) return 1 ;; esac
      ;;
    Manager:CPUAffinity|Manager:NUMAMask|\
    Manager:TimerSlackNSec)
      [[ -z $value ]] ;;
    Manager:NUMAPolicy)
      case $value in default|'') return 0 ;; *) return 1 ;; esac ;;
    Unit:DefaultDependencies)
      case $value in yes|true|on|1) return 0 ;; *) return 1 ;; esac ;;
    Unit:RefuseManualStart|Unit:RefuseManualStop)
      # 只挡手动 start/stop，不挡 timer 触发/依赖拉起/
      # WantedBy 开机拉起，布尔两值均无害（第二十五轮
      # 中危 4 放宽）。
      case $value in yes|true|on|1|no|false|off|0) return 0 ;; *) return 1 ;; esac
      ;;
    Unit:AllowIsolate|Unit:IgnoreOnIsolate|Unit:StopWhenUnneeded)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Unit:CollectMode)
      case $value in inactive) return 0 ;; *) return 1 ;; esac ;;
    Unit:FailureAction|Unit:SuccessAction|Unit:JobTimeoutAction)
      case $value in none) return 0 ;; *) return 1 ;; esac ;;
    Unit:JobTimeoutSec|Unit:JobRunningTimeoutSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 300000)) ;;
    Unit:StartLimitIntervalSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms == 0)) ;;
    Unit:StartLimitBurst)
      # unit 内 StartLimitIntervalSec=0 已关闭速率限制，
      # burst 单独出现不改变重试语义；正整数才认。
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 1)) ;;
    Unit:SourcePath)
      return 0 ;;
    Service:NoNewPrivileges|Service:LockPersonality|\
    Service:RestrictRealtime|Service:RestrictSUIDSGID|\
    Service:MemoryDenyWriteExecute|\
    Service:ProtectKernelTunables|Service:ProtectKernelModules|\
    Service:ProtectKernelLogs|\
    Service:ProtectHostname|Service:ProtectClock)
      # 显式关闭硬化不 impair bootcheck，不判 poison
      # （第十五轮中危 5）；只问功能不问姿态。
      case $value in yes|true|on|1|no|false|off|0) return 0 ;;
        *) return 1 ;; esac
      ;;
    Service:ProtectControlGroups)
      case $value in yes|true|on|1|no|false|off|0|strict|private)
        return 0 ;; *) return 1 ;; esac ;;
    Service:PrivateTmp)
      case $value in no|false|off|0) return 0 ;;
        yes|true|on|1|disconnected) ;; *) return 1 ;; esac
      ! _tsm_guard_paths_under /tmp /var/tmp
      ;;
    Service:ProtectSystem)
      case $value in no|false|off|0) return 0 ;;
        yes|true|on|1) ;; *) return 1 ;; esac
      ! _tsm_guard_paths_under /usr /boot /efi
      ;;
    Service:ProtectHome)
      case $value in no|false|off|0) return 0 ;;
        yes|true|on|1|read-only|tmpfs) ;; *) return 1 ;; esac
      ! _tsm_guard_paths_under /home /root /run/user
      ;;
    Service:SystemCallArchitectures)
      case $value in native) return 0 ;; *) return 1 ;; esac ;;
    Service:Limit*)
      _tsm_guard_limit_value_safe "$key" "$value" ;;
    Service:Nice)
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= -20 && num <= 0)) ;;
    Service:CPUWeight|Service:IOWeight|Service:BlockIOWeight|\
    Service:StartupCPUWeight|Service:StartupIOWeight|\
    Service:StartupBlockIOWeight)
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 100 && num <= 10000)) ;;
    Service:MemoryHigh|Service:MemoryMax|Service:MemorySwapMax|\
    Service:MemoryZSwapMax)
      # 百分比 slice 限额（第十四轮 5）：占物理内存/swap，
      # >=50% 才认安全；低百分比可在竞争时饿死 bootcheck。
      if [[ $value =~ ^([0-9]+)%$ ]]; then
        ((10#${BASH_REMATCH[1]} >= 50))
      else
        _tsm_guard_size_at_least "$value" 268435456
      fi ;;
    Service:MemoryLow|Service:MemoryMin)
      # 回收保护下限，只保不杀；任意可解析值/百分比安全
      [[ $value == infinity || $value =~ ^[0-9]+([kmgtpe]|%)?$ ]] ;;
    Service:TasksMax)
      [[ $value == infinity ]] && return 0
      if [[ $value =~ ^([0-9]+)%$ ]]; then
        ((10#${BASH_REMATCH[1]} >= 10))
        return
      fi
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 64)) ;;
    Service:CPUQuota)
      if [[ $value == infinity ]]; then return 0; fi
      [[ $value =~ ^([0-9]+)%$ ]] || return 1
      ((10#${BASH_REMATCH[1]} >= 50)) ;;
    Service:CPUQuotaPeriodSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms > 0 && ms <= 1000)) ;;
    Service:OOMScoreAdjust)
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= -1000 && num <= 0)) ;;
    Service:IOSchedulingClass)
      case $value in realtime|best-effort|none) return 0 ;;
        *) return 1 ;; esac ;;
    Service:IOSchedulingPriority)
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 0 && num <= 4)) ;;
    Service:UMask)
      [[ $value =~ ^0?[0-7]{3}$ ]] || return 1
      (((8#$value & 8#0700) == 0)) ;;
    Service:Slice)
      case $value in system.slice) return 0 ;; *) return 1 ;; esac ;;
    Service:Delegate|Service:DynamicUser|Service:PrivateNetwork|\
    Service:PrivateDevices|Service:PrivateUsers|\
    Service:RemainAfterExit)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Service:User|Service:Group)
      # 用户/组名大小写敏感（第十五轮低危）：Root/ROOT 不是
      # root，该用户不存在时 unit 起不来，必须原样判定。
      case $raw_value in root|0) return 0 ;; *) return 1 ;; esac ;;
    Service:Type)
      case $value in oneshot) return 0 ;; *) return 1 ;; esac ;;
    Service:Restart)
      # 只认 on-failure（第十五轮 H1）：on-abnormal 只在
      # 信号/超时/watchdog 时重启，非零退出码不重试，
      # pending 永不回滚、confirmed 不再重应用。always
      # 成功也重启会成环，同样不认。
      case $value in on-failure) return 0 ;;
        *) return 1 ;; esac ;;
    Service:TimeoutStartSec)
      # 下限覆盖钉死的 300s，上限 3600s（第十六轮低危）：
      # infinity/超长超时让挂死的 bootcheck 永不被杀、
      # Restart 永不重试，回滚判定无界拖延，判危险。
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 300000 && ms <= 3600000)) ;;
    Service:TimeoutStopSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 10000)) ;;
    Service:TimeoutSec)
      # 同时设 start+stop，须覆盖钉死的 TimeoutStartSec=300，
      # 上限同 TimeoutStartSec（infinity 同理判危险）
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 300000 && ms <= 3600000)) ;;
    Service:TimeoutAbortSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 10000)) ;;
    Service:RuntimeMaxSec)
      [[ $value == infinity ]] && return 0
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 3600000)) ;;
    Service:WatchdogSec)
      # 非零 watchdog 无 sd_notify 会杀 bootcheck；0=关闭
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms == 0)) ;;
    Service:SuccessExitStatus)
      # 只认 0：把 1 列为成功会让 Restart=on-failure 不重试
      for token in $value; do
        [[ $token == 0 ]] || return 1
      done
      [[ -n $value ]] ;;
    Service:RestartPreventExitStatus)
      # 只认终局码 2（与 unit 钉死一致）；含 1 会放弃重试
      for token in $value; do
        [[ $token == 2 ]] || return 1
      done
      [[ -n $value ]] ;;
    Service:ExitType)
      case $value in main) return 0 ;; *) return 1 ;; esac ;;
    Service:GuessMainPID|Service:IgnoreSIGPIPE|\
    Service:RemoveIPC)
      # RemoveIPC 对 root 豁免，不影响 bootcheck
      case $value in yes|true|on|1|no|false|off|0) return 0 ;;
        *) return 1 ;; esac ;;
    Service:NotifyAccess)
      case $value in none|main) return 0 ;; *) return 1 ;; esac ;;
    Service:KillMode)
      case $value in control-group|mixed) return 0 ;;
        *) return 1 ;; esac ;;
    Service:KillSignal)
      case $value in sigterm|15) return 0 ;; *) return 1 ;; esac ;;
    Service:FinalKillSignal)
      case $value in sigkill|9) return 0 ;; *) return 1 ;; esac ;;
    Service:SendSIGKILL)
      case $value in yes|true|on|1) return 0 ;; *) return 1 ;; esac ;;
    Service:SendSIGHUP)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Service:CoredumpFilter)
      [[ $value =~ ^(0x[0-9a-f]+|[0-9]+|default|private-dump|private-dump-elf-headers|private-dump-jit|all|none)$ ]] ;;
    Service:TimerSlackNSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms <= 1)) ;;
    Service:StandardOutput|Service:StandardError)
      # 只认 journal 类：null/file 等会吞掉判定日志或写错处
      case $value in journal|journal+console|inherit) return 0 ;;
        *) return 1 ;; esac ;;
    Service:LogLevelMax)
      case $value in emerg|alert|crit|err|warning|notice|info|\
        debug|0|1|2|3|4|5|6|7) return 0 ;; *) return 1 ;; esac ;;
    Service:LogRateLimitIntervalSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 0)) ;;
    Service:LogNamespace)
      # 只改 journal 命名空间归属，不影响执行/触发。
      [[ $value =~ ^[A-Za-z0-9_.-]+$ ]] || return 1
      ;;
    Service:LogRateLimitBurst)
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 0)) ;;
    Service:OOMPolicy)
      case $value in continue) return 0 ;; *) return 1 ;; esac ;;
    Service:MemoryPressureWatch)
      case $value in off|auto) return 0 ;; *) return 1 ;; esac ;;
    Service:ManagedOOMMemoryPressureLimit)
      # oomd 压力阈值：>=80% 才认，低阈值易误杀 bootcheck
      [[ $value =~ ^([0-9]+)%$ ]] || return 1
      ((10#${BASH_REMATCH[1]} >= 80)) ;;
    Service:ProtectProc)
      case $value in default|ptraceable|noaccess|invisible)
        return 0 ;; *) return 1 ;; esac ;;
    Service:ProcSubset)
      # pid 子集会藏 /proc/net 等，防火墙工具可能受影响
      case $value in all) return 0 ;; *) return 1 ;; esac ;;
    Service:KeyringMode)
      case $value in shared|private|inherit) return 0 ;;
        *) return 1 ;; esac ;;
    Service:PrivateMounts)
      case $value in yes|true|on|1|no|false|off|0) return 0 ;;
        *) return 1 ;; esac ;;
    Service:MountAPIVFS)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Service:DevicePolicy)
      case $value in auto) return 0 ;; *) return 1 ;; esac ;;
    Service:SetLoginEnvironment)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Service:RestrictNamespaces)
      # 只限制新建命名空间，不让 bootcheck 进错命名空间；
      # token 形态严格校验，垃圾值不放行
      [[ $value =~ ^~?[a-z]+([[:space:]]+~?[a-z]+)*$ ]] ;;
    Service:RestrictAddressFamilies)
      # 常见硬化值须含 AF_NETLINK（iptables/nft）与 AF_UNIX
      # （journal/notify）；否定式 ~ 与 none 一律不放行
      local has_netlink=0 has_unix=0
      for token in $value; do
        case $token in
          af_netlink) has_netlink=1 ;;
          af_unix) has_unix=1 ;;
          af_inet|af_inet6|af_packet|af_alg) ;;
          *) return 1 ;;
        esac
      done
      ((has_netlink && has_unix)) ;;
    Service:SupplementaryGroups)
      for token in $raw_value; do
        case $token in root|0) ;; *) return 1 ;; esac
      done
      return 0 ;;
    Service:WorkingDirectory)
      case $value in ''|/) return 0 ;; *) return 1 ;; esac ;;
    Service:CPUSchedulingPolicy)
      case $value in other|batch) return 0 ;; *) return 1 ;; esac ;;
    Service:RestartSec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 1000 && ms <= 60000)) ;;
    Service:ManagedOOMPreference)
      case $value in none|avoid) return 0 ;; *) return 1 ;; esac ;;
    Service:ManagedOOMSwap|Service:ManagedOOMMemoryPressure)
      case $value in none|avoid) return 0 ;; *) return 1 ;; esac ;;
    Service:RestartSteps)
      num=$(_tsm_guard_int_value "$value") || return 1
      ((num >= 0 && num <= 20)) ;;
    Service:RestartMaxDelaySec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms >= 0 && ms <= 3600000)) ;;
    Timer:AccuracySec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms <= 1000)) ;;
    Timer:RandomizedDelaySec)
      ms=$(_tsm_guard_duration_ms "$value") || return 1
      ((ms == 0)) ;;
    Timer:FixedRandomDelay|Timer:OnClockChange|\
    Timer:OnTimezoneChange)
      # RandomizedDelaySec 已钉 0，fixed 无从延迟；时钟变化
      # 额外触发判定有 deadline 把关，不提前回滚
      case $value in yes|true|on|1|no|false|off|0) return 0 ;;
        *) return 1 ;; esac ;;
    Timer:WakeSystem)
      case $value in no|false|off|0) return 0 ;; *) return 1 ;; esac ;;
    Timer:RemainAfterElapse)
      case $value in yes|true|on|1) return 0 ;; *) return 1 ;; esac ;;
    Service:NUMAPolicy)
      case $value in default|'') return 0 ;; *) return 1 ;; esac ;;
    Service:NetworkNamespacePath|Service:UserNamespacePath|\
    Service:LoadCredential|Service:LoadCredentialEncrypted|\
    Service:ImportCredential|Service:SetCredential|\
    Service:SetCredentialEncrypted|Service:CPUAffinity|\
    Service:NUMAMask|Service:Personality|\
    Service:RestrictFileSystems|Service:NFTSet|\
    Service:BPFProgram|Service:DelegateControllers|\
    Service:PAMName|Service:RootDirectory|\
    Unit:StopPropagatedFrom|Unit:PropagatesStopTo|\
    Unit:UpheldBy|Unit:PropagatesTo|Unit:PropagatesReloadTo|\
    Unit:ReloadPropagatedFrom)
      # 功能性毒化键：空值重置回基线（无命名空间/凭据/亲和/
      # 停止传播）安全；任一非空值都可能让 bootcheck 进错
      # netns、缺凭据起不来、绑死 CPU、被连带停止，判危险。
      [[ -z $value ]] ;;
    *)
      # target 层 [Unit] 值感知（第十三轮 4 + 第十九轮
      # 2）：Wants 普通依赖不挡 target 激活，只引用本
      # 项目或冲突 unit（冲突 target 与电源/emergency/
      # rescue 类 service）才毒化/残留——Wants=
      # emergency.target/systemd-poweroff.service 会把
      # 冲突事务拉进正常开机链，与 .wants 冲突条目同
      # 口径判危险；其余 kind 的 Wants= 任一非空整键
      # 危险（落回下方危险表），target 层普通 Wants
      # 是管理员正常定制不误报。Before/After/Conflicts
      # 只引用本项目或关键 target 才成环/连带，其余
      # 排序/冲突是管理员正常定制。Requires/Requisite/
      # BindsTo/PartOf/Upholds 任一非空都能让 target
      # 因依赖失败/停止而不激活，整键危险。
      if [[ $kind == target && $section == Unit ]]; then
        case $key in
          Wants)
            for token in $(_tsm_guard_dep_value_decode "$value"); do
              token=$(_tsm_guard_dep_value_decode "$token")
              case $token in
                tsm-guard-rollback*) return 1 ;;
              esac
              _tsm_guard_conflict_unit_name "$token" &&
                return 1
            done
            return 0 ;;
          Before|After)
            # 只引用本项目才成环/残留拉起；After=network.target
            # 等普通排序是管理员正常定制，不误报。
            case " $(_tsm_guard_dep_value_decode "$value") " in
              *' tsm-guard-rollback'*) return 1 ;;
              *) return 0 ;;
            esac ;;
          Conflicts)
            ! _tsm_guard_value_refs_tsm_or_essential "$value" &&
              return 0
            return 1 ;;
        esac
      fi
      return 1 ;;
  esac
}

# drop-in 内容核对（第十一轮中危 1 + 第十二轮中危 3 +
# 第十三轮 1/2/3/4 + 第十四轮 1/2/4/5 + 第十九轮 1）：
# service.d/timer.d/socket.d/path.d/mount.d/automount.d/
# swap.d/device.d/scope.d 类型层、system.conf(.d)
# （kind=manager）、slice.d/system.slice.d 等
# （kind=slice）、相关 target.d（kind=target）都是管理员
# 全局策略常见落点，不能见文件就判不就位；但其中
# Condition/Exec/User/Restart/Environment/排序依赖/沙箱/
# 资源上限/凭据/命名空间/调度等键同样能让 bootcheck
# 永不运行、跑错或被延迟。安全面是值感知表的显式枚举，
# 不是 denylist 之外默认放行；未知键/未知段/段外键/不可读/
# 无法解析一律保守判不就位 fail-closed（全局策略命中走
# poison 降级 nohup 并明说，见 start_timer，不静默假绿）。
# 解析器语义：注释/空行不置续行标志，`# comment \` /
# `; comment \` 不吞下一行危险键；段头必须是恰好
# [Unit]/[Service]/[Timer]/[Install]/[Slice]/[Manager]/
# [Socket]/[Path]/[Mount]/[Automount]/[Swap]/[Scope]
# （device 无专属段，[Device] 按未知段危险），
# `[Service] \`、`[Service] junk`、`[ Service ]` 等变体
# 一律判危险；键行续行只认行尾恰为反斜杠（尾随空格不
# 续行），续行内容并入上一键的值再判定（第十四轮 1）——
# DefaultEnvironment=FOO=bar \ 续行藏 LD_PRELOAD 必须检出，
# 续行里的 "键=值" 不冒充新键。列表值 tab 与空格同为
# 分隔符（值感知表内归一）。
# 合并语义（第十四轮 5）：同一作用域内同一键多次出现按
# systemd 语义合并后判定——标量后值覆盖先值，列表型键
# 累积、空值清空累积（依赖类键与 Sockets 空值 no-op
# 不清空，第十六轮中危 1，见 _tsm_guard_dropin_empty_noop）；
# 先危险后空值重置/安全值覆盖判
# 安全（空值重置的默认值本身危险的键除外，如
# ProtectSystem= 重置为 no、Restart= 重置为 no、
# ExecStart= 清空命令、Timer On*= 清空触发，见
# _tsm_guard_dropin_empty_value_safe）。未知键不享受
# 空值重置：语义不明，出现即危险。Exec* 在全局 drop-in
# 出现即危险（清空/替换主 unit 命令），不合并洗白。
# 全局 drop-in 信任（第十四轮 4）：mode 他人可写（777
# 等）恒判危险；生产模式还须 root 所有、组可写时组须
# 为 root 组（root:adm 664 之类非 root 组可写同样是
# 毒化面，root:root 660 只 root 可写不误报）。测试模式
# 属主/组为当前用户且 fixture umask 常为 660，只查他人
# 可写位，与 unit 文件属主检查的测试豁免一致，测试可
# chmod 777 构造。符号链接查链接属主（生产）与目标
# mode/属主，指向 /dev/null 是 systemd mask 语义，判
# 安全不读内容；悬空链接/非普通文件判危险。
# 返回 0=含危险覆盖，1=无危险。
_TSM_GUARD_DROPIN_UNKNOWN=0
_TSM_GUARD_DROPIN_EXEC_SEEN=0
# poison 肇事定位（第二十五轮中危 4）：判定命中时记录
# 文件/段/键/值，报错时打印。只作诊断不参与判定；
# 值经 strip_ctrl 后打印，防终端转义伪造。
_TSM_GUARD_POISON_REASON=""
_TSM_GUARD_DROPIN_FILE=""
# 多毒全报（第二十七轮低危）：肇事定位按行累积（去重、
# 上限 10 条，超出合并为一条省略说明），不再 first-wins
# 只报第一个、修一个露一个。聚合模式由顶层扫描
# （dropins/type）开启：聚合内各作用域不清旧定位、跨
# 作用域累积；聚合外单作用域扫描入口清旧定位（跨扫描
# 不残留，第二十六轮中危 2 口径不变）。
_TSM_GUARD_POISON_AGGREGATE=0
_tsm_guard_poison_note() { # 说明
  local note=$1 count=0 line
  [[ -n $note ]] || return 0
  if [[ -n $_TSM_GUARD_POISON_REASON ]]; then
    while IFS= read -r line; do
      [[ $line == "$note" ]] && return 0
      count=$((count + 1))
    done <<<"$_TSM_GUARD_POISON_REASON"
  fi
  if ((count >= 10)); then
    local overflow='…（另有更多毒化点未逐条列出，修完已列项后重扫）'
    case $'\n'"$_TSM_GUARD_POISON_REASON"$'\n' in
      *$'\n'"$overflow"$'\n'*) ;;
      *) _TSM_GUARD_POISON_REASON+=$'\n'"$overflow" ;;
    esac
    return 0
  fi
  if [[ -n $_TSM_GUARD_POISON_REASON ]]; then
    _TSM_GUARD_POISON_REASON+=$'\n'"$note"
  else
    _TSM_GUARD_POISON_REASON=$note
  fi
}
_tsm_guard_poison_suffix() {
  if [[ -n $_TSM_GUARD_POISON_REASON ]]; then
    local joined=${_TSM_GUARD_POISON_REASON//$'\n'/；}
    printf '肇事定位：%s。' "$(tsm_strip_ctrl "$joined")"
  fi
}
_TSM_GUARD_GLOBAL_FILE_MASKED=0

_tsm_guard_dropin_reset() {
  # 模块经 tsm_load_lib 在函数内 source，顶层 declare -A
  # 会变 loader 局部变量；关联数组在此以 declare -gA
  # 建全局，每次判定前重建清空。
  unset _TSM_GUARD_DROPIN_VALUES _TSM_GUARD_DROPIN_META \
    _TSM_GUARD_DROPIN_SRC
  declare -gA _TSM_GUARD_DROPIN_VALUES=()
  declare -gA _TSM_GUARD_DROPIN_META=()
  declare -gA _TSM_GUARD_DROPIN_SRC=()
  _TSM_GUARD_DROPIN_UNKNOWN=0
  _TSM_GUARD_DROPIN_EXEC_SEEN=0
  # 肇事定位生命周期（第二十六轮中危 2 + 第二十七轮
  # 低危多报）：聚合外每次合并判定开始清旧定位，毒文件
  # 修复后安全扫描不再挂过期肇事；聚合内保留累积，
  # 跨作用域多毒全报。collect 内的未知键/Exec note 在
  # reset 之后产生，不受影响。
  ((_TSM_GUARD_POISON_AGGREGATE)) ||
    _TSM_GUARD_POISON_REASON=""
  _TSM_GUARD_DROPIN_FILE=""
}

# 记录某键合并值的来源文件（第二十六轮中危 2）：标量
# 覆盖/清空重置为当前文件，列表追加累积贡献文件。
# evaluate 记肇事时用来源而非最后收集的文件——此前
# 10-bad.conf 的 Nice=19 被报成 20-good.conf。
_tsm_guard_dropin_src_note() { # id append(0/1)
  local id=$1 append=${2:-0} cur=${_TSM_GUARD_DROPIN_FILE:-未知文件}
  if ((append)) && [[ -n ${_TSM_GUARD_DROPIN_SRC[$id]:-} ]]; then
    case ",${_TSM_GUARD_DROPIN_SRC[$id]}," in
      *",$cur,"*) ;;
      *) _TSM_GUARD_DROPIN_SRC[$id]+=",$cur" ;;
    esac
  else
    _TSM_GUARD_DROPIN_SRC[$id]=$cur
  fi
}

# 已知键枚举：值感知安全表 + 危险键集的并集。未知键出现
# 即危险且不享受空值重置洗白；已知危险键空值重置回基线
# 可判安全。段/键错配（如 [Timer] User=）按未知计。
_tsm_guard_dropin_key_known() { # section key
  local section=$1 key=$2
  [[ $section == Slice || $section == Scope ]] &&
    section=Service
  case $key in
    Description|Documentation) return 0 ;;
  esac
  case $section:$key in
    Unit:Condition*|Unit:Assert*|Unit:Requires|Unit:Requisite|\
    Unit:Wants|Unit:Upholds|Unit:UpheldBy|Unit:BindsTo|\
    Unit:PartOf|Unit:ConsistsOf|Unit:PropagatesTo|\
    Unit:PropagatesReloadTo|Unit:ReloadPropagatedFrom|\
    Unit:PropagatesStopTo|Unit:StopPropagatedFrom|\
    Unit:Conflicts|Unit:Before|Unit:After|Unit:OnFailure*|\
    Unit:OnSuccess*|Unit:JoinsNamespaceOf|\
    Unit:RequiresMountsFor|Unit:DefaultDependencies|\
    Unit:RefuseManualStart|Unit:RefuseManualStop|\
    Unit:AllowIsolate|Unit:IgnoreOnIsolate|\
    Unit:StopWhenUnneeded|Unit:CollectMode|\
    Unit:FailureAction|Unit:SuccessAction|\
    Unit:JobTimeoutAction|Unit:JobTimeoutSec|\
    Unit:JobRunningTimeoutSec|Unit:StartLimitIntervalSec|\
    Unit:StartLimitBurst|Unit:SourcePath)
      return 0 ;;
    Service:Syslog*|Service:*Accounting|Service:Log*|\
    Service:NoNewPrivileges|Service:LockPersonality|\
    Service:RestrictRealtime|Service:RestrictSUIDSGID|\
    Service:MemoryDenyWriteExecute|Service:Protect*|\
    Service:Private*|Service:ProcSubset|\
    Service:SystemCallArchitectures|Service:SystemCallFilter|\
    Service:SystemCallErrorNumber|Service:SystemCallLog|\
    Service:Limit*|Service:Nice|Service:CPUWeight|\
    Service:IOWeight|Service:BlockIOWeight|\
    Service:StartupCPUWeight|Service:StartupIOWeight|\
    Service:StartupBlockIOWeight|Service:MemoryHigh|\
    Service:MemoryMax|Service:MemorySwapMax|\
    Service:MemoryZSwapMax|Service:MemoryLow|\
    Service:MemoryMin|Service:TasksMax|Service:CPUQuota|\
    Service:CPUQuotaPeriodSec|Service:OOMScoreAdjust|\
    Service:OOMPolicy|Service:IOSchedulingClass|\
    Service:IOSchedulingPriority|Service:UMask|\
    Service:Slice|Service:Delegate|\
    Service:DelegateControllers|Service:DynamicUser|\
    Service:RemainAfterExit|Service:User|Service:Group|\
    Service:Type|Service:Restart|Service:RestartSec|\
    Service:RestartSteps|Service:RestartMaxDelaySec|\
    Service:RestartPreventExitStatus|\
    Service:RestartForceExitStatus|Service:TimeoutStartSec|\
    Service:TimeoutStopSec|Service:TimeoutSec|\
    Service:TimeoutAbortSec|Service:RuntimeMaxSec|\
    Service:RuntimeRandomizedExtraSec|Service:WatchdogSec|\
    Service:WatchdogSignal|Service:SuccessExitStatus|\
    Service:ExitType|Service:GuessMainPID|\
    Service:NotifyAccess|Service:KillMode|\
    Service:KillSignal|Service:FinalKillSignal|\
    Service:SendSIGKILL|Service:SendSIGHUP|\
    Service:IgnoreSIGPIPE|Service:CoredumpFilter|\
    Service:TimerSlackNSec|Service:StandardInput|\
    Service:StandardOutput|Service:StandardError|\
    Service:MemoryPressureWatch|\
    Service:MemoryPressureThresholdSec|\
    Service:ManagedOOMPreference|Service:ManagedOOMSwap|\
    Service:ManagedOOMMemoryPressure|\
    Service:ManagedOOMMemoryPressureLimit|\
    Service:KeyringMode|Service:RemoveIPC|\
    Service:MountAPIVFS|Service:MountPropagation|\
    Service:DevicePolicy|Service:DeviceAllow|\
    Service:SetLoginEnvironment|\
    Service:RestrictNamespaces|\
    Service:RestrictAddressFamilies|\
    Service:RestrictNetworkInterfaces|\
    Service:RestrictFileSystems|\
    Service:SupplementaryGroups|Service:WorkingDirectory|\
    Service:RootDirectory|Service:RootImage|\
    Service:RootHash*|Service:RootVerity|\
    Service:RootEphemeral|Service:ExtensionDirectories|\
    Service:ExtensionImages|Service:MountImages|\
    Service:CPUSchedulingPolicy|\
    Service:CPUSchedulingPriority|\
    Service:CPUSchedulingResetOnFork|\
    Service:NetworkNamespacePath|\
    Service:UserNamespacePath|Service:LoadCredential|\
    Service:LoadCredentialEncrypted|\
    Service:ImportCredential|Service:SetCredential|\
    Service:SetCredentialEncrypted|Service:CPUAffinity|\
    Service:NUMAPolicy|Service:NUMAMask|\
    Service:Personality|Service:NFTSet|\
    Service:BPFProgram|Service:PAMName|Service:Exec*|\
    Service:PIDFile|Service:BusName|Service:Environment|\
    Service:EnvironmentFile|Service:UnsetEnvironment|\
    Service:PassEnvironment|Service:SELinuxContext|\
    Service:AppArmorProfile|Service:SmackProcessLabel|\
    Service:BindLogSockets|Service:TTYPath|\
    Service:TTYReset|Service:TTYVHangup|\
    Service:TTYVTDisallocate|Service:UtmpIdentifier|\
    Service:UtmpMode|Service:ReadWrite*|\
    Service:ReadOnly*|Service:InaccessiblePaths|\
    Service:NoExecPaths|\
    Service:BindPaths|Service:BindReadOnlyPaths|\
    Service:TemporaryFileSystem|Service:StateDirectory*|\
    Service:CacheDirectory*|\
    Service:RuntimeDirectory*|\
    Service:ConfigurationDirectory*|Service:Device*|\
    Service:IPAddressDeny|Service:IPAddressAllow|\
    Service:IP*FilterPath|Service:SocketBindDeny|\
    Service:SocketBindAllow|Service:Capability*|\
    Service:AmbientCapabilities|Service:SecureBits|\
    Service:AllowedCPUs|Service:AllowedMemoryNodes|\
    Service:IODeviceWeight|Service:IOReadBandwidthMax|\
    Service:IOWriteBandwidthMax|Service:IOReadIOPSMax|\
    Service:IOWriteIOPSMax|Service:BlockIODeviceWeight|\
    Service:BlockIOReadBandwidth|\
    Service:BlockIOWriteBandwidth|Service:Sockets|\
    Service:FileDescriptorStoreMax|\
    Service:FileDescriptorStorePreserve)
      return 0 ;;
    Manager:LogLevel|Manager:LogTarget|Manager:LogColor|\
    Manager:LogLocation|Manager:LogTime|Manager:LogFormat|\
    Manager:ShowStatus|Manager:StatusUnitFormat|\
    Manager:RuntimeWatchdogSec|\
    Manager:ShutdownWatchdogSec|Manager:RebootWatchdogSec|\
    Manager:KExecWatchdogSec|Manager:WatchdogDevice|\
    Manager:ProtectHostname|Manager:DumpCore|\
    Manager:DefaultDeviceTimeoutSec|\
    Manager:DefaultRestartSec|\
    Manager:DefaultTimeoutStartSec|\
    Manager:DefaultTimeoutAbortSec|\
    Manager:DefaultTimeoutStopSec|\
    Manager:DefaultStartLimitIntervalSec|\
    Manager:DefaultStartLimitBurst|\
    Manager:DefaultTimerAccuracySec|\
    Manager:RuntimeDirectorySize|\
    Manager:RuntimeDirectoryInodesMax|\
    Manager:DefaultLimit*|Manager:DefaultTasksMax|\
    Manager:Default*Accounting|\
    Manager:DefaultEnvironment|Manager:ManagerEnvironment|\
    Manager:CrashShell|Manager:CrashReboot|\
    Manager:NoNewPrivileges|\
    Manager:SystemCallArchitectures|\
    Manager:DefaultOOMPolicy|\
    Manager:DefaultMemoryPressureWatch|\
    Manager:DefaultStandardOutput|\
    Manager:DefaultStandardError|Manager:CPUAffinity|\
    Manager:NUMAPolicy|Manager:NUMAMask|\
    Manager:TimerSlackNSec|Manager:CapabilityBoundingSet|\
    Manager:DefaultAllowedCPUs|\
    Manager:DefaultAllowedMemoryNodes|\
    Manager:DefaultSmackProcessLabel)
      return 0 ;;
    Timer:AccuracySec|Timer:RandomizedDelaySec|\
    Timer:FixedRandomDelay|Timer:OnClockChange|\
    Timer:OnTimezoneChange|Timer:WakeSystem|\
    Timer:RemainAfterElapse|Timer:On*|Timer:Unit|\
    Timer:Persistent|Timer:DeferReactivation)
      return 0 ;;
    # 第十九轮 1：socket/path/mount/automount/swap
    # 类型层段键枚举。已知不等于安全——值感知表未
    # 显式放行的非空值一律危险（类型层改监听/路径/
    # 挂载参数作用于该类型全部 unit），空值重置按
    # 空值表（Listen*/Path*/What/Where 清空危险）。
    # device 无专属段（只有 [Unit]/[Install]），
    # scope 资源键经上方 Scope->Service 映射。
    Socket:Listen*|Socket:Accept|Socket:Service|\
    Socket:SocketUser|Socket:SocketGroup|\
    Socket:SocketMode|Socket:DirectoryMode|\
    Socket:RemoveOnStop|Socket:Symlink|\
    Socket:FileDescriptorName|Socket:BindIPv6Only|\
    Socket:Backlog|Socket:BindToDevice|\
    Socket:SocketProtocol|Socket:PassCredentials|\
    Socket:PassSecurity|Socket:PassPacketInfo|\
    Socket:Timestamping|Socket:Mark|Socket:Priority|\
    Socket:DeferAcceptSec|Socket:ReceiveBuffer|\
    Socket:SendBuffer|Socket:IPTOS|Socket:IPTTL|\
    Socket:PipeSize|Socket:FreeBind|\
    Socket:Transparent|Socket:Broadcast|\
    Socket:PassFileDescriptorsToExec|\
    Socket:TCPCongestion|Socket:KeepAlive*|\
    Socket:NoDelay|Socket:ReusePort|\
    Socket:MaxConnections|Socket:MaxConnectionsPerSource|\
    Socket:SmackLabel*|Socket:SELinuxContextFromNet|\
    Socket:Exec*|Socket:TimeoutSec|\
    Socket:PollLimitIntervalSec|Socket:PollLimitBurst|\
    Socket:TriggerLimitIntervalSec|\
    Socket:TriggerLimitBurst|Socket:FlushPending)
      return 0 ;;
    Path:PathExists|Path:PathExistsGlob|\
    Path:PathChanged|Path:PathModified|\
    Path:DirectoryNotEmpty|Path:Unit|\
    Path:MakeDirectory|Path:DirectoryMode|\
    Path:TriggerLimitIntervalSec|Path:TriggerLimitBurst)
      return 0 ;;
    Mount:What|Mount:Where|Mount:Type|Mount:Options|\
    Mount:SloppyOptions|Mount:LazyUnmount|\
    Mount:ForceUnmount|Mount:ReadWriteOnly|\
    Mount:DirectoryMode|Mount:TimeoutSec|\
    Mount:ExecMount|Mount:ExecUnmount)
      return 0 ;;
    Automount:Where|Automount:ExtraOptions|\
    Automount:DirectoryMode|Automount:TimeoutIdleSec)
      return 0 ;;
    Swap:What|Swap:Priority|Swap:Options|\
    Swap:TimeoutSec|Swap:ExecActivate|\
    Swap:ExecDeactivate)
      return 0 ;;
    Install:WantedBy|Install:RequiredBy|Install:Alias|\
    Install:Also|Install:DefaultInstance)
      return 0 ;;
    *) return 1 ;;
  esac
}

# 空赋值 no-op 的依赖类键（第十六轮中危 1 + 第十七轮
# 中危 1）：systemd 对 Requires/Requisite/Wants/Upholds/
# UpheldBy/BindsTo/PartOf/ConsistsOf/Conflicts 及传播类键
# （PropagatesTo/PropagatesReloadTo/ReloadPropagatedFrom/
# PropagatesStopTo/StopPropagatedFrom）的空赋值不清空
# 先前累积，排序/触发/命名空间/挂载依赖键
# Before/After/OnFailure/OnSuccess/JoinsNamespaceOf/
# RequiresMountsFor 同理，Service Sockets 同理——先毒化
# 后空值不能洗白。普通列表键（Environment/
# DefaultEnvironment 等）空值清空语义不变。
# OnFailureJobMode 是标量键不在此表，空值重置照常。
_tsm_guard_dropin_empty_noop() { # section key
  local section=$1 key=$2
  [[ $section == Slice || $section == Scope ]] &&
    section=Service
  case $section:$key in
    Unit:Requires|Unit:Requisite|Unit:Wants|Unit:Upholds|\
    Unit:UpheldBy|Unit:BindsTo|Unit:PartOf|Unit:ConsistsOf|\
    Unit:Conflicts|Unit:PropagatesTo|Unit:PropagatesReloadTo|\
    Unit:ReloadPropagatedFrom|Unit:PropagatesStopTo|\
    Unit:StopPropagatedFrom|Unit:Before|Unit:After|\
    Unit:OnFailure|Unit:OnSuccess|Unit:JoinsNamespaceOf|\
    Unit:RequiresMountsFor|Service:Sockets)
      return 0 ;;
    *) return 1 ;;
  esac
}

# 列表型键（累积、空值清空；上表依赖类键空值 no-op 例外，
# 见收集处）；其余已知键按标量后值覆盖。
_tsm_guard_dropin_key_is_list() { # section key
  local section=$1 key=$2
  [[ $section == Slice || $section == Scope ]] &&
    section=Service
  case $key in
    Documentation) return 0 ;;
  esac
  case $section:$key in
    Unit:Wants|Unit:Requires|Unit:Requisite|Unit:BindsTo|\
    Unit:PartOf|Unit:Upholds|Unit:UpheldBy|Unit:ConsistsOf|\
    Unit:Before|Unit:After|Unit:Conflicts|Unit:OnFailure*|\
    Unit:OnSuccess*|Unit:PropagatesTo|\
    Unit:PropagatesReloadTo|Unit:ReloadPropagatedFrom|\
    Unit:PropagatesStopTo|Unit:StopPropagatedFrom|\
    Unit:JoinsNamespaceOf|Unit:RequiresMountsFor|\
    Unit:Condition*|Unit:Assert*)
      return 0 ;;
    Service:Environment|Service:EnvironmentFile|\
    Service:UnsetEnvironment|Service:PassEnvironment|\
    Service:Exec*|Service:SupplementaryGroups|\
    Service:ReadWrite*|Service:ReadOnly*|\
    Service:InaccessiblePaths|Service:NoExecPaths|\
    Service:BindPaths|\
    Service:BindReadOnlyPaths|\
    Service:TemporaryFileSystem|Service:StateDirectory|\
    Service:CacheDirectory|Service:LogsDirectory|\
    Service:RuntimeDirectory|\
    Service:ConfigurationDirectory|Service:DeviceAllow|\
    Service:IPAddressAllow|Service:IPAddressDeny|\
    Service:SocketBindAllow|Service:SocketBindDeny|\
    Service:RestrictAddressFamilies|\
    Service:RestrictNamespaces|Service:SystemCallFilter|\
    Service:CapabilityBoundingSet|\
    Service:AmbientCapabilities|Service:LoadCredential|\
    Service:LoadCredentialEncrypted|\
    Service:ImportCredential|Service:SetCredential|\
    Service:SetCredentialEncrypted|Service:NFTSet|\
    Service:BPFProgram|Service:Sockets|\
    Service:ExtensionDirectories|Service:ExtensionImages|\
    Service:MountImages|Service:AllowedCPUs|\
    Service:AllowedMemoryNodes|Service:CPUAffinity|\
    Service:NUMAMask|Service:DelegateControllers|\
    Service:RestrictFileSystems|\
    Service:SuccessExitStatus|\
    Service:RestartPreventExitStatus|\
    Service:RestartForceExitStatus)
      return 0 ;;
    Manager:DefaultEnvironment|Manager:ManagerEnvironment|\
    Manager:CPUAffinity|Manager:NUMAMask|\
    Manager:CapabilityBoundingSet|\
    Manager:DefaultAllowedCPUs|\
    Manager:DefaultAllowedMemoryNodes)
      return 0 ;;
    Install:WantedBy|Install:RequiredBy|Install:Alias|\
    Install:Also)
      return 0 ;;
    Socket:Listen*|Socket:Symlink|Socket:Exec*|\
    Path:PathExists|Path:PathExistsGlob|\
    Path:PathChanged|Path:PathModified|\
    Path:DirectoryNotEmpty|Mount:Options|\
    Automount:ExtraOptions|Swap:Options)
      return 0 ;;
    *) return 1 ;;
  esac
}

# 空值重置后是否安全（第十五轮中危 1/5）：空赋值清掉
# unit 内钉死值、重置回危险默认值、或清空 capability 集
# 的键判危险——跨作用域同样生效（service.d 里
# [Unit] StartLimitIntervalSec= 清掉 unit 的 =0，manager
# 默认速率限制重新生效，重试几次后放弃回滚）。
# Environment=/RestartSteps=/RestartMaxDelaySec=/
# RandomizedDelaySec= 等重置后重试语义仍在，安全；
# 硬化键/managed-OOM 偏好空重置回基线不 impair
# bootcheck，安全（不问姿态只问功能）。OOMPolicy= 重置
# 回 stop，OOM 杀后可能不重启，仍判危险。
_tsm_guard_dropin_empty_value_safe() { # section key
  local section=$1 key=$2
  [[ $section == Slice || $section == Scope ]] &&
    section=Service
  case $section:$key in
    Unit:StartLimitIntervalSec|\
    Service:Exec*|Service:Type|Service:Restart|\
    Service:RestartSec|Service:RestartPreventExitStatus|\
    Service:TimeoutStartSec|Service:TimeoutSec|\
    Service:CapabilityBoundingSet|Service:OOMPolicy|\
    Timer:On*|Timer:Unit|Timer:AccuracySec|\
    Install:WantedBy|Install:RequiredBy|\
    Manager:CapabilityBoundingSet|\
    Socket:Listen*|Socket:Exec*|Socket:Accept|\
    Path:PathExists|Path:PathExistsGlob|\
    Path:PathChanged|Path:PathModified|\
    Path:DirectoryNotEmpty|Mount:What|Mount:Where|\
    Mount:Exec*|Automount:Where|Swap:What|Swap:Exec*)
      return 1 ;;
    *) return 0 ;;
  esac
}

# 段相关性（第十五轮中危 5）：systemd 忽略与 unit 类型
# 无关的段、以及相关段内只属于其他段的已知键；照此建模
# 不误报管理员全局策略。未知段头/相关段内未知键仍
# fail-closed（未来 systemd 新键可能毒化）。
_tsm_guard_dropin_section_relevant() { # kind section
  local kind=$1 section=$2
  case $kind:$section in
    service:Unit|service:Service|service:Install|\
    timer:Unit|timer:Timer|timer:Install|\
    slice:Unit|slice:Slice|slice:Install|\
    target:Unit|target:Install|\
    socket:Unit|socket:Socket|socket:Install|\
    path:Unit|path:Path|path:Install|\
    mount:Unit|mount:Mount|mount:Install|\
    automount:Unit|automount:Automount|\
    automount:Install|swap:Unit|swap:Swap|\
    swap:Install|device:Unit|device:Install|\
    scope:Unit|scope:Scope|scope:Install|\
    manager:Manager|\
    type:Unit|type:Service|type:Timer|type:Install)
      return 0 ;;
    *) return 1 ;;
  esac
}

_tsm_guard_dropin_key_known_for_kind() { # kind section key
  local kind=$1 section=$2 key=$3
  if [[ $kind == slice && $section == Slice ]] ||
     [[ $kind == scope && $section == Scope ]]; then
    # [Slice]/[Scope] 只有资源/记账/delegate/managed-OOM 键有效；
    # User/Restart/Environment 等 Service 键在此被 systemd
    # 忽略，不判 poison。
    case $key in
      *Accounting|CPUWeight|IOWeight|BlockIOWeight|\
      StartupCPUWeight|StartupIOWeight|StartupBlockIOWeight|\
      MemoryHigh|MemoryMax|MemorySwapMax|MemoryZSwapMax|\
      MemoryLow|MemoryMin|TasksMax|CPUQuota|\
      CPUQuotaPeriodSec|OOMScoreAdjust|OOMPolicy|\
      IOSchedulingClass|IOSchedulingPriority|Delegate|\
      DelegateControllers|MemoryPressureWatch|\
      MemoryPressureThresholdSec|ManagedOOMPreference|\
      ManagedOOMSwap|ManagedOOMMemoryPressure|\
      ManagedOOMMemoryPressureLimit|Limit*|AllowedCPUs|\
      AllowedMemoryNodes|IODeviceWeight|\
      IOReadBandwidthMax|IOWriteBandwidthMax|\
      IOReadIOPSMax|IOWriteIOPSMax|BlockIODeviceWeight|\
      BlockIOReadBandwidth|BlockIOWriteBandwidth|\
      CPUAffinity|NUMAMask|NUMAPolicy)
        return 0 ;;
      *) return 1 ;;
    esac
  fi
  _tsm_guard_dropin_key_known "$section" "$key"
}

_tsm_guard_dropin_key_known_anywhere() { # key
  local sec
  for sec in Unit Service Timer Install Slice Manager \
             Socket Path Mount Automount Swap Scope; do
    _tsm_guard_dropin_key_known "$sec" "$1" && return 0
  done
  return 1
}

# 全局 drop-in 文件信任（第十四轮 4）：mode 组/他人可写
# 判不信任，生产模式须 root 所有（测试模式只查 mode，
# 与 _tsm_guard_file_exact 一致，测试可 chmod 构造）；
# 符号链接查链接属主（生产）与目标 mode/属主，指向
# /dev/null 为 mask（置 _TSM_GUARD_GLOBAL_FILE_MASKED=1
# 并判信任，调用方不读内容）；悬空/非普通文件不信任。
_tsm_guard_global_file_trusted() { # 文件
  local file=$1 owner group mode target resolved
  _TSM_GUARD_GLOBAL_FILE_MASKED=0
  if [[ -L $file ]]; then
    owner=$(stat -c '%u' -- "$file" 2>/dev/null) || return 1
    if ! tsm_test_mode && [[ $owner != 0 ]]; then return 1; fi
    target=$(readlink -- "$file" 2>/dev/null) || return 1
    resolved=$(readlink -f -- "$file" 2>/dev/null) || resolved=""
    if [[ $target == /dev/null || $resolved == /dev/null ]]; then
      _TSM_GUARD_GLOBAL_FILE_MASKED=1
      return 0
    fi
    [[ -n $resolved && -f $resolved ]] || return 1
    # 目标祖先链信任（第二十三轮低危）：目标文件
    # 本身 root:644 但祖先目录他人可写时文件可被
    # 整体替换，只查目标 mode/属主不够。
    _tsm_guard_dir_chain_trusted "${resolved%/*}" ||
      return 1
    read -r owner group mode <<<"$(stat -L -c '%u %g %a' -- "$file" 2>/dev/null)" ||
      return 1
  else
    [[ -f $file ]] || return 1
    read -r owner group mode <<<"$(stat -c '%u %g %a' -- "$file" 2>/dev/null)" ||
      return 1
  fi
  [[ $mode =~ ^[0-7]{3,4}$ ]] &&
    (( (8#$mode & 8#002) == 0 )) || return 1
  if ! tsm_test_mode; then
    [[ $owner == 0 ]] || return 1
    if (( (8#$mode & 8#020) != 0 )) && [[ $group != 0 ]]; then
      return 1
    fi
  fi
  [[ -r $file ]] || return 1
  return 0
}

# 全局 drop-in 目录信任：目录可写等于 drop-in 可被替换/
# 新增，与文件同查 mode/属主/组；符号链接目录查目标。
_tsm_guard_global_dir_trusted() { # 目录
  local dir=$1 owner group mode
  if [[ -L $dir ]]; then
    owner=$(stat -c '%u' -- "$dir" 2>/dev/null) || return 1
    if ! tsm_test_mode && [[ $owner != 0 ]]; then return 1; fi
    [[ -d $dir ]] || return 1
    read -r owner group mode <<<"$(stat -L -c '%u %g %a' -- "$dir" 2>/dev/null)" ||
      return 1
  else
    [[ -d $dir ]] || return 1
    read -r owner group mode <<<"$(stat -c '%u %g %a' -- "$dir" 2>/dev/null)" ||
      return 1
  fi
  [[ $mode =~ ^[0-7]{3,4}$ ]] &&
    (( (8#$mode & 8#002) == 0 )) || return 1
  if ! tsm_test_mode; then
    [[ $owner == 0 ]] || return 1
    if (( (8#$mode & 8#020) != 0 )) && [[ $group != 0 ]]; then
      return 1
    fi
  fi
  return 0
}

# 目录链信任（第十五轮中危 6）：空目录与祖先同查——777
# 空 service.d 现在无文件也判不就位（谁都能往里塞 poison
# drop-in），可写祖先能新建缺失的作用域目录同样判危险。
# 路径不存在时从最近存在的祖先查起逐级到根；测试模式
# 停在 /tmp、/var/tmp 之前（沙箱临时根 1777 不砖 fixture，
# fixture 状态目录及以下照查）。符号链接组件查目标。
_tsm_guard_dir_chain_trusted() { # 路径 [停止目录]
  # 停止目录：作用域检查只查到搜索目录为止，其上祖先由
  # global units 链检查统一覆盖，避免每作用域重复 stat。
  local path=$1 stop=${2:-}
  while [[ ! -e $path && ! -L $path ]]; do
    path=${path%/*}
    [[ -n $path ]] || path=/
  done
  while :; do
    if tsm_test_mode; then
      case $path in /tmp|/var/tmp) return 0 ;; esac
    fi
    _tsm_guard_global_dir_trusted "$path" || return 1
    [[ -n $stop && $path == "$stop" ]] && return 0
    [[ $path == / ]] && return 0
    path=${path%/*}
    [[ -n $path ]] || path=/
  done
}

# 收集一条键值到合并状态；未知键/键名变体返回 1（危险）。
# kind 决定段相关性：无关段/错段已知键按 systemd 忽略
# 语义跳过（第十五轮中危 5），未知键仍危险。
_tsm_guard_dropin_collect_entry() { # section key value [kind]
  local section=$1 key=$2 value=$3 kind=${4:-type} id meta
  _tsm_guard_dropin_section_relevant "$kind" "$section" ||
    return 0
  if ! _tsm_guard_dropin_key_known_for_kind "$kind" \
       "$section" "$key"; then
    # 已知键放错段：systemd 忽略，不判 poison；未知键
    # fail-closed。
    _tsm_guard_dropin_key_known_anywhere "$key" && return 0
    _TSM_GUARD_DROPIN_UNKNOWN=1
    _tsm_guard_poison_note "${_TSM_GUARD_DROPIN_FILE:-未知文件} [$section] $key=$value（未知键，fail-closed）"
    return 1
  fi
  case $section in
    Service|Socket|Mount|Swap)
      # Exec* 在全局/类型 drop-in 出现即危险，不合并
      # 洗白（socket/mount/swap 的 Exec 同理，第十九轮 1）
      case $key in
        Exec*)
          _TSM_GUARD_DROPIN_EXEC_SEEN=1
          _tsm_guard_poison_note "${_TSM_GUARD_DROPIN_FILE:-未知文件} [$section] $key=$value（全局/类型层 Exec 覆盖）" ;;
      esac
      ;;
  esac
  id=${section}_${key}
  id=${id//[^A-Za-z0-9_]/_}
  meta=$section:$key
  if [[ -n ${_TSM_GUARD_DROPIN_META[$id]+x} &&
        ${_TSM_GUARD_DROPIN_META[$id]} != "$meta" ]]; then
    _TSM_GUARD_DROPIN_UNKNOWN=1
    _tsm_guard_poison_note "${_TSM_GUARD_DROPIN_FILE:-未知文件} [$section] $key=$value（键名归一碰撞，fail-closed）"
    return 1
  fi
  _TSM_GUARD_DROPIN_META[$id]=$meta
  if [[ $key == CapabilityBoundingSet ]]; then
    # 保留赋值边界（第十五轮 H2）：空赋值/~/~去除的合并
    # 语义依赖边界，空格拼会丢；以 | 分隔段传入判定。
    if [[ -n ${_TSM_GUARD_DROPIN_VALUES[$id]+x} ]]; then
      _TSM_GUARD_DROPIN_VALUES[$id]+="|$value"
      _tsm_guard_dropin_src_note "$id" 1
    else
      _TSM_GUARD_DROPIN_VALUES[$id]=$value
      _tsm_guard_dropin_src_note "$id" 0
    fi
  elif [[ -z $value ]] &&
       _tsm_guard_dropin_empty_noop "$section" "$key"; then
    # 依赖类键/Sockets 空赋值 no-op（第十六轮中危 1）：
    # 不清空先前累积，先毒化后空值不洗白；无先前累积时
    # 也不建空条目（空依赖本身无毒化面）。
    :
  elif _tsm_guard_dropin_key_is_list "$section" "$key"; then
    if [[ -z $value ]]; then
      # 普通列表型键空值清空累积（第十四轮 5）
      _TSM_GUARD_DROPIN_VALUES[$id]=""
      _tsm_guard_dropin_src_note "$id" 0
    elif [[ -n ${_TSM_GUARD_DROPIN_VALUES[$id]:-} ]]; then
      _TSM_GUARD_DROPIN_VALUES[$id]+=" $value"
      _tsm_guard_dropin_src_note "$id" 1
    else
      _TSM_GUARD_DROPIN_VALUES[$id]=$value
      _tsm_guard_dropin_src_note "$id" 0
    fi
  else
    # 标量后值覆盖先值（含空值重置）
    _TSM_GUARD_DROPIN_VALUES[$id]=$value
    _tsm_guard_dropin_src_note "$id" 0
  fi
  return 0
}

# 解析一个 conf 文件并收集键值（不判定）；格式危险
# （段头变体/段外键/无等号/键名变体/未知键）返回 1。
# 含 NUL 字节直接返回 1（第二十轮中危 1）：bash read
# 吞 NUL 把两侧拼成一个 token（Wants=emergency.
# target<NUL>x 读成 emergency.targetx 判安全、
# MemoryMax=26843545<NUL>6 读成 256MiB、Capability-
# BoundingSet=CAP_NET_ADMI<NUL>N 读成含 CAP_NET_ADMIN），
# systemd 却在 NUL 处截断行（分别读成 emergency.
# target、约 25MiB、空集）。入口统一拦截，所有走
# collect 的层（类型/slice/target/manager/别名/
# -.mount/init.scope 精确层）同口径 fail-closed，
# 与通用触发解析器的 NUL 判定对齐。mask（/dev/null）
# 由调用方在 collect 前跳过，不读内容。
_tsm_guard_dropin_collect() { # conf 文件 [kind]
  local conf=$1 kind=${2:-type}
  _TSM_GUARD_DROPIN_FILE=$conf
  local line trimmed section="" key value first=1
  local logical="" have_logical=0
  [[ -f $conf && -r $conf ]] || return 1
  _tsm_guard_file_has_nul "$conf" && return 1
  while IFS= read -r line || [[ -n $line ]]; do
    if ((first)); then
      line=${line#$'\xef\xbb\xbf'}
      first=0
    fi
    line=${line%$'\r'}
    if ((have_logical)); then
      # 续行内容并入上一键的值再判定（第十四轮 1），
      # 不冒充新键/段头；续行再以反斜杠结尾则链式
      # 并入。注释块续行语义（第二十二轮 3）：续行后
      # 的注释块整体忽略，逻辑行与注释块之后拼接。
      trimmed=${line#"${line%%[![:space:]]*}"}
      trimmed=${trimmed//$'\xef\xbb\xbf'/}
      case $trimmed in
        '#'*) continue ;;
        ';'*) continue ;;
      esac
      if [[ $line == *\\ ]]; then
        logical+=" ${line%\\}"
        continue
      fi
      logical+=" $line"
      line=$logical
      logical=""
      have_logical=0
    else
      trimmed=${line#"${line%%[![:space:]]*}"}
      trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
      # 注释/空行不置续行标志（第十三轮 1）
      case $trimmed in
        ''|'#'*|';'*) continue ;;
      esac
      case $trimmed in
        '['*)
          case $trimmed in
            '[Unit]'|'[Service]'|'[Timer]'|'[Install]'|\
            '[Slice]'|'[Manager]'|'[Socket]'|'[Path]'|\
            '[Mount]'|'[Automount]'|'[Swap]'|'[Scope]')
              section=${trimmed#'['}
              section=${section%']'}
              continue ;;
            *)
              # 段头变体（尾随反斜杠/垃圾/内空格/未知段）危险
              return 1 ;;
          esac
          ;;
      esac
      # 键行行尾恰为反斜杠才续行，内容先攒逻辑行
      if [[ $line == *\\ ]]; then
        logical=${line%\\}
        have_logical=1
        continue
      fi
    fi
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    [[ $trimmed == *=* ]] || return 1
    [[ -n $section ]] || return 1
    key=${trimmed%%=*}
    key=${key#"${key%%[![:space:]]*}"}
    key=${key%"${key##*[![:space:]]}"}
    case $key in
      ''|*[[:space:]]*|*$'\xef\xbb\xbf'*) return 1 ;;
    esac
    value=${trimmed#*=}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    value=${value//$'\t'/ }
    _tsm_guard_dropin_collect_entry "$section" "$key" \
      "$value" "$kind" || return 1
  done <"$conf"
  if ((have_logical)); then
    # 文件以续行结尾：逻辑行即完整键行，照常判定
    trimmed=${logical#"${logical%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    [[ $trimmed == *=* && -n $section ]] || return 1
    key=${trimmed%%=*}
    key=${key#"${key%%[![:space:]]*}"}
    key=${key%"${key##*[![:space:]]}"}
    case $key in
      ''|*[[:space:]]*|*$'\xef\xbb\xbf'*) return 1 ;;
    esac
    value=${trimmed#*=}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    value=${value//$'\t'/ }
    _tsm_guard_dropin_collect_entry "$section" "$key" \
      "$value" "$kind" || return 1
  fi
  return 0
}

# 合并状态判定：返回 0=危险，1=安全。
_tsm_guard_dropin_evaluate() { # kind
  local kind=${1:-type} id meta section key value found=1
  # 多毒全报（第二十七轮低危）：未知键/Exec 已在 collect
  # 时 note，此处不短路，继续逐键收集其余危险值。
  ((_TSM_GUARD_DROPIN_UNKNOWN)) && found=0
  ((_TSM_GUARD_DROPIN_EXEC_SEEN)) && found=0
  if ((${#_TSM_GUARD_DROPIN_VALUES[@]} == 0)); then
    return $found
  fi
  for id in "${!_TSM_GUARD_DROPIN_VALUES[@]}"; do
    meta=${_TSM_GUARD_DROPIN_META[$id]}
    section=${meta%%:*}
    key=${meta#*:}
    value=${_TSM_GUARD_DROPIN_VALUES[$id]}
    if [[ -z $value ]]; then
      if ! _tsm_guard_dropin_empty_value_safe "$section" "$key"; then
        _tsm_guard_poison_note "${_TSM_GUARD_DROPIN_SRC[$id]:-${_TSM_GUARD_DROPIN_FILE:-未知文件}} [$section] $key=（空值重置不安全）"
        found=0
      fi
      continue
    fi
    if ! _tsm_guard_type_dropin_value_safe "$section" "$key" \
        "$value" "$kind"; then
      _tsm_guard_poison_note "${_TSM_GUARD_DROPIN_SRC[$id]:-${_TSM_GUARD_DROPIN_FILE:-未知文件}} [$section] $key=$value"
      found=0
    fi
  done
  return $found
}

# 单文件核对（兼容既有调用与测试）：信任检查 + 收集 + 判定。
# mask（指向 /dev/null）与空文件判安全（第十四轮 5）。
_tsm_guard_dropin_dangerous() { # conf 文件 [kind]
  local conf=$1 kind=${2:-type}
  _tsm_guard_dropin_reset
  if ! _tsm_guard_global_file_trusted "$conf"; then
    _tsm_guard_poison_note "$conf（属主/mode/符号链接不信任）"
    return 0
  fi
  ((_TSM_GUARD_GLOBAL_FILE_MASKED)) && return 1
  if ! _tsm_guard_dropin_collect "$conf"; then
    _tsm_guard_poison_note "$conf（格式异常或未知键，fail-closed）"
    return 0
  fi
  _tsm_guard_dropin_evaluate "$kind"
}

# 兼容旧名（测试与既有调用）：类型 drop-in 核对。
_tsm_guard_type_dropin_dangerous() { # conf 文件
  _tsm_guard_dropin_dangerous "$1" type
}

# drop-in 检查的目录全集：unit 搜索路径 + 规范目录（测试
# 覆写时规范目录不在表内也必须查）。
_tsm_guard_systemd_check_dirs() { # unit_dir
  local unit_dir=$1 dir seen=0
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    printf '%s\n' "$dir"
    [[ $dir == "$unit_dir" ]] && seen=1
  done <<<"$(_tsm_guard_systemd_unit_search_dirs)"
  ((seen)) || printf '%s\n' "$unit_dir"
}

# 解析后路径是否直接落在 systemd 搜索目录全集内
# （第十八轮 1）：只比 basename 会把搜索路径外同名
# 伪造文件（/opt/multi-user.target，内容可藏
# Requires=missing.service）判安全，default.target
# 指向与别名分类一律改解析路径口径——readlink -f
# 到尾后，所在目录须是搜索目录之一（目录本身先
# 规范化，/lib -> /usr/lib 的 merged-usr 形态与
# fixture 路径含符号链接组件都不误报）。检查目录
# 全集之外并认生产清单：生产模式两者相同，测试
# 模式 fixture 才能构造 /usr/lib/.../graphical.target
# 这类生产合法形态；搜索路径外路径两边都不认。
# 返回 0=在搜索目录内，1=不在。
_tsm_guard_resolved_in_search_dirs() { # 解析后路径 unit_dir
  local resolved=$1 unit_dir=$2 dir canon resolved_dir
  resolved_dir=${resolved%/*}
  [[ -n $resolved_dir ]] || resolved_dir=/
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    [[ $resolved_dir == "$dir" ]] && return 0
    canon=$(readlink -f -- "$dir" 2>/dev/null) || canon=$dir
    [[ $resolved_dir == "$canon" ]] && return 0
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")
$(_tsm_guard_systemd_prod_search_dirs)"
  return 1
}

# 依赖/Unit 值判定前 C 转义解码（第二十三轮中危
# 4）：Wants=emergency\.target、
# Unit=tsm-guard-rollback\.service 等形态 systemd
# 去转义后即冲突/本项目 unit，字面判定不命中假
# 绿。与 Exec/Environment 同口径解码；无反斜杠
# 原样返回（热路径不加开销）。
_tsm_guard_dep_value_decode() { # 值
  local value=$1 dq='"' sq="'"
  # 引号依赖统一（第二十四轮中低）：Wants="emergency.target"
  # 在 target 层此前不命中、通用触发路径剥引号命中，
  # 两路径口径不一。systemd 依赖名不认引号包裹为
  # 合法名，但 fail-closed 方向统一剥引号判定，
  # 与 Exec token 判定同口径，不放行引号形态。
  value=${value//$dq/}
  value=${value//$sq/}
  case $value in
    *\\*) ;;
    *) printf '%s' "$value"; return 0 ;;
  esac
  value=$(_tsm_guard_c_unescape "$value")
  # \. \- 一类转义 c_unescape 按未知转义保留反斜杠，
  # 依赖名判定须再剥掉 token 构成字符前的反斜杠
  # （emergency\.target 去转义即 emergency.target）。
  while [[ $value =~ \\([A-Za-z0-9_.-]) ]]; do
    value=${value//"\\${BASH_REMATCH[1]}"/${BASH_REMATCH[1]}}
  done
  printf '%s' "$value"
}

# unit 名是否本项目 unit 名（含 window transient 名）。
_tsm_guard_name_is_tsm_unit() { # unit 名
  local name
  name=$(_tsm_guard_dep_value_decode "$1")
  case $name in
    tsm-guard-rollback.service|tsm-guard-rollback.timer|\
    tsm-guard-rollback.socket|tsm-guard-rollback.path|\
    tsm-guard-rollback-window-*.service|\
    tsm-guard-rollback-window-*.timer)
      return 0 ;;
    *) return 1 ;;
  esac
}

# unit 名是否 window transient 名（回滚计时武装产物）。
_tsm_guard_name_is_window_unit() { # unit 名
  case $1 in
    tsm-guard-rollback-window-*.service|\
    tsm-guard-rollback-window-*.timer)
      return 0 ;;
    *) return 1 ;;
  esac
}

# 目录是否 systemd transient unit 目录：生产为
# /run/systemd/transient，systemd 把 transient unit
# 文件写在此处；后缀形态供测试 fixture 镜像生产
# 路径（.../run/systemd/transient）。搜索目录全集
# 内只有该目录命中后缀，不误认其他搜索目录。
_tsm_guard_dir_is_transient() { # 目录
  case $1 in
    /run/systemd/transient|*/systemd/transient)
      return 0 ;;
    *) return 1 ;;
  esac
}

# 自有 transient window unit 定向豁免（第二十一轮
# H1 + 第二十二轮 6 收紧）：lock 武装的 window
# timer/service 文件就落在搜索目录
# /run/systemd/transient 内，timer 本体
# Unit=window.service 与 service 本体 ExecStart 含
# _guard-bootcheck、条目名本身又是 window 名，通用
# 触发扫描无豁免时 confirm ensure 复检恒失败、
# pending bootcheck 重武装先判 poison 降级、到期
# 回滚后 uninstall 复检恒判残留、audit pending 恒
# 报红——自有武装产物毒化自己。豁免只认自有形态：
# transient 目录 + 武装命名正则
# tsm-guard-rollback-window-<ts>-<pid>[-retry]
# + 普通非符号链接文件 + nlink=1（硬链接别名不
# 豁免）+ 内容形状（timer 的 Unit 指向同名
# service 或缺省同名；service 的 ExecStart 为
# tvm-manager.sh（兼容 tsm-manager.sh）_guard-bootcheck 自有形态且无
# _guard-rollback Exec、无指向本项目的依赖/触发
# 键）。异名 window timer 指向规范 service、window
# service 执行 _guard-rollback、空后缀、symlink/
# 硬链接一律不豁免、照通用触发面判定。该目录内
# 规范名遮蔽（shadow/any 检查）、window 前缀
# drop-in 目录与 .conf、.requires/.wants/.upholds
# 依赖条目（systemd-run 不产生这几类落点）一律
# 照查不豁免；其他目录（/etc 等）的 window 名
# 文件仍计触发/残留。返回 0=豁免，1=不豁免。
_tsm_guard_name_is_own_window_unit() { # unit 名
  [[ $1 =~ ^tsm-guard-rollback-window-[0-9]+-[0-9]+(-retry)?\.(service|timer)$ ]]
}

# 自有 transient ExecStart 精确形状（第二十三轮中危
# 5 + 第二十四轮 M1）：只提及 manager/bootcheck 不
# 证明会跑，赋值只认名字不认值同样不证明——
# PATH=/tmp/evil:/usr/bin 裸 bash、TSM_STATE 指向
# 他处、TSM_TEST_MODE 任意值、/tmp/evil/env|bash、
# 任意路径同名 manager 此前照豁免。只认武装命令
# 本身：/usr/bin/env -i + 与当前配置逐项相等且
# 齐全的赋值集（PATH 钉死集/HOME=/root/TSM_* 与
# 当前全局值比对/TSM_TEST_MODE 仅测试模式且为 1）
# + bash（裸名经钉死 PATH 解析，或钉死目录内
# 绝对路径）+ $TSM_SCRIPTS_DIR 下 tvm/tsm-manager.sh
# + 末 token _guard-bootcheck 且其后无参数。无 env
# 形态（裸 bash 吃 unit 环境 PATH）不再豁免。
_tsm_guard_own_execstart_shape() { # 已解码展开的 ExecStart 值
  # 第二十五轮中危 1：systemd 写 transient unit 时 ExecStart
  # 序列化为 @/usr/bin/env "/usr/bin/env" "-i" "PATH=..." ...
  # （@ 前缀 + argv0 重复 + 逐 arg 双引号），与武装命令的
  # 裸形态不同。此前只认裸形态，真机武装产物豁免恒失败、
  # confirm 恒判 poison（误拒面高危）。解析器按 systemd
  # argv 语义分词（双引号/单引号包裹、反斜杠转义），剥 @
  # 前缀与重复 argv0 后，argv 与生成命令逐项比对，值钉死
  # 口径不放宽：任一 arg 值不符仍不豁免。
  local -a tokens=()
  local token name value i n expected
  local -A seen=()
  local raw=$1 len=${#1} ch cur="" in_q="" have=0
  for ((i = 0; i < len; i++)); do
    ch=${raw:i:1}
    if [[ -n $in_q ]]; then
      if [[ $ch == "$in_q" ]]; then
        in_q=""
      elif [[ $ch == '\' && $in_q == '"' ]] && ((i + 1 < len)); then
        i=$((i + 1)); cur+=${raw:i:1}
      else
        cur+=$ch
      fi
      have=1
      continue
    fi
    case $ch in
      '"'|"'") in_q=$ch; have=1 ;;
      '\')
        if ((i + 1 < len)); then i=$((i + 1)); cur+=${raw:i:1}; have=1; fi ;;
      ' '|$'\t')
        if ((have)); then tokens+=("$cur"); cur=""; have=0; fi ;;
      *) cur+=$ch; have=1 ;;
    esac
  done
  [[ -z $in_q ]] || return 1
  ((have)) && tokens+=("$cur")
  # @ 前缀（argv0 显式形态）与紧随的重复 argv0 剥除：
  # 仅当第二 token 与剥 @ 后的第一 token 逐字相等才剥，
  # 不把任意第二参数当 argv0 吞掉。
  if [[ ${tokens[0]:-} == @* ]]; then
    # @ 语义（第二十六轮中危 1）：第二 token 作 argv0
    # 不进 argv。无重复 argv0 时 -i 被吞作 argv0，env
    # 收不到 -i、环境不清空——此前剥 @ 后按裸形态判
    # 自有是假绿。@ 形态必须带逐字重复 argv0，否则拒。
    tokens[0]=${tokens[0]#@}
    if ((${#tokens[@]} >= 2)) && [[ ${tokens[1]} == "${tokens[0]}" ]]; then
      tokens=("${tokens[0]}" "${tokens[@]:2}")
    else
      return 1
    fi
  fi
  n=${#tokens[@]}
  ((n >= 6)) || return 1
  [[ ${tokens[n-1]} == _guard-bootcheck ]] || return 1
  case ${tokens[n-2]} in
    "$TSM_SCRIPTS_DIR/tvm-manager.sh"|\
    "$TSM_SCRIPTS_DIR/tsm-manager.sh") ;;
    *) return 1 ;;
  esac
  case ${tokens[n-3]} in
    bash|/usr/local/sbin/bash|/usr/local/bin/bash|\
    /usr/sbin/bash|/usr/bin/bash|/sbin/bash|/bin/bash) ;;
    *) return 1 ;;
  esac
  [[ ${tokens[0]} == /usr/bin/env ]] || return 1
  [[ ${tokens[1]} == -i ]] || return 1
  # 赋值集与生成器全集逐项相等（顺序不敏感、禁重复、
  # 禁缺项多项）：缺 TSM_STATE 时 bootcheck 看默认
  # 状态目录，与当前锁状态脱节，不算自有形态。
  local -a want=(
    "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    "HOME=/root"
    "TSM_STATE=$TSM_STATE"
    "TSM_CONF=$TSM_CONF"
    "TSM_LOG=$TSM_LOG"
    "TSM_LOCK=$TSM_LOCK"
    "TSM_GUARD_STATE=$TSM_GUARD_STATE"
    "TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT"
    "TSM_TRUST_FILE=$TSM_TRUST_FILE"
  )
  if tsm_test_mode; then
    want+=("TSM_TEST_MODE=1")
  fi
  ((n - 5 == ${#want[@]})) || return 1
  for ((i = 2; i < n - 3; i++)); do
    [[ ${tokens[i]} == *=* ]] || return 1
    name=${tokens[i]%%=*}
    [[ -z ${seen[$name]+x} ]] || return 1
    seen[$name]=1
    local found=0
    for expected in "${want[@]}"; do
      [[ ${tokens[i]} == "$expected" ]] && found=1
    done
    ((found)) || return 1
  done
  return 0
}

_tsm_guard_own_transient_window() { # 目录 unit 名 文件
  # 清上一个文件的 User/Group 上下文（第二十六轮低危）：
  # 本函数 User 白名单只有 ''|root|0，%u 应展开 root。
  _TSM_GUARD_CTX_USER=""
  _TSM_GUARD_CTX_GROUP=""
  local dir=$1 base=$2 file=${3:-$1/$2}
  local line trimmed section="" logical="" have_logical=0
  local key value token expanded nlink
  local exec_start_seen=0 on_active_seen=0 ms
  _tsm_guard_dir_is_transient "$dir" || return 1
  _tsm_guard_name_is_own_window_unit "$base" || return 1
  [[ -f $file && ! -L $file && -r $file ]] || return 1
  nlink=$(stat -c '%h' -- "$file" 2>/dev/null) || return 1
  [[ $nlink == 1 ]] || return 1
  _tsm_guard_file_has_nul "$file" && return 1
  while IFS= read -r line || [[ -n $line ]]; do
    line=${line//$'\xef\xbb\xbf'/}
    line=${line%$'\r'}
    if ((have_logical)); then
      # 注释块续行语义（第二十二轮 3）：续行后的注释
      # 块整体忽略，逻辑行与注释块之后的内容拼接。
      trimmed=${line#"${line%%[![:space:]]*}"}
      case $trimmed in
        '#'*) continue ;;
        ';'*) continue ;;
      esac
      if [[ $line == *\\ ]]; then
        logical+=" ${line%\\}"
        continue
      fi
      logical+=" $line"
      line=$logical logical="" have_logical=0
    else
      trimmed=${line#"${line%%[![:space:]]*}"}
      case $trimmed in
        ''|'#'*|';'*) continue ;;
      esac
      if [[ $line == *\\ ]]; then
        logical=${line%\\} have_logical=1
        continue
      fi
    fi
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    case $trimmed in
      '['*']')
        section=${trimmed#'['}
        section=${section%']'}
        continue ;;
    esac
    if [[ $trimmed =~ ^([A-Za-z]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key=${BASH_REMATCH[1]}
      value=${BASH_REMATCH[2]}
    else
      continue
    fi
    case $section:$key in
      Timer:Unit)
        [[ $base == *.timer ]] || return 1
        expanded=$(_tsm_guard_specifier_expand \
          "$value" "$base" "unitbody:$base")
        for token in $expanded; do
          token=${token#\"} token=${token%\"}
          token=${token#\'} token=${token%\'}
          token=$(_tsm_guard_dep_value_decode "$token")
          [[ $token == "${base%.timer}.service" ]] ||
            return 1
        done
        ;;
      Socket:Unit|Socket:Service|Path:Unit)
        expanded=$(_tsm_guard_specifier_expand \
          "$value" "$base" "unitbody:$base")
        for token in $expanded; do
          token=${token#\"} token=${token%\"}
          token=${token#\'} token=${token%\'}
          _tsm_guard_name_is_tsm_unit "$token" &&
            return 1
        done
        ;;
      Unit:Wants|Unit:Requires|Unit:Requisite|\
      Unit:BindsTo|Unit:Upholds|Unit:PartOf|\
      Unit:ConsistsOf|Unit:OnFailure|Unit:OnSuccess)
        # 武装形态无任何依赖键；任一非空依赖
        # （含指向冲突 unit）都不豁免。
        [[ -z ${value//[[:space:]]/} ]] || return 1
        ;;
      Service:Exec*|Socket:Exec*|Mount:Exec*|Swap:Exec*)
        expanded=$(_tsm_guard_c_unescape "$value")
        expanded=$(_tsm_guard_specifier_expand \
          "$expanded" "$base" "unitbody:$base")
        # 任一 Exec 含 _guard-rollback 即非自有形态
        if [[ $expanded =~ (^|[^A-Za-z0-9_.-])_guard-rollback([^A-Za-z0-9_.-]|$) ]]; then
          return 1
        fi
        # ExecStart 之外任一 Exec*（ExecStartPre=
        # /bin/false 等）都不是武装形态，不豁免
        # （第二十三轮中危 5）。
        [[ $section:$key == Service:ExecStart ]] ||
          return 1
        [[ $base == *.service ]] || return 1
        # 空 ExecStart= 是 systemd 序列化 transient 时的
        # 重置行（第二十五轮中危 1）：清空先前列表本身
        # 不执行任何东西，后随的精确形态行才算数；只有
        # 空行时 exec_start_seen 仍为 0、末尾判定拒绝。
        if [[ -z ${value//[[:space:]]/} ]]; then
          # 空行只许在自有行之前（序列化重置形态）；
          # 精确行之后空 ExecStart= 清空命令列表，
          # unit 无命令可跑，不豁免（第二十六轮中危 1）。
          ((exec_start_seen == 0)) || return 1
          continue
        fi
        ((exec_start_seen == 0)) || return 1
        _tsm_guard_own_execstart_shape "$expanded" ||
          return 1
        exec_start_seen=1
        ;;
      Unit:Description|Unit:Documentation|\
      Unit:CollectMode)
        ;;
      Unit:StartLimitIntervalSec)
        [[ $value == 0 ]] || return 1
        ;;
      Service:Type)
        case $value in exec|oneshot|simple) ;; *) return 1 ;; esac
        ;;
      Service:TimeoutStartSec)
        # 序列化等价形态（300/300s/5min/5 minutes）同认
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        [[ $ms == 300000 ]] || return 1
        ;;
      Service:Restart)
        [[ $value == on-failure ]] || return 1
        ;;
      Service:RestartSec)
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        case $ms in 30000|60000) ;; *) return 1 ;; esac
        ;;
      Service:RestartSteps)
        [[ $value == 6 ]] || return 1
        ;;
      Service:RestartMaxDelaySec)
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        [[ $ms == 3600000 ]] || return 1
        ;;
      Service:RestartPreventExitStatus)
        [[ $value == 2 ]] || return 1
        ;;
      Service:User|Service:Group)
        case $value in ''|root|0) ;; *) return 1 ;; esac
        ;;
      Service:RemainAfterExit)
        case $value in yes|true|on|1|no|false|off|0) ;;
          *) return 1 ;; esac
        ;;
      Timer:OnActiveSec)
        # 第二十四轮 M1：无 On* 键的 timer 永不触发、
        # OnActiveSec=999d 等于永不回滚，此前照豁免。
        # 须恰出现一次且有界（确认窗口上限 86400s）。
        [[ $base == *.timer ]] || return 1
        ((on_active_seen == 0)) || return 1
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        ((ms >= 1000 && ms <= 86400000)) || return 1
        on_active_seen=1
        ;;
      Timer:AccuracySec)
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        [[ $ms == 1000 ]] || return 1
        ;;
      Timer:RandomizedDelaySec)
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        [[ $ms == 0 ]] || return 1
        ;;
      Timer:RemainAfterElapse|Timer:WakeSystem)
        case $value in no|false|off|0) ;; *) return 1 ;; esac
        ;;
      Unit:SourcePath)
        # 信息性路径，systemd 序列化 transient 时可能写；
        # 不改变触发/执行语义。
        [[ $value == /* ]] || return 1
        ;;
      Unit:DefaultDependencies)
        # 只认开启（默认）：关闭会改排序/依赖语义，不豁免。
        case $value in yes|true|on|1) ;; *) return 1 ;; esac
        ;;
      Unit:RefuseManualStart|Unit:RefuseManualStop)
        # 只挡手动 start/stop，不挡 timer 触发与开机拉起。
        case $value in yes|true|on|1|no|false|off|0) ;; *) return 1 ;; esac
        ;;
      Service:Slice)
        # 只认默认 slice：自定义 slice 的资源上限未经核对。
        case $value in system.slice|-.slice) ;; *) return 1 ;; esac
        ;;
      Service:WorkingDirectory)
        # manager 不依赖 cwd（路径全绝对）；只认 / 与 /root，
        # 其他目录可能不存在致 unit 起不来。
        case $value in /|/root) ;; *) return 1 ;; esac
        ;;
      Service:Environment)
        # env -i 已剥离继承环境；此处仍逐项钉死：只许与
        # 生成全集逐字相等的赋值（PATH/HOME/TSM_*），
        # LD_*/BASH_ENV 等加载器/注入变量一律不豁免。
        local _env_ok=1 _tok
        for _tok in $value; do
          _tok=${_tok#\"}; _tok=${_tok%\"}
          case $_tok in
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"|\
            "HOME=/root"|"TSM_STATE=$TSM_STATE"|"TSM_CONF=$TSM_CONF"|\
            "TSM_LOG=$TSM_LOG"|"TSM_LOCK=$TSM_LOCK"|\
            "TSM_GUARD_STATE=$TSM_GUARD_STATE"|\
            "TSM_FW_SNAPSHOT=$TSM_FW_SNAPSHOT"|\
            "TSM_TRUST_FILE=$TSM_TRUST_FILE") ;;
            *) _env_ok=0 ;;
          esac
        done
        ((_env_ok)) || return 1
        ;;
      Service:Nice)
        # 正 Nice 降优先级可在竞争时拖慢回滚判定；只认 <=0。
        [[ $value =~ ^-?[0-9]+$ ]] && ((10#${value#-} <= 20)) &&
          [[ $value != [1-9]* ]] || return 1
        ;;
      Service:CPUWeight|Service:IOWeight)
        # 权重低于默认 100 可在竞争时饿死 bootcheck。
        [[ $value =~ ^[0-9]+$ ]] && ((10#$value >= 100)) || return 1
        ;;
      Service:StandardOutput|Service:StandardError)
        # 只认不阻塞去向：journal/null/inherit；file:/tty/
        # socket 形态可阻塞或失败。
        case $value in journal|null|inherit|journal+console) ;; *) return 1 ;; esac
        ;;
      Service:SyslogIdentifier|Service:LogLevelMax)
        [[ $value =~ ^[A-Za-z0-9_.-]+$ ]] || return 1
        ;;
      Service:KillMode)
        # none 会留子进程脱离监管；只认整组/主进程终止语义。
        case $value in control-group|process|mixed) ;; *) return 1 ;; esac
        ;;
      Service:TimeoutStopSec)
        ms=$(_tsm_guard_duration_ms "$value") || return 1
        ((ms >= 10000)) || return 1
        ;;
      Install:WantedBy)
        # 文件内容本身不建 enable 链接；只认与 unit 类型
        # 对应的默认 target，其余不豁免。
        if [[ $base == *.timer ]]; then
          [[ $value == timers.target ]] || return 1
        else
          [[ $value == multi-user.target ]] || return 1
        fi
        ;;
      *)
        # 形状表外一律不豁免（第二十三轮中危 5）：
        # Condition*/Assert* 使 unit 永不运行、
        # User=nobody 无权限、timer 延迟键
        # （OnBootSec/OnCalendar 等）、Environment
        # 注入、沙箱/命名空间键等只证明提及不证明
        # 会跑。真 transient 多出表外键时豁免失败
        # 走 poison 降级（fail-closed），不假绿。
        return 1
        ;;
    esac
  done < <(cat -- "$file" 2>/dev/null; printf '\n')
  if [[ $base == *.service ]]; then
    ((exec_start_seen)) || return 1
  else
    ((on_active_seen)) || return 1
  fi
  return 0
}

# 路径是否本项目 unit（第十八轮 2a + 第十九轮 3）：
# 条目自身 basename 先判——systemd 按条目名建依赖，
# evil.target.wants/tsm-guard-rollback.service ->
# ../foo.service 拉起的仍是名为 tsm-guard-rollback
# 的依赖（悬空/成环同理，条目留存即残留），只看
# readlink -f 到尾的 basename 会放行、uninstall
# 假成功。再叠加链跟随：别名链 foo.service ->
# /opt/bar.service -> tsm-guard-rollback.service
# 只看一跳 basename 会漏检，须 readlink -f 到尾
# 再判定；链悬空/成环解析失败时退回一跳目标名，
# 不放行可判定形态。返回 0=指向本项目，1=不指向。
_tsm_guard_path_refs_tsm_name() { # 路径
  local path=$1 resolved
  _tsm_guard_name_is_tsm_unit "${path##*/}" && return 0
  resolved=$(readlink -f -- "$path" 2>/dev/null) ||
    resolved=""
  if [[ -z $resolved ]]; then
    if [[ -L $path ]]; then
      resolved=$(readlink -- "$path" 2>/dev/null) ||
        resolved=$path
    else
      resolved=$path
    fi
  fi
  _tsm_guard_name_is_tsm_unit "${resolved##*/}"
}

# 文件是否含 NUL 字节（第十九轮 5 + 第二十轮中危
# 1/低危）：bash read 会吞掉 NUL 并把两侧拼成一个
# token（Unit=tsm-...service\0junk 读成
# ...servicejunk 不命中），systemd 却按 NUL 前内容
# 正常解析。read -d '' 以 NUL 为分隔符：读到 NUL
# 返回 0、读到 EOF 返回 1，纯内置判定不 fork
# tr/cmp（通用触发扫描逐文件调用，生产量级省数千
# 进程）。unit/conf 文件量级小，整文件读入变量可
# 接受。调用方须先确认文件可读。返回 0=含 NUL。
_tsm_guard_file_has_nul() { # 文件
  local _tsm_nul_probe=""
  IFS= read -r -d '' _tsm_nul_probe <"$1"
}

# C 风格转义解码（第二十一轮中危 1a）：systemd
# Exec 类与 Environment 值支持 C 转义，解码后 argv
# 即 _guard-bootcheck 的形态（_guard\x2dbootcheck、
# \u002d、\055、\x5fguard-bootcheck）字面扫描不
# 命中，判定前先解码。只精确还原 token 构成字符
# （字母/数字/下划线/连字符/点），其余解码结果
# （控制符/斜杠/等号/非 ASCII 等）统一归一为空格
# 分隔符——独立 token 判定只区分构成字符与边界，
# 归一不改变结论。未知转义保留反斜杠（边界字符，
# 保守判定）；\a\b\f\n\r\t\v 同归一为空格。
_tsm_guard_c_unescape() { # 值
  local value=$1 out="" i ch next hex oct code want j
  local len=${#value} digits=0123456789
  local lower=abcdefghijklmnopqrstuvwxyz
  local upper=ABCDEFGHIJKLMNOPQRSTUVWXYZ
  case $value in
    *\\*) ;;
    *) printf '%s' "$value"; return 0 ;;
  esac
  for ((i = 0; i < len; i++)); do
    ch=${value:i:1}
    if [[ $ch != '\' ]] || ((i + 1 >= len)); then
      out+=$ch
      continue
    fi
    next=${value:i+1:1}
    case $next in
      a|b|f|n|r|t|v)
        out+=' '
        i=$((i + 1))
        ;;
      '\'|'"'|"'")
        out+=$next
        i=$((i + 1))
        ;;
      x|u|U)
        want=2
        [[ $next == u ]] && want=4
        [[ $next == U ]] && want=8
        hex=${value:i+2:want}
        if ((${#hex} == want)) &&
           [[ $hex =~ ^[0-9A-Fa-f]+$ ]]; then
          code=$((16#$hex))
          i=$((i + 1 + want))
        else
          out+=$ch
          continue
        fi
        if ((code >= 48 && code <= 57)); then
          out+=${digits:$((code - 48)):1}
        elif ((code >= 97 && code <= 122)); then
          out+=${lower:$((code - 97)):1}
        elif ((code >= 65 && code <= 90)); then
          out+=${upper:$((code - 65)):1}
        elif ((code == 95)); then
          out+='_'
        elif ((code == 45)); then
          out+='-'
        elif ((code == 46)); then
          out+='.'
        else
          out+=' '
        fi
        ;;
      [0-7])
        oct=$next
        for ((j = 1; j < 3 && i + 1 + j < len; j++)); do
          case ${value:i+1+j:1} in
            [0-7]) oct+=${value:i+1+j:1} ;;
            *) break ;;
          esac
        done
        code=$((8#$oct))
        i=$((i + ${#oct}))
        if ((code >= 48 && code <= 57)); then
          out+=${digits:$((code - 48)):1}
        elif ((code >= 97 && code <= 122)); then
          out+=${lower:$((code - 97)):1}
        elif ((code >= 65 && code <= 90)); then
          out+=${upper:$((code - 65)):1}
        elif ((code == 95)); then
          out+='_'
        elif ((code == 45)); then
          out+='-'
        elif ((code == 46)); then
          out+='.'
        else
          out+=' '
        fi
        ;;
      *)
        out+=$ch
        ;;
    esac
  done
  printf '%s' "$out"
}

# systemd specifier 展开建模（第二十二轮 1）：
# %p/%P 前缀、%i/%I 实例、%n/%N 全名、%f 文件名、
# %j/%J 前缀末段按 unit 名上下文展开判定——克隆
# unit 改名 _guard-bootcheck.service 后
# ExecStart=/opt/evil.sh %p、foo@_guard-bootcheck
# .service 的 %i、Environment=CMD=%p、
# Wants=%p.service、Unit=%p.service、
# EnvironmentFile=/path/%p.env 展开即触发形态，
# 字面扫描全假绿。上下文分类：具体 unit 名精确
# 展开（普通 unit 的 %p 展开为自身名不误报）；
# 模板名（foo@.service）前缀精确、实例未知取
# 中性值（vendor 模板 getty@.service 的 %I 是
# 普通形态，实例物化为具体 unit 名时另行判定，
# 不因模板本体误报）；前缀 drop-in 名
# （foo-.service）与类型层/manager（unit 未知）
# 无法确定展开值，保守取候选组合形态
# （_guard-bootcheck 与 tsm-guard-rollback 并列，
# 依赖键拼 .service 后缀时后者命中、Exec/变量
# 形态前者命中）。%% 为字面百分号不展开；其余
# specifier（%h/%t/%H 等路径/主机类）取中性
# 构成字符，不制造 token 边界。作用域参数仅作
# 上下文说明，分类以 unit 名形态为准。
_tsm_guard_specifier_expand() { # 值 unit 名 作用域
  local value=$1 unit=${2:-} out="" i ch next repl
  local len=${#value} base ext prefix instance class
  local LC_ALL=C
  case $value in
    *%*) ;;
    *) printf '%s' "$value"; return 0 ;;
  esac
  if [[ -z $unit ]]; then
    class=ambiguous prefix="" instance="" ext=service
  else
    base=${unit%.*}
    ext=${unit##*.}
    case $base in
      *@*)
        prefix=${base%%@*}
        instance=${base#*@}
        if [[ -z $instance ]]; then
          class=template
        else
          class=concrete
        fi
        ;;
      *-)
        prefix=$base instance="" class=prefix
        ;;
      *)
        prefix=$base instance="" class=concrete
        ;;
    esac
  fi
  for ((i = 0; i < len; i++)); do
    ch=${value:i:1}
    if [[ $ch != '%' ]] || ((i + 1 >= len)); then
      out+=$ch
      continue
    fi
    next=${value:i+1:1}
    case $next in
      '%')
        out+=$'\x03'
        i=$((i + 1))
        continue
        ;;
      [A-Za-z]) ;;
      *)
        out+=$ch
        continue
        ;;
    esac
    i=$((i + 1))
    repl=x
    case $class:$next in
      concrete:n) repl=$unit ;;
      concrete:N) repl=$(_tsm_guard_c_unescape "$unit") ;;
      concrete:p) repl=$prefix ;;
      concrete:P) repl=$(_tsm_guard_c_unescape "$prefix") ;;
      concrete:i) repl=$instance ;;
      concrete:I) repl=$(_tsm_guard_c_unescape "$instance") ;;
      concrete:f)
        if [[ -n $instance ]]; then
          repl=/$(_tsm_guard_c_unescape "$instance")
        else
          repl=/$(_tsm_guard_c_unescape "$prefix")
        fi
        ;;
      concrete:j|template:j|prefix:j)
        repl=${prefix##*-}
        [[ -n $repl ]] || repl=x
        ;;
      concrete:J|template:J|prefix:J)
        repl=$(_tsm_guard_c_unescape "${prefix##*-}")
        [[ -n $repl ]] || repl=x
        ;;
      template:p) repl=$prefix ;;
      template:P) repl=$(_tsm_guard_c_unescape "$prefix") ;;
      template:n) repl=$prefix@x.$ext ;;
      template:N) repl=$prefix@x.$ext ;;
      template:i|template:I) repl=x ;;
      template:f) repl=/x ;;
      prefix:p|prefix:P|prefix:i|prefix:I)
        # 前缀形态展开值含未知尾段：前缀是候选名
        # 前缀（_guard- / tsm-guard- 等）或实例完全
        # 未知时保守取候选组合；evil- 一类前缀展开
        # 不可能等于候选名，取中性尾段不误报。
        case $next in
          i|I)
            repl='_guard-bootcheck tsm-guard-rollback'
            ;;
          *)
            if [[ _guard-bootcheck == "$prefix"* ]] ||
               [[ tsm-guard-rollback == "$prefix"* ]]; then
              repl='_guard-bootcheck tsm-guard-rollback'
            else
              repl=${prefix}x
            fi
            ;;
        esac
        ;;
      prefix:n|prefix:N)
        if [[ _guard-bootcheck == "$prefix"* ]] ||
           [[ tsm-guard-rollback == "$prefix"* ]]; then
          repl='_guard-bootcheck.service tsm-guard-rollback.service'
        else
          repl=${prefix}x.$ext
        fi
        ;;
      prefix:f)
        if [[ _guard-bootcheck == "$prefix"* ]]; then
          repl=/_guard-bootcheck
        else
          repl=/${prefix}x
        fi
        ;;
      ambiguous:p|ambiguous:P|ambiguous:i|ambiguous:I)
        repl='_guard-bootcheck tsm-guard-rollback'
        ;;
      ambiguous:n|ambiguous:N)
        repl='_guard-bootcheck.service tsm-guard-rollback.service'
        ;;
      ambiguous:f) repl=/_guard-bootcheck ;;
      ambiguous:j|ambiguous:J) repl=x ;;
      *:u)
        # %u/%g/%h 语义修正（第二十八轮中低）：
        # systemd specifier 的 %u/%g/%h 是运行
        # manager 的用户/组/家目录，system manager
        # 恒为 root，与 service 的 User=/Group=
        # 无关。此前按合并 User 展开把普通 unit
        # 的 %u 误报克隆毒化。service 身份只影响
        # $USER/$HOME 环境变量（另行合成判定）。
        repl=root
        ;;
      *:g)
        repl=root
        ;;
      *:q)
        # pretty hostname 可任意设置（hostnamectl set-hostname
        # --pretty），仍保留候选组合（第二十四轮 M3）。
        repl='_guard-bootcheck tsm-guard-rollback'
        ;;
      *:H|*:l|*:s)
        # %H/%l 主机名由 DNS/内核主机名决定、%s 为用户
        # shell 路径（root 为 /bin/bash 类），均不可能
        # 等于候选 token，取中性值消普通 unit 误报
        # （第二十五轮中危 2）。
        repl=x
        ;;
      concrete:d)
        # %d credentials 目录含完整 unit 名
        # （/run/credentials/<unit>，第二十四轮 M3）
        repl=/run/credentials/$unit
        ;;
      template:d)
        repl=/run/credentials/$prefix@x.$ext
        ;;
      prefix:d|ambiguous:d)
        repl='/run/credentials/_guard-bootcheck.service /run/credentials/tsm-guard-rollback.service'
        ;;
      *:h)
        repl=/root
        ;;
      *) repl=x ;;
    esac
    out+=$repl
  done
  out=${out//$'\x03'/%}
  printf '%s' "$out"
}

# Exec* 值是否含 guard 子命令独立 token（第二十轮
# 中危 3 + 第二十一轮中危 1a/1b）：克隆别名只改
# 脚本名（/opt/evil.sh、/usr/local/bin/tvm、$TSM
# 变量形态）时子命令 token 仍在，含之即判触发，
# 不再要求 tsm-manager.sh 与 token 同时出现；
# _guard-rollback 子命令经 manager 分发到 rollback
# worker、等价触发，与 _guard-bootcheck 同列。
# 判定前 C 转义解码并剥除引号（引号包裹与
# "_guard"-bootcheck 拼接形态解码/去引号后即独立
# token，与 systemd argv 一致）。token 边界：两侧
# 不得是字母/数字/下划线/连字符/点——
# _guard-bootcheckx、x_guard-bootcheck、
# _guard-bootcheck-helper 等子串形态不误报；空白/
# 等号/斜杠等分隔符两侧（--flag=_guard-bootcheck、
# /opt/_guard-bootcheck 可执行名）都算独立 token。
# 行内 # 不是 systemd 注释（整行注释已在解析器
# 跳过），Exec 值内 # 后的 token 按现有口径照判。
# 返回 0=含 token。
_tsm_guard_exec_refs_bootcheck() { # Exec* 值
  local value dq='"' sq="'"
  value=$(_tsm_guard_c_unescape "$1")
  value=${value//$dq/}
  value=${value//$sq/}
  [[ $value =~ (^|[^A-Za-z0-9_.-])_guard-(bootcheck|rollback)([^A-Za-z0-9_.-]|$) ]] &&
    return 0
  # %n/%N 全名展开形态（第二十二轮 1）：
  # _guard-bootcheck.service 一类 token+unit 后缀
  # 同判触发（fail-closed，克隆 unit 名即子命令名
  # 时全名展开与 %p 展开同源）。
  [[ $value =~ (^|[^A-Za-z0-9_.-])_guard-(bootcheck|rollback)\.(service|timer|socket|path|mount|swap|target|slice|scope|device|automount)([^A-Za-z0-9_.-]|$) ]]
}

# Environment 赋值注册表（第二十一轮中危 1c +
# 第二十二轮 1/4/5）：Exec 变量形态
# （Environment=CMD=_guard-bootcheck +
# ExecStart=/opt/evil.sh $CMD）字面 token 不在
# Exec 行内，须解析赋值并替换判定。赋值按作用域
# 与来源注册：作用域 manager（system.conf
# DefaultEnvironment/ManagerEnvironment）、
# type:<kind>（service.d 等类型层 drop-in）、
# unitdropin:<unit>（精确/前缀/模板 drop-in）、
# unitbody:<unit>（unit 本体）；来源 env
# （Environment=）与 file（EnvironmentFile=）。
# 候选优先级按 systemd 来源顺序（第二十二轮 5）：
# EnvironmentFile 覆盖 Environment（与指令先后
# 无关），同来源内 drop-in 层 > 本体层 > manager；
# 即 file:drop-in > file:本体 > env:drop-in >
# env:本体 > env:manager。高层有赋值即遮蔽低层
# （本体危险文件值不被类型层安全 Environment 值
# 遮蔽；类型层安全文件值遮蔽本体危险
# Environment 值）。层内赢家不逐项建模（文件名
# 序/指令序），候选全集保守判定——同层多值任一
# 危险即判触发，可能比真实赢家更严，属
# fail-closed 取向。同文件赋值在解析时注册、Exec
# 判定延至文件解析完（赋值行在 Exec 行之后同样
# 生效）；跨文件赋值由 named 扫描前的预收集
# （_tsm_guard_env_precollect）全集注册，不依赖
# 扫描顺序。注册表在每次 named 扫描前重置，不
# 跨扫描残留误报。值带标记前缀：L=已展开/字面
# （本体/精确 drop-in 的 Environment 值已按该
# unit 名 specifier 展开；EnvironmentFile 内容
# 不做 specifier 展开，字面），R=待展开（类型层/
# manager 的 Environment 值 specifier 按被作用
# unit 展开，Exec 判定上下文确定时再展开，避免
# 类型层 CMD=%p 对普通 unit 误报）。
_TSM_GUARD_EXEC_CTX_UNIT=""
_TSM_GUARD_EXEC_CTX_KIND=""
_TSM_GUARD_EXEC_CTX_SCOPE=""
_TSM_GUARD_CTX_USER=""
_TSM_GUARD_CTX_GROUP=""
_TSM_GUARD_EXEC_EXPAND_BUDGET=0

_TSM_GUARD_ENV_REGISTRY_OVERFLOW=0
_tsm_guard_env_registry_reset() {
  unset _TSM_GUARD_ENV_REGISTRY
  declare -gA _TSM_GUARD_ENV_REGISTRY=()
  unset _TSM_GUARD_IDENTITY_REGISTRY
  declare -gA _TSM_GUARD_IDENTITY_REGISTRY=()
  unset _TSM_GUARD_ALIAS_UNITS
  declare -gA _TSM_GUARD_ALIAS_UNITS=()
  _TSM_GUARD_ALIAS_COUNT=0
  _TSM_GUARD_ENV_REGISTRY_OVERFLOW=0
}

# 身份注册表（第二十七轮中危 1）：%u/%g/%h 与
# $USER/$HOME 的展开值由合并后 unit 的 User=/Group=
# 决定，本体 Exec 用 %u、drop-in 里 User=_guard-
# bootcheck（或反之、类型层/前缀/模板层同理）时
# 单文件上下文展开为 root 漏检克隆。User/Group 按
# 作用域（unitbody/unitdropin/type）注册，判定前
# 按合并语义收集候选集（层内赢家不逐项建模，与
# Environment 候选同口径 fail-closed）再展开。
# alias 身份合并（第二十八轮中低）：unit 别名
# （symlink alias.service -> evil.service 或
# [Install] Alias=）与规范名是同一 unit，drop-in
# 可写在别名名下、本体 Exec 在规范名下（或反之），
# 身份/环境候选须按别名相关集合并，不按字面
# unit 名切分漏检。映射由预收集扫描建立。
_tsm_guard_alias_link() { # unitA unitB
  local a=$1 b=$2
  [[ -n $a && -n $b && $a != "$b" ]] || return 0
  declare -p _TSM_GUARD_ALIAS_UNITS >/dev/null 2>&1 ||
    _tsm_guard_env_registry_reset
  _TSM_GUARD_ALIAS_COUNT=1
  case " ${_TSM_GUARD_ALIAS_UNITS[$a]:-} " in
    *" $b "*) ;;
    *) _TSM_GUARD_ALIAS_UNITS[$a]+="${_TSM_GUARD_ALIAS_UNITS[$a]:+ }$b" ;;
  esac
  case " ${_TSM_GUARD_ALIAS_UNITS[$b]:-} " in
    *" $a "*) ;;
    *) _TSM_GUARD_ALIAS_UNITS[$b]+="${_TSM_GUARD_ALIAS_UNITS[$b]:+ }$a" ;;
  esac
}
_tsm_guard_related_units() { # unit：输出自身+别名（空格分隔）
  local unit=$1 out=$1 rel
  # 快路径：无别名时不展开（扫描热路径，性能）
  if [[ ${_TSM_GUARD_ALIAS_COUNT:-0} == 0 ]]; then
    printf '%s' "$out"; return 0
  fi
  for rel in ${_TSM_GUARD_ALIAS_UNITS[$unit]:-}; do
    case " $out " in
      *" $rel "*) ;;
      *) out+=" $rel" ;;
    esac
  done
  printf '%s' "$out"
}

_tsm_guard_identity_register() { # 作用域 User|Group 值 文件
  # 按文件记账：同文件重解析（内容已改）覆盖旧值，
  # 不让已删除的克隆身份在注册表残留误报；同文件
  # 多行 User= 以最后一行为准（systemd 标量语义）。
  local key=$1$'\x1f'$2$'\x1f'${4:-} value=$3
  [[ -n $value ]] || return 0
  declare -p _TSM_GUARD_IDENTITY_REGISTRY >/dev/null 2>&1 ||
    _tsm_guard_env_registry_reset
  if [[ -z ${_TSM_GUARD_IDENTITY_REGISTRY[$key]+x} ]] &&
     ((${#_TSM_GUARD_IDENTITY_REGISTRY[@]} >= 16384)); then
    _TSM_GUARD_ENV_REGISTRY_OVERFLOW=1
    return 0
  fi
  _TSM_GUARD_IDENTITY_REGISTRY[$key]=$value
}

# 合并身份候选：unit/kind/scope 上下文下全部层
# （类型层、精确/前缀/模板 drop-in、本体/模板本体）
# 的 User 或 Group 值，空格分隔输出；无赋值输出空。
# unit 为空/前缀/模板形态（类型层 Exec 作用于全部
# unit）时枚举注册表中匹配的 unit 作用域，与
# Environment 候选同口径。
_tsm_guard_identity_candidates() { # unit kind scope User|Group
  local unit=$1 kind=$2 scope=$3 key_name=$4
  local -a scopes=()
  local prefix_base template="" ext="" key scoped_unit
  declare -p _TSM_GUARD_IDENTITY_REGISTRY >/dev/null 2>&1 ||
    return 0
  case $kind in
    service|socket|mount|swap)
      scopes+=("type:$kind")
      ext=$kind
      ;;
    *)
      scopes+=(type:service type:socket type:mount type:swap)
      ;;
  esac
  case $scope in
    type:*|unitdropin:*|unitbody:*) scopes+=("$scope") ;;
  esac
  if [[ -n $unit ]]; then
    local rel_unit
    for rel_unit in $(_tsm_guard_related_units "$unit"); do
      scopes+=("unitdropin:$rel_unit" "unitbody:$rel_unit")
      while IFS= read -r prefix_base; do
        [[ -n $prefix_base ]] &&
          scopes+=("unitdropin:$prefix_base")
      done <<<"$(_tsm_guard_unit_prefix_bases "$rel_unit")"
      case $rel_unit in
        *@*.*)
          template=${rel_unit%%@*}@.${rel_unit##*.}
          scopes+=("unitdropin:$template" "unitbody:$template")
          ;;
      esac
    done
    ext=${unit##*.}
  fi
  case $unit in
    ''|*-.service|*-.socket|*-.mount|*-.swap|\
    *@.service|*@.socket|*@.mount|*@.swap)
      for key in "${!_TSM_GUARD_IDENTITY_REGISTRY[@]}"; do
        key=${key%%$'\x1f'*}
        case $key in
          unitdropin:*|unitbody:*) ;;
          *) continue ;;
        esac
        scoped_unit=${key#*:}
        if [[ -n $ext && ${scoped_unit##*.} != "$ext" ]]; then
          continue
        fi
        case $unit in
          '') ;;
          *@.service|*@.socket|*@.mount|*@.swap)
            case $scoped_unit in
              "${unit%%@*}"@*".${unit##*.}") ;;
              *) continue ;;
            esac
            ;;
          *)
            case $scoped_unit in
              "${unit%-.*}"-*".${unit##*.}") ;;
              *) continue ;;
            esac
            ;;
        esac
        scopes+=("$key")
      done
      ;;
  esac
  local out="" value reg_key scope_prefix
  local -A seen=()
  for key in "${scopes[@]}"; do
    scope_prefix=$key$'\x1f'$key_name$'\x1f'
    for reg_key in "${!_TSM_GUARD_IDENTITY_REGISTRY[@]}"; do
      case $reg_key in
        "$scope_prefix"*) ;;
        *) continue ;;
      esac
      value=${_TSM_GUARD_IDENTITY_REGISTRY[$reg_key]}
      [[ -n $value ]] || continue
      [[ -z ${seen[v$value]+x} ]] || continue
      seen[v$value]=1
      out+="${out:+ }$value"
    done
  done
  printf '%s' "$out"
}

_tsm_guard_env_registry_add() { # 来源 作用域 变量名 值 标记
  local key=$1$'\x1f'$2$'\x1f'$3 stored=$5$4
  declare -p _TSM_GUARD_ENV_REGISTRY >/dev/null 2>&1 ||
    _tsm_guard_env_registry_reset
  # 注册上限（第二十三轮低危）：EnvironmentFile 可
  # 塞海量赋值撑爆内存/拖慢扫描。键数/单键值数
  # 超限置 overflow，Exec 判定 fail-closed，不
  # 静默丢弃后假绿。
  if ((${#_TSM_GUARD_ENV_REGISTRY[@]} >= 16384)); then
    _TSM_GUARD_ENV_REGISTRY_OVERFLOW=1
    return 0
  fi
  if [[ -n ${_TSM_GUARD_ENV_REGISTRY[$key]+x} ]]; then
    if ((${#_TSM_GUARD_ENV_REGISTRY[$key]} >= 65536)); then
      _TSM_GUARD_ENV_REGISTRY_OVERFLOW=1
      return 0
    fi
    case $'\x1f'${_TSM_GUARD_ENV_REGISTRY[$key]}$'\x1f' in
      *$'\x1f'"$stored"$'\x1f'*) return 0 ;;
    esac
    _TSM_GUARD_ENV_REGISTRY[$key]+=$'\x1f'$stored
  else
    _TSM_GUARD_ENV_REGISTRY[$key]=$stored
  fi
}

# 解析 Environment 值中的赋值（引号包裹整赋值/值、
# 多赋值同行、裸变量名忽略），逐行输出
# 变量名<TAB>值（值已去引号并 C 转义解码）。
_tsm_guard_env_assignments_parse() { # Environment 值
  local value=$1 i ch token="" quote="" name val
  local len=${#value}
  local -a tokens=()
  for ((i = 0; i < len; i++)); do
    ch=${value:i:1}
    if [[ -n $quote ]]; then
      if [[ $ch == "$quote" ]]; then
        quote=""
        continue
      fi
      if [[ $quote == '"' && $ch == '\' ]] &&
         ((i + 1 < len)); then
        token+=$ch${value:i+1:1}
        i=$((i + 1))
        continue
      fi
      token+=$ch
      continue
    fi
    case $ch in
      '"'|"'")
        quote=$ch
        ;;
      '\')
        if ((i + 1 < len)); then
          token+=$ch${value:i+1:1}
          i=$((i + 1))
        else
          token+=$ch
        fi
        ;;
      [[:space:]])
        if [[ -n $token ]]; then
          tokens+=("$token")
          token=""
        fi
        ;;
      *)
        token+=$ch
        ;;
    esac
  done
  [[ -n $token ]] && tokens+=("$token")
  ((${#tokens[@]} > 0)) || return 0
  for token in "${tokens[@]}"; do
    case $token in
      *=*) ;;
      *) continue ;;
    esac
    name=${token%%=*}
    val=${token#*=}
    [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    printf '%s\t%s\n' "$name" \
      "$(_tsm_guard_c_unescape "$val")"
  done
}

_tsm_guard_env_register_value() { # 作用域 Environment 值 unit 名
  local scope=$1 ctx_unit=${3:-} line name val
  while IFS= read -r line; do
    [[ $line == *$'\t'* ]] || continue
    name=${line%%$'\t'*}
    val=${line#*$'\t'}
    [[ -n $name ]] || continue
    case $scope in
      type:*|manager)
        # specifier 按被作用 unit 展开，延至 Exec
        # 判定上下文（第二十二轮 1）
        _tsm_guard_env_registry_add env "$scope" \
          "$name" "$val" R
        ;;
      *)
        val=$(_tsm_guard_specifier_expand \
          "$val" "$ctx_unit" "$scope")
        _tsm_guard_env_registry_add env "$scope" \
          "$name" "$val" L
        ;;
    esac
  done <<<"$(_tsm_guard_env_assignments_parse "$2")"
}

# EnvironmentFile 赋值文件 shell 式解析（第二十二
# 轮 4）：systemd 按 shell 式语法读赋值文件——
# \- 一类反斜杠转义下一字符、行尾反斜杠续行、
# 引号可跨多行、单/双引号段拼接；代码旧口径按
# C 转义逐行，四形态全假绿。注释只认行首 #/;，
# 行内 # 是值的一部分（与 systemd 一致，不按
# shell 剥尾随注释）。双/单引号内反斜杠的
# systemd 细节与 shell 有出入处，另注册一个
# 反斜杠全转义的候选值保守判定（候选全集口径）。
# 无引号/反斜杠的普通文件走逐行快路。
_tsm_guard_env_file_register_one() { # 作用域 路径
  local scope=$1 path=$2 size content line name val
  local i ch next quote alt alt_skip
  local len LC_ALL=C
  [[ -f $path && -r $path ]] || return 0
  size=$(stat -c '%s' -- "$path" 2>/dev/null) || return 0
  [[ $size =~ ^[0-9]+$ ]] && ((size <= 1048576)) ||
    return 0
  _tsm_guard_file_has_nul "$path" && return 0
  content=""
  IFS= read -r -d '' content <"$path" || true
  content=${content#$'\xef\xbb\xbf'}
  case $content in
    *\\*|*'"'*|*"'"*) ;;
    *)
      while IFS= read -r line || [[ -n $line ]]; do
        line=${line%$'\r'}
        line=${line#"${line%%[![:space:]]*}"}
        case $line in
          ''|'#'*|';'*) continue ;;
          *=*) ;;
          *) continue ;;
        esac
        name=${line%%=*}
        name=${name%"${name##*[![:space:]]}"}
        val=${line#*=}
        val=${val#"${val%%[![:space:]]*}"}
        val=${val%"${val##*[![:space:]]}"}
        [[ $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] ||
          continue
        _tsm_guard_env_registry_add file "$scope" \
          "$name" "$val" L
      done <<<"$content"
      return 0
      ;;
  esac
  len=${#content}
  i=0
  while ((i < len)); do
    # 赋值起始：跳空白/空行与整行注释
    while ((i < len)); do
      ch=${content:i:1}
      case $ch in
        [[:space:]]) i=$((i + 1)) ;;
        '#'|';')
          while ((i < len)) &&
                [[ ${content:i:1} != $'\n' ]]; do
            i=$((i + 1))
          done
          ;;
        *) break ;;
      esac
    done
    ((i < len)) || break
    name=""
    while ((i < len)); do
      ch=${content:i:1}
      case $ch in
        [A-Za-z0-9_]) name+=$ch i=$((i + 1)) ;;
        *) break ;;
      esac
    done
    while ((i < len)); do
      ch=${content:i:1}
      case $ch in
        ' '|$'\t') i=$((i + 1)) ;;
        *) break ;;
      esac
    done
    if [[ ! $name =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] ||
       [[ ${content:i:1} != '=' ]]; then
      # 无效行整行忽略（export 前缀等 systemd 同样
      # 不认），跳到行尾
      while ((i < len)) &&
            [[ ${content:i:1} != $'\n' ]]; do
        i=$((i + 1))
      done
      continue
    fi
    i=$((i + 1))
    while ((i < len)); do
      ch=${content:i:1}
      case $ch in
        ' '|$'\t') i=$((i + 1)) ;;
        *) break ;;
      esac
    done
    val="" alt="" quote="" alt_skip=0
    while ((i < len)); do
      ch=${content:i:1}
      if [[ $quote == "'" ]]; then
        if [[ $ch == "'" ]]; then
          quote=""
          i=$((i + 1))
          continue
        fi
        val+=$ch
        if ((alt_skip)); then
          alt_skip=0
        elif [[ $ch == '\' ]] && ((i + 1 < len)); then
          alt+=${content:i+1:1}
          alt_skip=1
        else
          alt+=$ch
        fi
        i=$((i + 1))
        continue
      fi
      if [[ $quote == '"' ]]; then
        if [[ $ch == '"' ]]; then
          quote=""
          i=$((i + 1))
          continue
        fi
        if [[ $ch == '\' ]] && ((i + 1 < len)); then
          next=${content:i+1:1}
          case $next in
            $'\n') ;;
            '$'|'`'|'"'|'\')
              val+=$next alt+=$next ;;
            *)
              val+=$ch$next alt+=$next ;;
          esac
          i=$((i + 2))
          continue
        fi
        val+=$ch alt+=$ch
        i=$((i + 1))
        continue
      fi
      case $ch in
        $'\n')
          i=$((i + 1))
          break
          ;;
        $'\r')
          i=$((i + 1))
          ;;
        '"'|"'")
          quote=$ch
          i=$((i + 1))
          ;;
        '\')
          if ((i + 1 < len)); then
            next=${content:i+1:1}
            if [[ $next != $'\n' ]]; then
              val+=$next alt+=$next
            fi
            i=$((i + 2))
          else
            i=$((i + 1))
          fi
          ;;
        *)
          val+=$ch alt+=$ch
          i=$((i + 1))
          ;;
      esac
    done
    # 未引号尾随空白剥除（引号内尾随空白在引号
    # 段内已保留，此处只剥值尾的空白构成字符，
    # token 判定不受影响）
    val=${val%"${val##*[![:space:]]}"}
    alt=${alt%"${alt##*[![:space:]]}"}
    _tsm_guard_env_registry_add file "$scope" \
      "$name" "$val" L
    if [[ $alt != "$val" ]]; then
      _tsm_guard_env_registry_add file "$scope" \
        "$name" "$alt" L
    fi
  done
  return 0
}

# EnvironmentFile 路径注册（第二十二轮 1/4）：
# - 前缀（缺失忽略）与引号形态认；specifier 路径
# 按 unit 名展开（/path/%p.env 在克隆 unit 上即
# /path/_guard-bootcheck.env），上下文无法确定
# （类型层/模板/前缀）时 specifier 转 wildcard
# 注册匹配全集候选；wildcard 路径
# （/path/*.env，systemd glob 语义）注册匹配
# 文件全集（有界）。只读绝对路径普通文件；文件
# 不可读时 service 本就起不来，不注册不误报。
_tsm_guard_env_register_file() { # 作用域 EnvironmentFile 值 unit 名
  local scope=$1 path=$2 ctx_unit=${3:-}
  local matched count=0
  path=${path#"${path%%[![:space:]]*}"}
  path=${path%"${path##*[![:space:]]}"}
  path=${path#-}
  path=${path#\"}
  path=${path%\"}
  path=${path#\'}
  path=${path%\'}
  path=${path#-}
  case $path in
    /*) ;;
    *) return 0 ;;
  esac
  case $path in
    *%*)
      case $scope in
        type:*|manager)
          path=$(printf '%s' "$path" |
            sed 's/%%/\x03/g; s/%[A-Za-z]/*/g; s/\x03/%/g')
          ;;
        *)
          case $ctx_unit in
            *@.*|*-.*)
              # 模板/前缀上下文展开值不确定，转
              # wildcard 注册候选全集
              path=$(printf '%s' "$path" |
                sed 's/%%/\x03/g; s/%[A-Za-z]/*/g; s/\x03/%/g')
              ;;
            *)
              path=$(_tsm_guard_specifier_expand \
                "$path" "$ctx_unit" "$scope")
              ;;
          esac
          ;;
      esac
      ;;
  esac
  case $path in
    *'*'*|*'?'*|*'['*)
      matched=$(compgen -G "$path" 2>/dev/null) ||
        matched=""
      [[ -n $matched ]] || return 0
      while IFS= read -r matched; do
        [[ -n $matched && -f $matched ]] || continue
        count=$((count + 1))
        ((count <= 64)) || break
        _tsm_guard_env_file_register_one \
          "$scope" "$matched"
      done <<<"$matched"
      ;;
    *)
      _tsm_guard_env_file_register_one "$scope" "$path"
      ;;
  esac
  return 0
}

# 文件所属赋值作用域：本体 unitbody:<unit>、精确/
# 前缀/模板 drop-in unitdropin:<unit>、类型层
# drop-in type:<kind>、system.conf(.d) manager。
_tsm_guard_env_scope_for_file() { # 文件 [kind]
  local file=$1 base parent unit
  base=${file##*/}
  parent=${file%/*}
  parent=${parent##*/}
  case $parent in
    system.conf.d)
      printf 'manager'
      return 0
      ;;
    *.service.d|*.socket.d|*.mount.d|*.swap.d|\
    *.timer.d|*.path.d|*.target.d|*.slice.d|\
    *.automount.d|*.device.d|*.scope.d)
      unit=${parent%.d}
      case $unit in
        service|socket|mount|swap|timer|path|target|\
        slice|automount|device|scope)
          printf 'type:%s' "$unit"
          ;;
        *)
          printf 'unitdropin:%s' "$unit"
          ;;
      esac
      return 0
      ;;
  esac
  case $base in
    system.conf)
      printf 'manager'
      ;;
    *.service|*.socket|*.mount|*.swap|*.timer|\
    *.path|*.target|*.slice|*.automount|*.device|*.scope)
      printf 'unitbody:%s' "$base"
      ;;
    *)
      printf 'type:%s' "${2:-service}"
      ;;
  esac
}

# 文件所属 unit 名（Exec 变量查找与 specifier 展开
# 上下文，第二十二轮 1）：本体为
# 自身名，精确/前缀/模板 drop-in 为其 unit 名，
# 类型层/manager 文件为空（作用于全部 unit，查找
# 时枚举各 unit 作用域）。
_tsm_guard_env_unit_for_file() { # 文件
  local file=$1 base parent unit
  base=${file##*/}
  parent=${file%/*}
  parent=${parent##*/}
  case $parent in
    *.service.d|*.socket.d|*.mount.d|*.swap.d|\
    *.timer.d|*.path.d|*.target.d|*.slice.d|\
    *.automount.d|*.device.d|*.scope.d)
      unit=${parent%.d}
      case $unit in
        service|socket|mount|swap|timer|path|target|\
        slice|automount|device|scope) ;;
        *) printf '%s' "$unit" ;;
      esac
      return 0
      ;;
  esac
  case $base in
    *.service|*.socket|*.mount|*.swap|*.timer|\
    *.path|*.target|*.slice|*.automount|*.device|*.scope)
      printf '%s' "$base"
      ;;
  esac
}

# 变量候选值查找：按 systemd 来源顺序取首个有
# 赋值层（第二十二轮 5）：file:drop-in >
# file:本体 > env:drop-in > env:本体 >
# env:manager（EnvironmentFile 覆盖
# Environment，同来源 drop-in 后合并覆盖本体），
# 逐行输出候选值（可为空行）；无任何赋值返回 1。
# 层内候选全集保守判定（赢家不逐项建模）。
# 上下文取 _TSM_GUARD_EXEC_CTX_UNIT/KIND/SCOPE。
# unit 为空（类型层/manager Exec，作用于全部
# unit）或前缀/模板形态（foo-.service/
# foo@.service）时枚举匹配的各 unit 作用域——
# 类型层 Exec 与任一 unit 的赋值组合即在该 unit
# 上触发。R 标记值（类型层/manager Environment
# 的 specifier）在输出时按 Exec 上下文 unit 展开。
_tsm_guard_env_candidates() { # 变量名
  local name=$1 unit=$_TSM_GUARD_EXEC_CTX_UNIT
  local kind=$_TSM_GUARD_EXEC_CTX_KIND
  local scope=$_TSM_GUARD_EXEC_CTX_SCOPE
  local -a g1=() g2=() keys=()
  local key prefix_base template="" ext=""
  declare -p _TSM_GUARD_ENV_REGISTRY >/dev/null 2>&1 ||
    return 1
  case $kind in
    service|socket|mount|swap)
      g1+=("type:$kind")
      ext=$kind
      ;;
    *)
      g1+=(type:service type:socket type:mount type:swap)
      ;;
  esac
  case $scope in
    type:*|unitdropin:*)
      g1+=("$scope")
      ;;
  esac
  if [[ -n $unit ]]; then
    local rel_unit
    for rel_unit in $(_tsm_guard_related_units "$unit"); do
      g1+=("unitdropin:$rel_unit")
      g2+=("unitbody:$rel_unit")
      while IFS= read -r prefix_base; do
        [[ -n $prefix_base ]] &&
          g1+=("unitdropin:$prefix_base")
      done <<<"$(_tsm_guard_unit_prefix_bases "$rel_unit")"
      case $rel_unit in
        *@*.*)
          template=${rel_unit%%@*}@.${rel_unit##*.}
          g1+=("unitdropin:$template")
          g2+=("unitbody:$template")
          ;;
      esac
    done
    ext=${unit##*.}
  fi
  # unit 为空/前缀/模板形态：枚举匹配的 unit 作用域
  case $unit in
    ''|*-.service|*-.socket|*-.mount|*-.swap|\
    *@.service|*@.socket|*@.mount|*@.swap)
      for key in "${!_TSM_GUARD_ENV_REGISTRY[@]}"; do
        # 注册表键：来源\x1f作用域\x1f变量名
        key=${key#*$'\x1f'}
        key=${key%%$'\x1f'*}
        case $key in
          unitdropin:*|unitbody:*) ;;
          *) continue ;;
        esac
        local scoped_unit=${key#*:}
        if [[ -n $ext && ${scoped_unit##*.} != "$ext" ]]; then
          continue
        fi
        case $unit in
          '')
            ;;
          *@.service|*@.socket|*@.mount|*@.swap)
            case $scoped_unit in
              "${unit%%@*}"@*".${unit##*.}") ;;
              *) continue ;;
            esac
            ;;
          *)
            case $scoped_unit in
              "${unit%-.*}"-*".${unit##*.}") ;;
              *) continue ;;
            esac
            ;;
        esac
        case $key in
          unitdropin:*) g1+=("$key") ;;
          *) g2+=("$key") ;;
        esac
      done
      ;;
  esac
  # systemd 自设变量建模（第二十四轮 M3）：目录变量
  # 值由 unit 名派生（$STATE_DIRECTORY=/var/lib/<前缀>、
  # $CREDENTIALS_DIRECTORY=/run/credentials/<unit> 等），
  # $USER/$LOGNAME/$HOME/$SHELL 与 %u/%h/%s 同源。
  # 注册表无赋值时此前保留字面引用不命中，克隆 unit
  # ExecStart=/opt/evil.sh $STATE_DIRECTORY 假绿。
  # 合成候选与注册表候选并列输出（systemd 自设值
  # 不被 Environment 覆盖的口径从严，候选全集判定）。
  local synth=""
  case $name in
    CREDENTIALS_DIRECTORY|STATE_DIRECTORY|RUNTIME_DIRECTORY|\
    CACHE_DIRECTORY|LOGS_DIRECTORY|CONFIGURATION_DIRECTORY)
      local dir_root dir_name
      case $name in
        CREDENTIALS_DIRECTORY) dir_root=/run/credentials ;;
        STATE_DIRECTORY) dir_root=/var/lib ;;
        RUNTIME_DIRECTORY) dir_root=/run ;;
        CACHE_DIRECTORY) dir_root=/var/cache ;;
        LOGS_DIRECTORY) dir_root=/var/log ;;
        CONFIGURATION_DIRECTORY) dir_root=/etc ;;
      esac
      case $unit in
        ''|*-.service|*-.socket|*-.mount|*-.swap|\
        *@.service|*@.socket|*@.mount|*@.swap)
          if [[ $name == CREDENTIALS_DIRECTORY ]]; then
            synth="$dir_root/_guard-bootcheck.service $dir_root/tsm-guard-rollback.service"
          else
            synth="$dir_root/_guard-bootcheck $dir_root/tsm-guard-rollback"
          fi
          ;;
        *)
          if [[ $name == CREDENTIALS_DIRECTORY ]]; then
            dir_name=$unit
          else
            dir_name=${unit%.*}
            dir_name=${dir_name%%@*}
          fi
          synth=$dir_root/$dir_name
          ;;
      esac
      ;;
    USER|LOGNAME|HOME)
      # 同文件 User 已知才合成（未知时 $HOME 等是
      # 普通 unit 合法形态，候选组合会恒误报；User
      # 在 drop-in 的形态由 %u 候选口径另行覆盖）
      if [[ -n ${_TSM_GUARD_CTX_USER:-} ]]; then
        if [[ $name == HOME ]]; then
          if [[ $_TSM_GUARD_CTX_USER == root ]]; then
            synth=/root
          else
            synth=/home/$_TSM_GUARD_CTX_USER
          fi
        else
          synth=$_TSM_GUARD_CTX_USER
        fi
      fi
      ;;
  esac
  local layer src_kind synth_printed=0
  for layer in 1 2 3 4 5; do
    keys=()
    case $layer in
      1) src_kind='file' keys=("${g1[@]}") ;;
      2)
        src_kind='file'
        ((${#g2[@]} > 0)) && keys=("${g2[@]}")
        ;;
      3) src_kind='env' keys=("${g1[@]}") ;;
      4)
        src_kind='env'
        ((${#g2[@]} > 0)) && keys=("${g2[@]}")
        ;;
      5) src_kind='env' keys=(manager) ;;
    esac
    ((${#keys[@]} > 0)) || continue
    local found=0 value
    local -A seen=()
    for key in "${keys[@]}"; do
      local reg_key=$src_kind$'\x1f'$key$'\x1f'$name
      [[ -n ${_TSM_GUARD_ENV_REGISTRY[$reg_key]+x} ]] ||
        continue
      found=1
      local rest=${_TSM_GUARD_ENV_REGISTRY[$reg_key]}
      local more=1
      while ((more)); do
        if [[ $rest == *$'\x1f'* ]]; then
          value=${rest%%$'\x1f'*}
          rest=${rest#*$'\x1f'}
        else
          value=$rest
          more=0
        fi
        # 标记前缀：R 待按 Exec 上下文展开 specifier，
        # L 字面/已展开
        case $value in
          R*)
            value=$(_tsm_guard_specifier_expand \
              "${value#R}" "$unit" "$scope")
            ;;
          L*) value=${value#L} ;;
        esac
        if [[ -z ${seen[v$value]+x} ]]; then
          seen[v$value]=1
          printf '%s\n' "$value"
        fi
      done
    done
    if ((found)); then
      if [[ -n $synth && $synth_printed == 0 ]]; then
        printf '%s\n' "$synth"
      fi
      return 0
    fi
  done
  if [[ -n $synth ]]; then
    printf '%s\n' "$synth"
    return 0
  fi
  return 1
}

# Exec 值变量替换判定（第二十一轮中危 1c）：先字面
# 判定（含 C 解码），再对 $VAR/${VAR} 引用按注册
# 表候选值逐组合替换后判定（$A$B 拼接形态同样
# 覆盖）；$$ 是字面美元不作引用；无赋值变量保留
# 原样（systemd 展开为空/原样都不产生 token）。
# 组合数有界，超界 fail-closed 判触发。替换值不
# 再递归展开（systemd 不递归展开环境值）。
_tsm_guard_exec_expand_check() { # 已解码 Exec 值
  local s=$1 i ch name prefix suffix candidate
  local len=${#s} start=-1 end=-1
  for ((i = 0; i < len; i++)); do
    ch=${s:i:1}
    [[ $ch == '$' ]] || continue
    if [[ ${s:i+1:1} == '$' ]]; then
      i=$((i + 1))
      continue
    fi
    if [[ ${s:i+1:1} == '{' ]]; then
      local close=${s:i+2}
      close=${close%%\}*}
      if [[ $close =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] &&
         [[ ${s:i+2+${#close}:1} == '}' ]]; then
        name=$close
        start=$i
        end=$((i + 3 + ${#close}))
        break
      fi
      continue
    fi
    local rest=${s:i+1}
    if [[ $rest =~ ^[A-Za-z_][A-Za-z0-9_]* ]]; then
      name=${BASH_REMATCH[0]}
      start=$i
      end=$((i + 1 + ${#name}))
      break
    fi
  done
  if ((start < 0)); then
    _tsm_guard_exec_refs_bootcheck "$s"
    return
  fi
  prefix=${s:0:start}
  suffix=${s:end}
  local candidates
  # 哨兵防命令替换吞掉末尾空候选值行
  if ! candidates=$(_tsm_guard_env_candidates "$name" &&
                    printf '\x02'); then
    # 无赋值：保留引用原样继续查其后引用
    _TSM_GUARD_EXEC_EXPAND_BUDGET=$((_TSM_GUARD_EXEC_EXPAND_BUDGET - 1))
    if ((_TSM_GUARD_EXEC_EXPAND_BUDGET < 0)); then
      return 0
    fi
    _tsm_guard_exec_expand_check \
      "$prefix"$'\x01'"$name"$'\x01'"$suffix"
    return
  fi
  candidates=${candidates%$'\x02'}
  while IFS= read -r candidate; do
    _TSM_GUARD_EXEC_EXPAND_BUDGET=$((_TSM_GUARD_EXEC_EXPAND_BUDGET - 1))
    if ((_TSM_GUARD_EXEC_EXPAND_BUDGET < 0)); then
      return 0
    fi
    _tsm_guard_exec_expand_check \
      "$prefix$candidate$suffix" && return 0
  done <<<"$candidates"
  return 1
}

_tsm_guard_exec_value_refs_tsm() { # Exec* 值
  local decoded
  decoded=$(_tsm_guard_c_unescape "$1")
  # specifier 按 Exec 上下文 unit 展开（第二十二轮
  # 1）：克隆 unit 的 %p/%N/%i 展开即子命令 token；
  # 变量替换值不再做 specifier 展开（EnvironmentFile
  # 内容与 %% 字面形态不误报），故展开在替换之前。
  decoded=$(_tsm_guard_specifier_expand \
    "$decoded" "$_TSM_GUARD_EXEC_CTX_UNIT" \
    "$_TSM_GUARD_EXEC_CTX_SCOPE")
  _tsm_guard_exec_refs_bootcheck "$decoded" && return 0
  case $decoded in
    *'$'*) ;;
    *) return 1 ;;
  esac
  _TSM_GUARD_EXEC_EXPAND_BUDGET=256
  _tsm_guard_exec_expand_check "$decoded"
}

# 通用触发 unit 扫描（第十七轮低危 + 第十八轮 2 +
# 第十九轮 4/5）：异名 socket/path/timer 只要
# [Socket]/[Path]/[Timer] 的 Unit=、或 [Socket] 的
# Service=（socket 连接激活的 service 本就是触发
# 键，本体/drop-in/类型层同查）指向本项目
# service，就是预置的异路触发面（连接/路径变化/
# 计时到期拉起 bootcheck），与同名 socket/path
# 同判不就位/残留；[Unit] 依赖键（Wants/Requires/
# Requisite/BindsTo/Upholds/PartOf/ConsistsOf/
# OnFailure/OnSuccess）任一 token 指向本项目同理
# （该 unit 激活即拉起 bootcheck）；[Service]/
# [Socket]/[Mount]/[Swap] 的 Exec* 含 guard 子
# 命令（_guard-bootcheck/_guard-rollback）独立
# token 是拷贝/模板拷贝别名（第二十轮中危 3 +
# 第二十一轮中危 1：C 转义拼 token 与
# Environment 变量替换形态同样命中，只改脚本名
# 同样命中；异名 service 本体/drop-in 同查，管理
# 员合法拷贝改名启用本身就是触发，应判）。只认
# 触发键的精确指向（注释/其他段的 Unit=/Service=
# 字样、Description 提及、指向 other.service 不
# 误报），= 两侧空白变体（Unit =、Service<TAB>=
# 等 systemd 同样认的形态）一并认，续行并入判定。
# BOM 剥除后正常解析判定（段头/键前 BOM systemd
# 正常解析，第十九轮 5）；含 NUL 的文件 fail-
# closed 判触发，不放行（与 drop-in 解析器口径
# 一致）。kind 给出文件所属 unit 类型时，触发段
# 须与类型对应（service 文件里的 [Timer] Unit=
# 被 systemd 忽略不误报）；kind 为空时各段都认。
# 返回 0=指向本项目，1=不指向。
_tsm_guard_unit_file_refs_tsm() { # unit/conf 文件 [kind]
  local file=$1 kind=${2:-} line trimmed section=""
  local logical="" value token have_logical=0
  local target resolved key scope ctx_unit expanded
  local -a exec_values=() exec_kinds=()
  local -a env_deferred=() envfile_deferred=() manager_env_deferred=()
  local -a dep_sections=() dep_keys=() dep_values=()
  scope=$(_tsm_guard_env_scope_for_file "$file" "$kind")
  ctx_unit=$(_tsm_guard_env_unit_for_file "$file")
  _TSM_GUARD_CTX_USER=""
  _TSM_GUARD_CTX_GROUP=""
  if [[ -L $file ]]; then
    _tsm_guard_path_refs_tsm_name "$file" && return 0
    # 指向 /dev/null 是 mask 语义，不触发任何东西
    # （链到尾同样认）
    target=$(readlink -- "$file" 2>/dev/null) || target=""
    resolved=$(readlink -f -- "$file" 2>/dev/null) ||
      resolved=""
    [[ $target == /dev/null || $resolved == /dev/null ]] &&
      return 1
  fi
  [[ -f $file && -r $file ]] || return 1
  _tsm_guard_file_has_nul "$file" && return 0
  while IFS= read -r line || [[ -n $line ]]; do
    # BOM 剥除（第十九轮 5）：文件首/段头/键前 BOM
    # 一律剥掉再判定，检测方向不放行
    line=${line//$'\xef\xbb\xbf'/}
    line=${line%$'\r'}
    if ((have_logical)); then
      # 注释块续行语义（第二十二轮 3）：续行后的注释
      # 块（# / ; 整行，含缩进形态）整体忽略，逻辑行
      # 与注释块之后的内容拼接——注释块并入逻辑行
      # 收口会把续行后的 _guard-bootcheck 吞成独立
      # 无效行假绿。
      trimmed=${line#"${line%%[![:space:]]*}"}
      case $trimmed in
        '#'*) continue ;;
        ';'*) continue ;;
      esac
      if [[ $line == *\\ ]]; then
        logical+=" ${line%\\}"
        continue
      fi
      logical+=" $line"
      line=$logical logical="" have_logical=0
    else
      trimmed=${line#"${line%%[![:space:]]*}"}
      case $trimmed in
        ''|'#'*|';'*) continue ;;
      esac
      if [[ $line == *\\ ]]; then
        logical=${line%\\} have_logical=1
        continue
      fi
    fi
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    case $trimmed in
      '['*']')
        section=${trimmed#'['}
        section=${section%']'}
        continue ;;
    esac
    if [[ $trimmed =~ ^([A-Za-z]+)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key=${BASH_REMATCH[1]}
      value=${BASH_REMATCH[2]}
    else
      continue
    fi
    case $section:$key in
      Socket:Unit|Socket:Service|Path:Unit|Timer:Unit)
        # 触发段须与文件类型对应（kind 已知时）
        case $kind:$section in
          :*|socket:Socket|path:Path|timer:Timer) ;;
          *) continue ;;
        esac
        if [[ $key == Service && $section != Socket ]]; then
          continue
        fi
        # 依赖键 specifier 展开延至全文件解析完（第二十
        # 六轮低危）：Wants=%u.service 在 User= 行之前
        # 此前按未知用户展开漏检，段序在 systemd 无意义。
        dep_sections+=("$section") dep_keys+=("$key")
        dep_values+=("$value")
        ;;
      Unit:Wants|Unit:Requires|Unit:Requisite|\
      Unit:BindsTo|Unit:Upholds|Unit:PartOf|\
      Unit:ConsistsOf|Unit:OnFailure|Unit:OnSuccess|\
      Unit:JoinsNamespaceOf)
        dep_sections+=("$section") dep_keys+=("$key")
        dep_values+=("$value")
        ;;
      Service:User|Socket:User)
        _TSM_GUARD_CTX_USER=$(_tsm_guard_dep_value_decode "$value")
        # 数值 0 与 root 等价（%u/%h 展开 root//root）
        [[ $_TSM_GUARD_CTX_USER == 0 ]] && _TSM_GUARD_CTX_USER=root
        # 跨文件合并注册（第二十七轮中危 1）
        _tsm_guard_identity_register "$scope" User \
          "$_TSM_GUARD_CTX_USER" "$file"
        ;;
      Service:Group|Socket:Group)
        _TSM_GUARD_CTX_GROUP=$(_tsm_guard_dep_value_decode "$value")
        [[ $_TSM_GUARD_CTX_GROUP == 0 ]] && _TSM_GUARD_CTX_GROUP=root
        _tsm_guard_identity_register "$scope" Group \
          "$_TSM_GUARD_CTX_GROUP" "$file"
        ;;
      Service:Environment|Socket:Environment|\
      Mount:Environment|Swap:Environment)
        # 赋值注册（第二十一轮中危 1c）：段须与文件
        # 类型对应（错段 Environment 被 systemd 忽略，
        # 不注册不误报）；同文件赋值供本文件 Exec
        # 变量替换，跨文件赋值经注册表作用域组合。
        case $kind:$section in
          :*|service:Service|socket:Socket|\
          mount:Mount|swap:Swap) ;;
          *) continue ;;
        esac
        env_deferred+=("$value")
        ;;
      Service:EnvironmentFile|Socket:EnvironmentFile|\
      Mount:EnvironmentFile|Swap:EnvironmentFile)
        case $kind:$section in
          :*|service:Service|socket:Socket|\
          mount:Mount|swap:Swap) ;;
          *) continue ;;
        esac
        envfile_deferred+=("$value")
        ;;
      Manager:DefaultEnvironment|\
      Manager:ManagerEnvironment)
        # manager 层赋值只认 system.conf(.d) 本体
        # （kind=manager/未知）；unit 文件内的
        # [Manager] 段被 systemd 忽略，不注册。
        case $kind in
          ''|manager)
            manager_env_deferred+=("$value")
            ;;
        esac
        ;;
      Service:Exec*|Socket:Exec*|Mount:Exec*|Swap:Exec*)
        case $kind:$section in
          :*|service:Service|socket:Socket|\
          mount:Mount|swap:Swap) ;;
          *) continue ;;
        esac
        # 拷贝/模板拷贝别名：Exec* 含 guard 子命令
        # 独立 token（含 C 转义解码与变量替换形态，
        # 第二十轮中危 3 + 第二十一轮中危 1）即触发
        # 克隆，只改脚本名/变量形态同样命中，改
        # Description/WantedBy/实例名都躲不过；只
        # 提及 manager 或子串形态
        # （_guard-bootcheckx）不误报。判定延至文件
        # 解析完：Environment 赋值行在 Exec 行之后
        # 同样生效。manager 本体改名拷贝（脚本名与
        # 子命令都改）不在内容面内，靠逐字节相同/
        # inode 两路兜底。
        exec_values+=("$value")
        case $section in
          Service) exec_kinds+=(service) ;;
          Socket) exec_kinds+=(socket) ;;
          Mount) exec_kinds+=(mount) ;;
          *) exec_kinds+=(swap) ;;
        esac
        ;;
    esac
  done < <(cat -- "$file" 2>/dev/null; printf '\n')
  # Environment 展开延至文件解析完（第二十四轮中低）：
  # Environment=CMD=%u 在 User= 行之前时此前按未知
  # 用户取候选组合误报，User= 在前则精确展开，顺序
  # 敏感。与 Exec 判定同口径延后注册，User/Group
  # 全文件解析完再展开（EnvironmentFile 路径 %u 同理）。
  # 跨文件合并身份（第二十七轮中危 1）：本体/drop-in/
  # 类型层任一文件给出的 User/Group 都参与本文件
  # %u/%g/%h/$USER 展开，候选集空格拼接后 token
  # 判定任一克隆身份即命中；本文件无赋值而他文件
  # 有时同样合并，不再按未知=root 漏检。
  local merged_user merged_group
  merged_user=$(_tsm_guard_identity_candidates \
    "$ctx_unit" "$kind" "$scope" User)
  merged_group=$(_tsm_guard_identity_candidates \
    "$ctx_unit" "$kind" "$scope" Group)
  [[ -n $merged_user ]] && _TSM_GUARD_CTX_USER=$merged_user
  [[ -n $merged_group ]] && _TSM_GUARD_CTX_GROUP=$merged_group
  # 依赖键延后展开判定（见上）：CTX 已定型。
  local dep_i
  for ((dep_i = 0; dep_i < ${#dep_values[@]}; dep_i++)); do
    expanded=$(_tsm_guard_specifier_expand \
      "${dep_values[dep_i]}" "$ctx_unit" "$scope")
    for token in $expanded; do
      token=${token#\"} token=${token%\"}
      token=${token#\'} token=${token%\'}
      token=$(_tsm_guard_dep_value_decode "$token")
      if [[ ${dep_sections[dep_i]} == Unit ]]; then
        _tsm_guard_name_is_tsm_unit "$token" && return 0
      else
        case $token in
          tsm-guard-rollback.service|\
          tsm-guard-rollback-window-*.service)
            return 0 ;;
        esac
      fi
    done
  done
  local deferred_value
  for deferred_value in "${env_deferred[@]}"; do
    _tsm_guard_env_register_value "$scope" "$deferred_value" "$ctx_unit"
  done
  for deferred_value in "${envfile_deferred[@]}"; do
    _tsm_guard_env_register_file "$scope" "$deferred_value" "$ctx_unit"
  done
  for deferred_value in "${manager_env_deferred[@]}"; do
    _tsm_guard_env_register_value manager "$deferred_value" ""
  done
  # 哨兵空行使文件以续行/注释块结尾时逻辑行照常
  # 收口判定，不吞尾行（第二十二轮 3）
  if ((${#exec_values[@]} > 0)); then
    local i
    ((_TSM_GUARD_ENV_REGISTRY_OVERFLOW)) && return 0
    _TSM_GUARD_EXEC_CTX_UNIT=$ctx_unit
    _TSM_GUARD_EXEC_CTX_SCOPE=$scope
    for ((i = 0; i < ${#exec_values[@]}; i++)); do
      _TSM_GUARD_EXEC_CTX_KIND=${exec_kinds[i]}
      _tsm_guard_exec_value_refs_tsm \
        "${exec_values[i]}" && return 0
    done
  fi
  return 1
}

# 异名 service/timer 是否规范 unit 的硬链接/拷贝
# 别名（第十九轮 4）：硬链接同文件系统 dev+inode
# 等值精确检出（内容之后被改共享 inode 仍同一
# 文件）；拷贝与规范文件或生成器期望文本逐字节
# 相同（规范文件已被 uninstall 删掉时靠生成器
# 文本，残留拷贝仍检出，cmp 前先比大小省进程）；
# 内容面 Exec*/[Unit] 依赖指向本项目（模板拷贝
# 改名/改描述形态，service 本体先 grep 预筛——
# vendor 目录 service 众多逐个 bash 解析太重，
# 预筛命中才精确解析，Description 提及不误报，
# grep 不可用/出错时回退精确解析不放行）。只比
# 同类型规范名（foo.timer 硬链接 service 内容时
# [Service] 段被忽略，不触发）。返回 0=别名。
_tsm_guard_alias_hardlink_or_copy() {
  # 文件 基名 目录 unit_dir 期望文本
  local file=$1 base=$2 dir=$3 unit_dir=$4 want=$5
  local ext=${base##*.} cand id size cand_id cand_size
  local want_bytes rc LC_ALL=C
  read -r id size <<<"$(stat -c '%d:%i %s' -- "$file" \
    2>/dev/null)" || return 1
  [[ -n $id && -n $size ]] || return 1
  for cand in "$unit_dir/tsm-guard-rollback.$ext" \
              "$dir/tsm-guard-rollback.$ext"; do
    [[ $cand == "$file" ]] && continue
    [[ -f $cand ]] || continue
    read -r cand_id cand_size <<<"$(stat -c '%d:%i %s' \
      -- "$cand" 2>/dev/null)" || continue
    [[ $cand_id == "$id" ]] && return 0
    if [[ $cand_size == "$size" ]] &&
       cmp -s -- "$file" "$cand"; then
      return 0
    fi
  done
  if [[ -n $want ]]; then
    want_bytes=$(( ${#want} + 1 ))
    if [[ $size == "$want_bytes" ]] &&
       printf '%s\n' "$want" | cmp -s - "$file"; then
      return 0
    fi
  fi
  if [[ $ext == service ]]; then
    rc=0
    # 预筛宁可多命中不可漏（第二十一轮中危 1 +
    # 第二十二轮 1/2）：C 转义拼 token
    # （\x/\u/\U/八进制）、_guard-rollback、Exec
    # 变量引用（赋值在同文件之外时本体无 token
    # 字面，= 两侧空白形态 ExecStart = ... $CMD
    # 同认）、name specifier（纯 %p/%N/%i 形态本体
    # 无 token 字面）、续行藏引用都须进入精确解析；
    # 预筛命中只多一次解析，不误报。
    grep -a -q -E 'tvm-manager\.sh|tsm-manager\.sh|_guard|tsm-guard-rollback|%[A-Za-z]|\\(x|u|U|[0-7])|\\$|Exec[A-Za-z]*[[:space:]]*=.*\$' \
      -- "$file" 2>/dev/null || rc=$?
    ((rc == 1)) && return 1
  fi
  _tsm_guard_unit_file_refs_tsm "$file" "$ext"
}

# 一个搜索目录内的通用触发面（第十七轮低危 +
# 第十八轮 2 + 第十九轮 1/4 + 第二十轮中危 2）：
# 异名 socket/path/timer/mount/automount/swap/
# device/scope/target/slice 本体与其精确名 .d
# drop-in、类型层 socket.d/path.d/timer.d/
# mount.d/automount.d/swap.d/device.d/scope.d/
# target.d/slice.d drop-in 的触发键指向本项目
# （evil.target/evil.slice 本体 [Unit] Wants=
# tsm-guard-rollback.service + enable 链接、异名
# target/slice drop-in 同形态都是预置触发面，
# 残留/uninstall 不假成功；target/slice 本体只认
# [Unit] 依赖指向本项目，vendor target/slice
# 正常依赖不误报，别名 symlink 链到本项目名同
# 由 refs 解析器条目名/链尾判定）；异名
# service 本体/drop-in 的 Exec*/[Unit] 依赖指向
# 本项目（拷贝/模板拷贝别名）；异名 service/timer
# 别名 symlink（链跟随到尾）、硬链接（inode 等
# 值）或拷贝（逐字节相同）指向/等同规范 unit。
# 规范 tsm-guard-rollback.timer 本体 Unit= 本
# 项目是自身定义不计；transient 目录内 window 名
# unit 本体是自有武装产物，定向豁免不计（第二十
# 一轮 H1，该目录内 drop-in/依赖条目仍由 named
# 检查照查）；同名 socket/path 本体已由 named
# 检查无条件计，此处不重复依赖其内容。
# 返回 0=存在。
_tsm_guard_generic_trigger_present_in_dir() { # 目录 [unit_dir]
  local dir=$1 unit_dir=${2:-$1} file base ext parent kind
  local service_text="" timer_text=""
  for file in "$dir"/*.socket "$dir"/*.path "$dir"/*.timer \
              "$dir"/*.mount "$dir"/*.automount \
              "$dir"/*.swap "$dir"/*.device "$dir"/*.scope \
              "$dir"/*.target "$dir"/*.slice; do
    [[ -e $file || -L $file ]] || continue
    base=${file##*/}
    [[ $base == tsm-guard-rollback.timer ]] && continue
    # 自有 transient window timer 本体 Unit=window
    # service 是武装产物本身，不计触发（第二十一轮
    # H1）；transient 目录外 window timer 照查。
    _tsm_guard_own_transient_window "$dir" "$base" "$file" &&
      continue
    ext=${base##*.}
    _tsm_guard_unit_file_refs_tsm "$file" "$ext" &&
      return 0
  done
  for file in "$dir"/*.socket.d/*.conf \
              "$dir"/*.path.d/*.conf \
              "$dir"/*.timer.d/*.conf \
              "$dir"/*.service.d/*.conf \
              "$dir"/*.mount.d/*.conf \
              "$dir"/*.automount.d/*.conf \
              "$dir"/*.swap.d/*.conf \
              "$dir"/*.device.d/*.conf \
              "$dir"/*.scope.d/*.conf \
              "$dir"/*.target.d/*.conf \
              "$dir"/*.slice.d/*.conf \
              "$dir"/socket.d/*.conf \
              "$dir"/path.d/*.conf \
              "$dir"/timer.d/*.conf \
              "$dir"/service.d/*.conf \
              "$dir"/mount.d/*.conf \
              "$dir"/automount.d/*.conf \
              "$dir"/swap.d/*.conf \
              "$dir"/device.d/*.conf \
              "$dir"/scope.d/*.conf \
              "$dir"/target.d/*.conf \
              "$dir"/slice.d/*.conf; do
    [[ -e $file || -L $file ]] || continue
    parent=${file%/*}
    parent=${parent##*/}
    kind=${parent%.d}
    kind=${kind##*.}
    _tsm_guard_unit_file_refs_tsm "$file" "$kind" &&
      return 0
  done
  service_text=$(_tsm_guard_boot_service_text 2>/dev/null) ||
    service_text=""
  timer_text=$(_tsm_guard_boot_timer_text 2>/dev/null) ||
    timer_text=""
  for file in "$dir"/*.service "$dir"/*.timer; do
    [[ -e $file || -L $file ]] || continue
    base=${file##*/}
    case $base in
      tsm-guard-rollback.service|tsm-guard-rollback.timer)
        continue ;;
    esac
    # 自有 transient window service/timer 本体（条目
    # 名与 ExecStart _guard-bootcheck 都是武装产物）
    # 不计触发/残留（第二十一轮 H1）；transient
    # 目录外 window 名文件仍在此命中计残留。
    _tsm_guard_own_transient_window "$dir" "$base" "$file" &&
      continue
    # 别名链跟随到尾（第十八轮 2a）：foo.service ->
    # /opt/bar.service -> tsm-guard-rollback.service
    # 只看一跳会漏检；条目名本身是本项目名同理
    # （第十九轮 3，window 名文件在此命中）。
    _tsm_guard_path_refs_tsm_name "$file" && return 0
    [[ -f $file ]] || continue
    # 硬链接/拷贝/模板拷贝别名（第十九轮 4）
    if [[ $base == *.service ]]; then
      _tsm_guard_alias_hardlink_or_copy "$file" "$base" \
        "$dir" "$unit_dir" "$service_text" && return 0
    else
      _tsm_guard_alias_hardlink_or_copy "$file" "$base" \
        "$dir" "$unit_dir" "$timer_text" && return 0
    fi
  done
  return 1
}

# Environment 赋值预收集（第二十一轮中危 1c）：
# 跨文件赋值（evil.service.d drop-in / service.d
# 类型层 / system.conf DefaultEnvironment 赋值 +
# evil.service 本体 Exec $CMD）不依赖扫描顺序，
# named 扫描前先重置注册表，再把检查目录全集内
# 含 Environment/EnvironmentFile/DefaultEnvironment/
# ManagerEnvironment 键的 service/socket/mount/swap
# 本体与 drop-in、manager 配置逐个过通用触发解析
# 器注册赋值（解析器段/类型对应口径不变，错段
# 赋值不注册）；预收集的触发结论忽略，正式扫描
# 以完整注册表复判。grep -l 一次筛候选（vendor
# 量级不逐个 bash 解析）；grep 不可用/出错时回退
# 逐个解析不放行。文件名含换行的 unit 不在预收集
# 覆盖内（正式扫描同文件赋值仍覆盖）。
_tsm_guard_env_precollect() { # unit_dir
  local unit_dir=$1 dir file base parent kind conf
  local -a candidates=()
  local matched rc=0
  _tsm_guard_env_registry_reset
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    for file in "$dir"/*.service "$dir"/*.socket \
                "$dir"/*.mount "$dir"/*.swap \
                "$dir"/*.service.d/*.conf \
                "$dir"/*.socket.d/*.conf \
                "$dir"/*.mount.d/*.conf \
                "$dir"/*.swap.d/*.conf \
                "$dir"/service.d/*.conf \
                "$dir"/socket.d/*.conf \
                "$dir"/mount.d/*.conf \
                "$dir"/swap.d/*.conf; do
      [[ -f $file ]] && candidates+=("$file")
    done
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")"
  while IFS= read -r conf; do
    [[ -n $conf && -f $conf ]] && candidates+=("$conf")
  done <<<"$(_tsm_guard_manager_conf_files "$unit_dir")"
  # alias 映射扫描（第二十八轮中低，第二十九轮
  # 中危 1 目录优先级）：symlink 别名与 [Install]
  # Alias= 双向建图，供身份/环境候选合并。只认
  # 同扩展名 unit 名，且只从每个 unit 名的最高
  # 优先级本体（winner）建图——低优先级被遮蔽的
  # alias 不合并身份（误报面）。
  local -A _winner=() _dir_set=()
  local -a _check_dirs=()
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    _check_dirs+=("$dir")
    _dir_set[$dir]=1
    for file in "$dir"/*.service "$dir"/*.socket \
                "$dir"/*.mount "$dir"/*.swap; do
      [[ -e $file || -L $file ]] || continue
      base=${file##*/}
      [[ -n ${_winner[$base]:-} ]] || _winner[$base]=$file
    done
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")"
  for dir in "${_check_dirs[@]}"; do
    for file in "$dir"/*.service "$dir"/*.socket \
                "$dir"/*.mount "$dir"/*.swap; do
      [[ -L $file ]] || continue
      base=${file##*/}
      [[ ${_winner[$base]:-} == "$file" ]] || continue
      local _resolved _rbase _rdir
      _resolved=$(readlink -f -- "$file" 2>/dev/null || true)
      _rbase=${_resolved##*/}
      _rdir=${_resolved%/*}
      if [[ -n $_rbase && ${_rbase##*.} == "${base##*.}" &&
            -n ${_dir_set[$_rdir]:-} &&
            -n ${_winner[$_rbase]:-} ]]; then
        _tsm_guard_alias_link "$base" "$_rbase"
      fi
    done
  done
  ((${#candidates[@]} > 0)) || return 0
  # 预筛认 = 两侧空白与赋值行 BOM（第二十二轮 2）：
  # 本体/drop-in 赋值行带 BOM 或 Environment = 形态
  # systemd 同样解析，漏筛即赋值不注册假绿。
  matched=$(grep -a -l -E \
    $'^[[:space:]]*(\xef\xbb\xbf[[:space:]]*)?(Environment|EnvironmentFile|DefaultEnvironment|ManagerEnvironment|User|Group|Alias)(\xef\xbb\xbf)?[[:space:]]*=' \
    -- "${candidates[@]}" 2>/dev/null) || rc=$?
  if ((rc > 1)); then
    matched=$(printf '%s\n' "${candidates[@]}")
  fi
  [[ -n $matched ]] || return 0
  # Alias= 建图只查预筛命中且为 winner 本体的文件；
  # 解析容忍 = 两侧空白、BOM、CRLF（第二十九轮低危：
  # 此前 Alias =x 把 =x 当 token、CRLF 尾 token 带
  # 回车扩展名比较失败）。
  local _alias_line _an _src_canon _alias_canon
  local -a _matched_files=()
  mapfile -t _matched_files <<<"$matched"
  for file in "${_matched_files[@]}"; do
    [[ -n $file && -f $file ]] || continue
    base=${file##*/}
    [[ ${_winner[$base]:-} == "$file" ]] || continue
    while IFS= read -r _alias_line || [[ -n $_alias_line ]]; do
      _alias_line=${_alias_line%$'\r'}
      _alias_line=${_alias_line#$'\xef\xbb\xbf'}
      [[ $_alias_line =~ ^[[:space:]]*Alias[[:space:]]*=[[:space:]]*(.*)$ ]] ||
        continue
      for _an in ${BASH_REMATCH[1]}; do
        _an=${_an%$'\r'}
        [[ ${_an##*.} == "${base##*.}" ]] || continue
        # alias 名已有 winner 且非同一 canonical
        # 文件：已被遮蔽，不建图。
        if [[ -n ${_winner[$_an]:-} ]]; then
          _src_canon=$(readlink -f -- "$file" 2>/dev/null || true)
          _alias_canon=$(readlink -f -- "${_winner[$_an]}" \
            2>/dev/null || true)
          [[ -n $_src_canon && $_src_canon == "$_alias_canon" ]] ||
            continue
        fi
        _tsm_guard_alias_link "$base" "$_an"
      done
    done <"$file"
  done
  # 两遍预收集（第二十七轮中危 1）：第一遍注册全部
  # 身份/赋值，第二遍在合并身份齐全后重注册
  # Environment（CMD=%u 在本体、User 在 drop-in 时
  # 第一遍按未知用户展开的旧值不算数，第二遍补入
  # 合并展开值，候选集判定任一命中）。User/Group
  # 同列预筛：只含身份赋值的 drop-in 也须注册。
  local _pass
  for _pass in 1 2; do
  while IFS= read -r file; do
    [[ -n $file && -f $file ]] || continue
    base=${file##*/}
    parent=${file%/*}
    parent=${parent##*/}
    case $parent in
      system.conf.d)
        kind=manager
        ;;
      *.service.d|service.d)
        kind=service
        ;;
      *.socket.d|socket.d)
        kind=socket
        ;;
      *.mount.d|mount.d)
        kind=mount
        ;;
      *.swap.d|swap.d)
        kind=swap
        ;;
      *)
        case $base in
          system.conf) kind=manager ;;
          *.service) kind=service ;;
          *.socket) kind=socket ;;
          *.mount) kind=mount ;;
          *.swap) kind=swap ;;
          *) kind="" ;;
        esac
        ;;
    esac
    _tsm_guard_unit_file_refs_tsm "$file" "$kind" \
      >/dev/null 2>&1 || true
  done <<<"$matched"
  done
  return 0
}

# 本项目名下 drop-in/依赖目录覆盖（第九轮 1 + 第十轮 1
# 搜索路径 + 第十一轮中危 1 前缀 + 第十二轮中危 1/2 +
# 第十三轮 4）：systemd 对 tsm-guard-rollback.service 加载
# 的 drop-in 不止精确名目录：前缀目录
# tsm-.service.d/tsm-guard-.service.d（timer 同理）都会被
# 合并，误报面极小，任一 *.conf 即判不就位。回滚计时
# transient unit 名为 tsm-guard-rollback-window-<ts>-<pid>，
# 其 drop-in 层级还含 tsm-guard-rollback-window-.service.d
# 与 tsm-guard-rollback-window-<ts>-.service.d 等，glob
# tsm-guard-rollback-*.{service,timer}.d 全覆盖（同时覆盖
# tsm-guard-rollback-.service.d 层级），目录本身存在即判
# 不就位（空目录也说明有人预置了覆盖落点）。依赖目录
# .requires/.wants/.upholds 同等检查（第十三轮 4）：精确名/
# 前缀/window glob 的 *.requires|*.wants|*.upholds/ 下任一
# 条目都会给 unit 强加依赖（Requires 失败即 bootcheck 不
# 运行，Wants/Upholds 可拉起冲突 unit 或连带重启），任一
# 条目判不就位（可信空目录无条目不计；777 空目录按
# 第十六轮中危 3 纳入链信任，精确/前缀/window 的
# .wants/.requires/.upholds 空目录谁都能塞条目同样计）。
# 同名 .socket/.path unit 及其精确名 drop-in/依赖目录
# 同样计（第十六轮低危，异路触发面）。异名 target/任意
# unit 的 .wants/.requires/.upholds 链接指向本项目 unit
# 同样计（第十三轮 4）：条目名或符号链接目标名为
# tsm-guard-rollback{,-window-*}.{service,timer} 或
# tsm-guard-rollback.{socket,path} 即命中，
# 含 multi-user/timers 的 enable 链接与异名 target 预置
# 链接，uninstall 不得假成功。通用触发面（异名
# socket/path/timer/target/slice 本体与 drop-in、
# 类型层 drop-in 的触发键指向本项目，异名
# service/timer 别名 symlink/硬链接/拷贝指向或
# 等同本项目）同样计（第十七轮低危 + 第十九轮 4
# + 第二十轮中危 2/3 通用触发扫描）。
# install 明确失败，须人工移除后重试（不擅自删除
# 管理员文件）。测试模式只查状态目录。
_tsm_guard_boot_named_dropins_present() { # unit_dir [include_enable]
  _tsm_guard_scan_cached "named"$'\x1f'"$1"$'\x1f'"${2:-0}" \
    _tsm_guard_boot_named_dropins_present_impl "$@"
}

_tsm_guard_boot_named_dropins_present_impl() {
  # include_enable=1 时规范 enable 链接也计残留（残留判定/
  # uninstall 复检）；在位判定默认排除，否则 install 自身
  # enable 出的 multi-user/timers wants 链接会毒化自己。
  local unit_dir=$1 include_enable=${2:-0}
  local dir conf entry dropin_dir dep_dir
  # 多毒全报（第二十九轮低危）：命中不早退，扫完
  # 全部目录/类别汇总定位（poison_note 自带去重
  # 与 10 条上限），修一个不露下一个。
  local found=1
  # 跨文件 Environment 赋值预收集（第二十一轮中危
  # 1c）：注册表每次 named 扫描前重置重建，Exec
  # 变量替换判定不依赖文件扫描顺序、不跨扫描残留。
  _tsm_guard_env_precollect "$unit_dir"
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    # 空名下目录信任（第十五轮中危 6）：777 空精确/前缀/
    # 依赖目录谁都能塞条目，计残留/不就位；可信空目录
    # 仍不计（既有语义）。
    # 同名 socket/path unit 本体（第十六轮低危）：任一
    # 搜索目录出现即异路触发面，在位/残留都计。
    if [[ -e $dir/tsm-guard-rollback.socket ||
          -L $dir/tsm-guard-rollback.socket ]]; then
      _tsm_guard_poison_note "$dir/tsm-guard-rollback.socket（同名 socket unit 异路触发面）"
      found=0
    fi
    if [[ -e $dir/tsm-guard-rollback.path ||
          -L $dir/tsm-guard-rollback.path ]]; then
      _tsm_guard_poison_note "$dir/tsm-guard-rollback.path（同名 path unit 异路触发面）"
      found=0
    fi
    for dropin_dir in "$dir"/tsm-guard-rollback.service.d \
                      "$dir"/tsm-guard-rollback.timer.d \
                      "$dir"/tsm-guard-rollback.socket.d \
                      "$dir"/tsm-guard-rollback.path.d \
                      "$dir"/tsm-.service.d \
                      "$dir"/tsm-guard-.service.d \
                      "$dir"/tsm-.timer.d \
                      "$dir"/tsm-guard-.timer.d \
                      "$dir"/tsm-guard-rollback.service.requires \
                      "$dir"/tsm-guard-rollback.timer.requires \
                      "$dir"/tsm-guard-rollback.socket.requires \
                      "$dir"/tsm-guard-rollback.path.requires \
                      "$dir"/tsm-guard-rollback.service.wants \
                      "$dir"/tsm-guard-rollback.timer.wants \
                      "$dir"/tsm-guard-rollback.socket.wants \
                      "$dir"/tsm-guard-rollback.path.wants \
                      "$dir"/tsm-guard-rollback.service.upholds \
                      "$dir"/tsm-guard-rollback.timer.upholds \
                      "$dir"/tsm-guard-rollback.socket.upholds \
                      "$dir"/tsm-guard-rollback.path.upholds \
                      "$dir"/tsm-.service.requires \
                      "$dir"/tsm-guard-.service.requires \
                      "$dir"/tsm-.timer.requires \
                      "$dir"/tsm-guard-.timer.requires \
                      "$dir"/tsm-.service.wants \
                      "$dir"/tsm-guard-.service.wants \
                      "$dir"/tsm-.timer.wants \
                      "$dir"/tsm-guard-.timer.wants \
                      "$dir"/tsm-.service.upholds \
                      "$dir"/tsm-guard-.service.upholds \
                      "$dir"/tsm-.timer.upholds \
                      "$dir"/tsm-guard-.timer.upholds \
                      "$dir"/tsm-guard-rollback-*.service.d \
                      "$dir"/tsm-guard-rollback-*.timer.d \
                      "$dir"/tsm-guard-rollback-*.service.requires \
                      "$dir"/tsm-guard-rollback-*.timer.requires \
                      "$dir"/tsm-guard-rollback-*.service.wants \
                      "$dir"/tsm-guard-rollback-*.timer.wants \
                      "$dir"/tsm-guard-rollback-*.service.upholds \
                      "$dir"/tsm-guard-rollback-*.timer.upholds; do
      if [[ -e $dropin_dir || -L $dropin_dir ]]; then
        if ! _tsm_guard_dir_chain_trusted "$dropin_dir" "$dir"; then
          _tsm_guard_poison_note "$dropin_dir（named drop-in/依赖目录属主或权限不信任）"
          found=0
        fi
      fi
    done
    for conf in "$dir"/tsm-guard-rollback.service.d/*.conf \
                "$dir"/tsm-guard-rollback.timer.d/*.conf \
                "$dir"/tsm-guard-rollback.socket.d/*.conf \
                "$dir"/tsm-guard-rollback.path.d/*.conf \
                "$dir"/tsm-.service.d/*.conf \
                "$dir"/tsm-guard-.service.d/*.conf \
                "$dir"/tsm-.timer.d/*.conf \
                "$dir"/tsm-guard-.timer.d/*.conf; do
      if [[ -e $conf || -L $conf ]]; then
        _tsm_guard_poison_note "$conf（named drop-in 覆盖本项目 unit）"
        found=0
      fi
    done
    for dropin_dir in "$dir"/tsm-guard-rollback-*.service.d \
                      "$dir"/tsm-guard-rollback-*.timer.d; do
      if [[ -e $dropin_dir || -L $dropin_dir ]]; then
        _tsm_guard_poison_note "$dropin_dir（window named drop-in 目录）"
        found=0
      fi
    done
    for entry in "$dir"/tsm-guard-rollback.service.requires/* \
                 "$dir"/tsm-guard-rollback.timer.requires/* \
                 "$dir"/tsm-guard-rollback.socket.requires/* \
                 "$dir"/tsm-guard-rollback.path.requires/* \
                 "$dir"/tsm-guard-rollback.socket.wants/* \
                 "$dir"/tsm-guard-rollback.path.wants/* \
                 "$dir"/tsm-guard-rollback.socket.upholds/* \
                 "$dir"/tsm-guard-rollback.path.upholds/* \
                 "$dir"/tsm-.service.requires/* \
                 "$dir"/tsm-guard-.service.requires/* \
                 "$dir"/tsm-.timer.requires/* \
                 "$dir"/tsm-guard-.timer.requires/* \
                 "$dir"/tsm-guard-rollback-*.service.requires/* \
                 "$dir"/tsm-guard-rollback-*.timer.requires/* \
                 "$dir"/tsm-guard-rollback.service.wants/* \
                 "$dir"/tsm-guard-rollback.timer.wants/* \
                 "$dir"/tsm-.service.wants/* \
                 "$dir"/tsm-guard-.service.wants/* \
                 "$dir"/tsm-.timer.wants/* \
                 "$dir"/tsm-guard-.timer.wants/* \
                 "$dir"/tsm-guard-rollback-*.service.wants/* \
                 "$dir"/tsm-guard-rollback-*.timer.wants/* \
                 "$dir"/tsm-guard-rollback.service.upholds/* \
                 "$dir"/tsm-guard-rollback.timer.upholds/* \
                 "$dir"/tsm-.service.upholds/* \
                 "$dir"/tsm-guard-.service.upholds/* \
                 "$dir"/tsm-.timer.upholds/* \
                 "$dir"/tsm-guard-.timer.upholds/* \
                 "$dir"/tsm-guard-rollback-*.service.upholds/* \
                 "$dir"/tsm-guard-rollback-*.timer.upholds/*; do
      if [[ -e $entry || -L $entry ]]; then
        _tsm_guard_poison_note "$entry（named 依赖目录条目强加依赖）"
        found=0
      fi
    done
    # 异名 target/任意 unit 依赖链接指向本项目 unit
    for dep_dir in "$dir"/*.wants "$dir"/*.requires "$dir"/*.upholds; do
      [[ -d $dep_dir ]] || continue
      for entry in "$dep_dir"/*; do
        [[ -e $entry || -L $entry ]] || continue
        if ((include_enable == 0)); then
          case $entry in
            "$unit_dir/multi-user.target.wants/tsm-guard-rollback.service"|\
            "$unit_dir/timers.target.wants/tsm-guard-rollback.timer")
              continue ;;
          esac
        fi
        # 条目名本身先判、再叠加符号链接链到尾指向
        # 本项目（第十八轮 2a + 第十九轮 3：条目名是
        # 本项目名而链指向他人/悬空/成环同样计残留，
        # systemd 按条目名建依赖，uninstall 不假成功）
        if _tsm_guard_path_refs_tsm_name "$entry"; then
          _tsm_guard_poison_note "$entry（依赖链接指向本项目 unit）"
          found=0
        fi
      done
    done
    # 通用触发面（第十七轮低危 + 第十九轮 4 +
    # 第二十轮中危 2/3）：异名 socket/path/timer/
    # target/slice 本体与 drop-in、类型层 drop-in
    # 触发键指向本项目，异名别名 symlink/硬链接/
    # 拷贝指向或等同本项目
    if _tsm_guard_generic_trigger_present_in_dir "$dir" \
        "$unit_dir"; then
      [[ -n $_TSM_GUARD_POISON_REASON ]] ||
        _tsm_guard_poison_note "$dir（通用触发面：异名 unit/drop-in 指向本项目）"
      found=0
    fi
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")"
  return $found
}

# 按文件名排序路径（systemd drop-in 按文件名词典序合并，
# 后者覆盖前者；同名文件只认最高优先级目录那份）。
_tsm_guard_sort_paths_by_basename() { # 路径...
  local -a sorted=() next=()
  local item existing inserted
  for item in "$@"; do
    next=()
    inserted=0
    if ((${#sorted[@]} > 0)); then
      for existing in "${sorted[@]}"; do
        if ((inserted == 0)) &&
           [[ ${item##*/} < ${existing##*/} ]]; then
          next+=("$item")
          inserted=1
        fi
        next+=("$existing")
      done
    fi
    ((inserted)) || next+=("$item")
    sorted=("${next[@]}")
  done
  if ((${#sorted[@]} > 0)); then
    printf '%s\n' "${sorted[@]}"
  fi
}

# manager 配置文件全集（第十三轮 3 + 第十四轮 5）：
# system.conf 主文件按 systemd 优先级取首个存在者
# （/etc > /run > /usr/local/lib > /usr/lib > /lib），
# system.conf.d drop-in 同名只认最高优先级那份（指向
# /dev/null 的同名文件 mask 低优先级同名文件，空文件
# 同理覆盖），其余按文件名词典序合并。测试模式映射到
# 状态目录 systemd/system.conf(.d)。
_tsm_guard_manager_conf_files() { # unit_dir
  local unit_dir=$1 conf dir base
  local -A seen=()
  local -a effective=() dropin_dirs=()
  if tsm_test_mode; then
    [[ -e $unit_dir/system.conf || -L $unit_dir/system.conf ]] &&
      printf '%s\n' "$unit_dir/system.conf"
    dropin_dirs=("$unit_dir/system.conf.d")
  else
    for conf in /etc/systemd/system.conf /run/systemd/system.conf \
                /usr/local/lib/systemd/system.conf \
                /usr/lib/systemd/system.conf \
                /lib/systemd/system.conf; do
      if [[ -e $conf || -L $conf ]]; then
        printf '%s\n' "$conf"
        break
      fi
    done
    dropin_dirs=(/etc/systemd/system.conf.d
                 /run/systemd/system.conf.d
                 /usr/local/lib/systemd/system.conf.d
                 /usr/lib/systemd/system.conf.d
                 /lib/systemd/system.conf.d)
  fi
  for dir in "${dropin_dirs[@]}"; do
    for conf in "$dir"/*.conf; do
      [[ -e $conf || -L $conf ]] || continue
      base=${conf##*/}
      [[ -n ${seen[$base]+x} ]] && continue
      seen[$base]=1
      effective+=("$conf")
    done
  done
  if ((${#effective[@]} > 0)); then
    _tsm_guard_sort_paths_by_basename "${effective[@]}"
  fi
}

# 一个全局 drop-in 作用域的合并判定（第十四轮 4/5）：
# 同名文件只认最高优先级目录那份（mask/空文件覆盖低
# 优先级同名危险文件，不误报），有效文件按文件名词典序
# 收集合并后判定（后值覆盖/空值重置跨文件同样生效）；
# 有效文件与其所在目录逐个查属主/mode/符号链接目标
# 信任，任一不信任判危险。返回 0=危险，1=安全。
_tsm_guard_dropin_scope_dangerous() { # kind 子目录 unit_dir
  ((_TSM_GUARD_POISON_AGGREGATE)) ||
    _TSM_GUARD_POISON_REASON=""
  local kind=$1 subdir=$2 unit_dir=$3
  local dir conf base used already sorted
  local -A seen=()
  local -a effective=() dirs_used=()
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    # 空目录/祖先信任（第十五轮中危 6）：无文件也查，
    # 777 空作用域目录判危险。
    if ! _tsm_guard_dir_chain_trusted "$dir/$subdir" "$dir"; then
      _tsm_guard_poison_note "$dir/$subdir（目录/祖先属主或权限不信任）"
      return 0
    fi
    for conf in "$dir/$subdir"/*.conf; do
      [[ -e $conf || -L $conf ]] || continue
      base=${conf##*/}
      [[ -n ${seen[$base]+x} ]] && continue
      seen[$base]=1
      effective+=("$conf")
      already=0
      if ((${#dirs_used[@]} > 0)); then
        for used in "${dirs_used[@]}"; do
          [[ $used == "$dir/$subdir" ]] && already=1
        done
      fi
      ((already)) || dirs_used+=("$dir/$subdir")
    done
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")"
  ((${#effective[@]} == 0)) && return 1
  for dir in "${dirs_used[@]}"; do
    if ! _tsm_guard_global_dir_trusted "$dir"; then
      _tsm_guard_poison_note "$dir（drop-in 目录属主/mode 不信任）"
      return 0
    fi
  done
  _tsm_guard_dropin_reset
  sorted=$(_tsm_guard_sort_paths_by_basename "${effective[@]}")
  while IFS= read -r conf; do
    [[ -n $conf ]] || continue
    if ! _tsm_guard_global_file_trusted "$conf"; then
      _tsm_guard_poison_note "$conf（属主/mode/符号链接不信任）"
      return 0
    fi
    ((_TSM_GUARD_GLOBAL_FILE_MASKED)) && continue
    if ! _tsm_guard_dropin_collect "$conf" "$kind"; then
      _tsm_guard_poison_note "$conf（格式异常或未知键，fail-closed）"
      return 0
    fi
  done <<<"$sorted"
  _tsm_guard_dropin_evaluate "$kind"
}

# manager 层合并判定：system.conf 主文件先收集，
# system.conf.d 有效 drop-in 按文件名序随后合并覆盖；
# 文件/目录信任同全局 drop-in。返回 0=危险，1=安全。
_tsm_guard_manager_scope_dangerous() { # unit_dir
  ((_TSM_GUARD_POISON_AGGREGATE)) ||
    _TSM_GUARD_POISON_REASON=""
  local unit_dir=$1 conf dir
  local -a files=() conf_dirs=()
  if tsm_test_mode; then
    conf_dirs=("$unit_dir/system.conf.d")
  else
    conf_dirs=(/etc/systemd/system.conf.d
               /run/systemd/system.conf.d
               /usr/local/lib/systemd/system.conf.d
               /usr/lib/systemd/system.conf.d
               /lib/systemd/system.conf.d)
  fi
  # 空 system.conf.d/祖先信任同查（第十五轮中危 6）
  for dir in "${conf_dirs[@]}"; do
    if ! _tsm_guard_dir_chain_trusted "$dir"; then
      _tsm_guard_poison_note "$dir（目录/祖先属主或权限不信任）"
      return 0
    fi
  done
  while IFS= read -r conf; do
    [[ -n $conf ]] && files+=("$conf")
  done <<<"$(_tsm_guard_manager_conf_files "$unit_dir")"
  ((${#files[@]} == 0)) && return 1
  for conf in "${files[@]}"; do
    dir=${conf%/*}
    case $dir in
      */system.conf.d)
        if ! _tsm_guard_global_dir_trusted "$dir"; then
          _tsm_guard_poison_note "$dir（drop-in 目录属主/mode 不信任）"
          return 0
        fi ;;
    esac
  done
  _tsm_guard_dropin_reset
  for conf in "${files[@]}"; do
    if ! _tsm_guard_global_file_trusted "$conf"; then
      _tsm_guard_poison_note "$conf（属主/mode/符号链接不信任）"
      return 0
    fi
    ((_TSM_GUARD_GLOBAL_FILE_MASKED)) && continue
    if ! _tsm_guard_dropin_collect "$conf" manager; then
      _tsm_guard_poison_note "$conf（格式异常或未知键，fail-closed）"
      return 0
    fi
  done
  _tsm_guard_dropin_evaluate manager
}

# 相关 target 清单（第十六轮 H1 + 第十七轮中危 3）：
# boot service/timer 的拉起链（multi-user/graphical/
# basic/sysinit/timers/sockets/paths/slices）、开机事务
# 中排序/依赖经过的 target（network-pre/network/
# network-online、local-fs-pre/local-fs、remote-fs-pre/
# remote-fs、cryptsetup(-pre)/remote-cryptsetup、
# veritysetup(-pre)/remote-veritysetup、
# integritysetup(-pre)、swap、time-set/time-sync、
# nss-lookup/nss-user-lookup、getty(-pre)/machines、
# boot-complete/first-boot-complete），以及 rescue/
# emergency/shutdown——后三者的 drop-in/依赖同样能
# 连带冲突或阻断正常 target 激活，一并扫描。
# system-update/initrd 系列不在清单内：前者是离线升级
# 专用事务、后者是 initramfs 阶段事务，二者被毒化不
# 阻断正常开机拉起链，纳入只会误报发行版原件
# （initrd-*.target.wants 等），文档侧披露此边界。
# default.target 与 slice 另行处理（别名/父 slice
# 语义不同）。
_tsm_guard_related_targets() {
  printf '%s\n' multi-user graphical basic sysinit timers \
    sockets paths slices network-online network network-pre \
    local-fs local-fs-pre remote-fs remote-fs-pre \
    cryptsetup cryptsetup-pre remote-cryptsetup \
    veritysetup veritysetup-pre remote-veritysetup \
    integritysetup integritysetup-pre swap \
    time-sync time-set nss-lookup nss-user-lookup \
    getty getty-pre machines boot-complete \
    first-boot-complete rescue emergency shutdown
}

# unit 名的连字符累积前缀层基名（第十七轮 H1）：
# foo-bar-baz.service 的 drop-in/依赖目录层级含
# foo-.service 与 foo-bar-.service 两层前缀，
# multi-user.target 含 multi-.target 一层。逐行输出
# 前缀基名（不含精确名与类型名本身）。
_tsm_guard_unit_prefix_bases() { # unit 名
  local unit=$1 stem ext prefix="" rest part
  stem=${unit%.*} ext=${unit##*.}
  [[ $stem == *-* && $ext != "$unit" ]] || return 0
  rest=$stem
  while [[ $rest == *-* ]]; do
    part=${rest%%-*}
    [[ -n $part ]] || break
    prefix+="$part-"
    printf '%s.%s\n' "$prefix" "$ext"
    rest=${rest#*-}
    [[ -n $rest ]] || break
  done
}

# 冲突 unit 名单（第十八轮 3/4 + 第十九轮 2）：与
# 正常开机事务冲突、被 Wants/Requires/Upholds 拉
# 起即连带停止/隔离正常 target 的 unit——相关
# target 清单中的 rescue/emergency/shutdown，加
# 上同类电源/隔离 target（reboot/poweroff/halt/
# kexec/ctrl-alt-del/exit 与 suspend/hibernate
# 系列），以及直接执行电源/隔离动作的 service
# （systemd-poweroff/reboot/halt/kexec/suspend/
# hibernate 系列与 emergency/rescue.service，
# 经 .wants/.upholds 拉起同样关机/进救援）。
# 第二十轮中危 4 补：soft-reboot.target 与
# systemd-soft-reboot.service（用户空间软重启，
# 拉起即停正常事务重启用户空间）、systemd-exit.
# service（exit.target 的执行体，拉起即退出
# PID1 会话事务）、umount.target（关机末段卸载
# 全部文件系统，拉进开机链即卸载根/数据盘）、
# runlevel0/1/6.target 别名名（发行版别名分别
# 指向 poweroff/rescue/reboot，.wants 条目名与
# target.d Wants= 写别名名同样拉起冲突事务，
# 条目名先判不靠链尾解析）。final.target（关机
# 最终阶段，Conflicts 正常 unit 且其 wants 含
# umount 类末段动作）、sleep.target（suspend/
# hibernate 事务的睡眠阶段，拉起执行 pre-sleep
# 钩子并与正常事务冲突）、factory-reset.target
# （拉起执行出厂重置、擦除数据）评估后一并纳入
# 冲突集：三者都不是正常开机链成员，管理员在
# .wants/target.d Wants= 拉起它们没有合法开机
# 用途，误报面小于漏检面。multi-user/graphical
# 等正常拉起 target 与 runlevel2/3/4/5 别名不
# 在此列，.wants/.upholds 普通条目与 vendor
# 同名 .requires 豁免不误报。返回 0=冲突。
_tsm_guard_conflict_unit_name() { # unit 名
  local name
  name=$(_tsm_guard_dep_value_decode "$1")
  case $name in
    shutdown.target|reboot.target|poweroff.target|\
    halt.target|kexec.target|rescue.target|\
    emergency.target|ctrl-alt-del.target|exit.target|\
    suspend.target|hibernate.target|\
    hybrid-sleep.target|suspend-then-hibernate.target|\
    soft-reboot.target|umount.target|final.target|\
    sleep.target|factory-reset.target|\
    runlevel0.target|runlevel1.target|runlevel6.target|\
    systemd-poweroff.service|systemd-reboot.service|\
    systemd-halt.service|systemd-kexec.service|\
    systemd-suspend.service|systemd-hibernate.service|\
    systemd-hybrid-sleep.service|\
    systemd-suspend-then-hibernate.service|\
    systemd-soft-reboot.service|systemd-exit.service|\
    emergency.service|rescue.service)
      return 0 ;;
    *) return 1 ;;
  esac
}

# vendor/generator 目录 .requires 条目豁免（第十七轮
# H1 收窄 + 第十八轮 4 再收窄）：不再整目录豁免。
# 仅精确名/别名层
# （class=exact|alias）的条目可豁免，类型层
# （service.requires 等）与前缀层（multi-.target.
# requires 等）条目在任何目录都判危险——发行版/
# 生成器没有合法理由在那两层放 .requires。
# 豁免须同时满足（第十八轮 4 + 第十九轮 2/3）：
# 条目名先判、与解析后 basename 都不在冲突 unit
# denylist 内（电源/emergency/rescue 类 service
# 同样不豁免）、解析后
# basename 与条目名一致、解析路径位于 generator
# 输出目录或 vendor 目录内——同名外部文件（如
# generator 条目指向 /opt/foo.mount、vendor 条目
# 指向管理员目录同名文件）不豁免，悬空链接、指向
# /dev/null（mask）、改名链接同样照判，都会让
# target 因依赖失败/冲突不激活。解析路径与条目
# 所在依赖目录的父目录同处一地（生成器/vendor 的
# ../<name> 相对链接形态）等价于落在该搜索目录
# 内，测试 fixture 以此构造合法形态。
# generator 输出目录豁免还须基名是文件系统/加密
# 类 target 且条目是生成器合法产物形态
# （*.mount/*.automount/*.swap 与
# systemd-{cryptsetup,veritysetup,integritysetup,
# fsck}@*.service，如 fstab generator 的
# local-fs.target.requires/*.mount）；evil.service
# 之类照判。返回 0=豁免，1=不豁免。
_tsm_guard_requires_entry_exempt() { # 目录 基名 条目 class
  local dir=$1 base=$2 entry=$3 class=$4 resolved name
  local entry_parent canon_parent resolved_dir
  case $class in
    exact|alias) ;;
    *) return 1 ;;
  esac
  name=${entry##*/}
  _tsm_guard_conflict_unit_name "$name" && return 1
  resolved=$(readlink -f -- "$entry" 2>/dev/null) ||
    return 1
  [[ -n $resolved && -f $resolved &&
     $resolved != /dev/null ]] || return 1
  [[ ${resolved##*/} == "$name" ]] || return 1
  _tsm_guard_conflict_unit_name "${resolved##*/}" &&
    return 1
  resolved_dir=${resolved%/*}
  [[ -n $resolved_dir ]] || resolved_dir=/
  entry_parent=${entry%/*}
  entry_parent=${entry_parent%/*}
  [[ -n $entry_parent ]] || entry_parent=/
  canon_parent=$(readlink -f -- "$entry_parent" \
    2>/dev/null) || canon_parent=$entry_parent
  case $resolved_dir in
    /usr/lib/systemd/system|/lib/systemd/system|\
    /run/systemd/generator.early|/run/systemd/generator|\
    /run/systemd/generator.late)
      ;;
    *)
      [[ $resolved_dir == "$canon_parent" ]] || return 1
      ;;
  esac
  case $dir in
    /usr/lib/systemd/system|/lib/systemd/system)
      return 0
      ;;
    /run/systemd/generator.early|/run/systemd/generator|\
    /run/systemd/generator.late)
      case $base in
        local-fs.target|remote-fs.target|cryptsetup.target|\
        remote-cryptsetup.target|veritysetup.target|\
        remote-veritysetup.target|integritysetup.target|\
        swap.target) ;;
        *) return 1 ;;
      esac
      case $name in
        *.mount|*.automount|*.swap|\
        systemd-cryptsetup@*.service|\
        systemd-veritysetup@*.service|\
        systemd-integritysetup@*.service|\
        systemd-fsck@*.service|systemd-fsck-root.service)
          return 0 ;;
        *) return 1 ;;
      esac
      ;;
    *) return 1 ;;
  esac
}

# 单个基名的依赖目录判定（第十七轮 H1 + 第十八轮
# 3 + 第十九轮 2/3）：.requires 任一条目是
# Requires 等价物——依赖失败即该 unit/target/
# slice 不激活、bootcheck 无从拉起，判危险
# （vendor/generator 合法条目豁免见上）；.wants
# 是正常 enable 机制（multi-user.target.wants 等
# 的 enable 链接与管理员普通拉起都是合法形态），
# 普通条目不全判，.upholds 普通条目同理；但两类
# 的冲突 unit 条目（multi-user.target.wants/
# emergency.target、service.wants/systemd-
# poweroff.service 等，条目名先判、再叠加链接链
# 到尾的 basename，悬空/成环/改名指向他人同样
# 按条目名判）与 drop-in Wants=/Upholds= 冲突
# unit 同口径判危险——把冲突事务拉进正常开机链
# 会连带停止/隔离正常事务。异名链接指向本项目
# 由 named 检查认。三类依赖目录本身纳入链信任：
# 777 空目录谁都能塞条目，判不就位（可信空目录
# 不计），目录信任不分 vendor/generator。
# 返回 0=危险，1=安全。
_tsm_guard_dep_base_dangerous() { # 目录 基名 class
  local dir=$1 base=$2 class=$3 suffix dep_dir entry
  local resolved
  for suffix in wants requires upholds; do
    dep_dir=$dir/$base.$suffix
    if [[ -e $dep_dir || -L $dep_dir ]]; then
      _tsm_guard_dir_chain_trusted "$dep_dir" "$dir" ||
        return 0
    fi
  done
  for entry in "$dir/$base.requires"/*; do
    [[ -e $entry || -L $entry ]] || continue
    _tsm_guard_requires_entry_exempt "$dir" "$base" \
      "$entry" "$class" && continue
    return 0
  done
  for suffix in wants upholds; do
    for entry in "$dir/$base.$suffix"/*; do
      [[ -e $entry || -L $entry ]] || continue
      # 条目名先判（第十九轮 3），再叠加链跟随
      _tsm_guard_conflict_unit_name "${entry##*/}" &&
        return 0
      [[ -L $entry ]] || continue
      resolved=$(readlink -f -- "$entry" 2>/dev/null) ||
        resolved=""
      if [[ -n $resolved ]] &&
         _tsm_guard_conflict_unit_name "${resolved##*/}"; then
        return 0
      fi
    done
  done
  return 1
}

# 别名指向的规范 unit 分类（第十七轮 H1 + 第二十轮
# 中危 5）：相关 target/default.target 归 target，
# system.slice/-.slice 归 slice，特殊 unit -.mount
# 归 mount、init.scope 归 scope（别名指向它们时其
# 精确名 .d/依赖目录按对应 kind 检查），本项目
# unit 归 tsm；其余不相关返回 1。
_tsm_guard_alias_canonical_kind() { # 规范 unit 名
  local name=$1 target
  case $name in
    default.target) printf 'target'; return 0 ;;
    system.slice|-.slice) printf 'slice'; return 0 ;;
    -.mount) printf 'mount'; return 0 ;;
    init.scope) printf 'scope'; return 0 ;;
    tsm-guard-rollback.service|tsm-guard-rollback.timer|\
    tsm-guard-rollback.socket|tsm-guard-rollback.path)
      printf 'tsm'; return 0 ;;
    *.target)
      while IFS= read -r target; do
        if [[ $name == "$target.target" ]]; then
          printf 'target'
          return 0
        fi
      done <<<"$(_tsm_guard_related_targets)"
      ;;
  esac
  return 1
}

# 相关 target/slice/default 依赖目录三层补全
# （第十六轮 H1 + 中危 3 + 第十七轮 H1 + 第十九轮
# 1/2 + 第二十轮中危 5）：精确层（相关 target/
# default/system.slice/-.slice/-.mount/init.scope
# 的 .requires/.wants/.upholds）、类型层
# （service/timer/target/slice/socket/path/mount/
# automount/swap/device/scope.requires 等，作用
# 于该类型全部 unit，含 boot service/timer、全部
# 相关 target/slice 与 local-fs 事务中的 mount/
# automount/swap/device——mount.requires/
# emergency.target 能把 emergency 拉进 local-fs
# 事务）、前缀层（multi-.target.
# requires、network-.target.requires、
# local-fs-.target.requires、system-.slice.requires
# 等连字符累积前缀），三层目录信任同步覆盖。
# 别名层：扫描各搜索目录中指向相关 target/default/
# slice/本项目 unit 的别名 symlink（如发行版
# runlevel3.target -> multi-user.target），查其
# 精确名与别名前缀层的 .d drop-in（target/slice
# 别名按对应 kind 值感知判定，tsm 别名 .d 任一
# conf 判危险，与精确名口径一致）与
# .requires/.wants/.upholds 依赖目录（.requires
# 条目判危险、.wants/.upholds 普通条目不全判只查
# 信任与冲突条目，
# tsm 别名精确层三类条目任一判危险，与本项目
# unit 本身口径一致）。别名本身指向相关 target
# 是发行版正常形态不判；指向本项目的别名由
# named 通用触发扫描判。返回 0=危险，1=安全。
_tsm_guard_global_dep_dirs_dangerous() { # unit_dir
  local unit_dir=$1 dir base target name kind ext conf
  local suffix entry prefix_base
  local -a dirs=() exact_bases=() other_bases=()
  local -A seen=() alias_kind=()
  while IFS= read -r dir; do
    [[ -n $dir ]] && dirs+=("$dir")
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")"
  while IFS= read -r target; do
    [[ -n $target ]] && exact_bases+=("$target.target")
  done <<<"$(_tsm_guard_related_targets)"
  # 第二十轮中危 5：-.mount（根挂载）/init.scope
  # （PID1 scope）特殊 unit 精确层与 system.slice/
  # -.slice 同口径：.requires 任一条目、.wants/
  # .upholds 冲突条目、目录信任同查。
  exact_bases+=(default.target system.slice -.slice \
                -.mount init.scope)
  for base in "${exact_bases[@]}"; do
    seen[$base]=1
  done
  # 类型层 + 前缀层（去重，且不与精确层重复）；
  # system.slice 的前缀层是 system-.slice（与既有
  # system-.slice.d drop-in 层同理，单段名无连字符
  # 累积前缀，须显式补）
  for base in service timer target slice socket path \
              mount automount swap device scope \
              system-.slice; do
    [[ -n ${seen[$base]+x} ]] && continue
    seen[$base]=1
    other_bases+=("$base")
  done
  for base in "${exact_bases[@]}"; do
    while IFS= read -r prefix_base; do
      [[ -n $prefix_base ]] || continue
      [[ -n ${seen[$prefix_base]+x} ]] && continue
      seen[$prefix_base]=1
      other_bases+=("$prefix_base")
    done <<<"$(_tsm_guard_unit_prefix_bases "$base")"
  done
  for dir in "${dirs[@]}"; do
    for base in "${exact_bases[@]}"; do
      _tsm_guard_dep_base_dangerous "$dir" "$base" exact &&
        return 0
    done
    if ((${#other_bases[@]} > 0)); then
      for base in "${other_bases[@]}"; do
        _tsm_guard_dep_base_dangerous "$dir" "$base" other &&
          return 0
      done
    fi
  done
  # 别名层发现：同名别名只认最高优先级目录那份
  # （搜索顺序即 dirs 顺序），规范名本身与 window
  # 名不算别名（整文件覆盖/window glob 另查）。
  for dir in "${dirs[@]}"; do
    for entry in "$dir"/*.target "$dir"/*.service \
                 "$dir"/*.timer "$dir"/*.socket \
                 "$dir"/*.path "$dir"/*.slice \
                 "$dir"/*.mount "$dir"/*.automount \
                 "$dir"/*.swap "$dir"/*.device \
                 "$dir"/*.scope; do
      [[ -L $entry ]] || continue
      name=${entry##*/}
      [[ -n ${alias_kind[$name]+x} ]] && continue
      case $name in
        default.target|system.slice|-.slice|\
        -.mount|init.scope|\
        tsm-guard-rollback.service|tsm-guard-rollback.timer|\
        tsm-guard-rollback.socket|tsm-guard-rollback.path|\
        tsm-guard-rollback-window-*.service|\
        tsm-guard-rollback-window-*.timer)
          alias_kind[$name]=skip
          continue ;;
      esac
      # 别名分类解析路径口径（第十八轮 1）：链跟随
      # 到尾（foo.target -> runlevel3.target ->
      # multi-user.target）后，解析路径须落在搜索
      # 目录全集内且 basename 为规范名才算别名；
      # 指向搜索路径外同名伪造文件（/opt/multi-user.
      # target）不是相关 target 的别名，不按
      # basename 口径分类。
      target=$(readlink -f -- "$entry" 2>/dev/null) ||
        target=""
      kind=""
      if [[ -n $target ]] &&
         _tsm_guard_resolved_in_search_dirs "$target" \
           "$unit_dir"; then
        kind=$(_tsm_guard_alias_canonical_kind \
          "${target##*/}") || kind=""
      fi
      if [[ -n $kind ]]; then
        alias_kind[$name]=$kind
      else
        alias_kind[$name]=skip
      fi
    done
  done
  ((${#alias_kind[@]} == 0)) && return 1
  for name in "${!alias_kind[@]}"; do
    kind=${alias_kind[$name]}
    [[ $kind == skip ]] && continue
    ext=${name##*.}
    # 别名精确名 .d drop-in
    if [[ $kind == tsm ]]; then
      for dir in "${dirs[@]}"; do
        if [[ -e $dir/$name.d || -L $dir/$name.d ]]; then
          _tsm_guard_dir_chain_trusted "$dir/$name.d" \
            "$dir" || return 0
        fi
        for conf in "$dir/$name.d"/*.conf; do
          [[ -e $conf || -L $conf ]] && return 0
        done
      done
    else
      # 别名文件类型决定 .d 作用域 kind（foo.mount
      # 别名指向相关 target 时，foo.mount.d 的
      # [Mount]/[Unit] 按 mount kind 判定，第十九轮 1）
      local exact_kind=$kind
      case $ext in
        socket|path|mount|automount|swap|device|scope)
          exact_kind=$ext ;;
      esac
      _tsm_guard_dropin_scope_dangerous "$exact_kind" \
        "$name.d" "$unit_dir" && return 0
    fi
    # 别名前缀层 .d drop-in（各类型别名按自身
    # 类型 kind 值感知判定，第十九轮 1 补全）
    while IFS= read -r prefix_base; do
      [[ -n $prefix_base ]] || continue
      kind=$ext
      _tsm_guard_dropin_scope_dangerous "$kind" \
        "$prefix_base.d" "$unit_dir" && return 0
    done <<<"$(_tsm_guard_unit_prefix_bases "$name")"
    kind=${alias_kind[$name]}
    # 别名精确层 + 前缀层依赖目录
    local -a alias_bases=("$name")
    while IFS= read -r prefix_base; do
      [[ -n $prefix_base ]] && alias_bases+=("$prefix_base")
    done <<<"$(_tsm_guard_unit_prefix_bases "$name")"
    for base in "${alias_bases[@]}"; do
      for dir in "${dirs[@]}"; do
        if [[ $base == "$name" && $kind != tsm ]]; then
          _tsm_guard_dep_base_dangerous "$dir" "$base" \
            alias && return 0
        else
          _tsm_guard_dep_base_dangerous "$dir" "$base" \
            other && return 0
        fi
        # tsm 别名精确层 .wants/.upholds 条目任一危险
        if [[ $base == "$name" && $kind == tsm ]]; then
          for suffix in wants upholds; do
            for entry in "$dir/$base.$suffix"/*; do
              [[ -e $entry || -L $entry ]] && return 0
            done
          done
        fi
      done
    done
  done
  return 1
}

# generator 可执行目录链信任（第十六轮中危 3）：777 空
# generator 目录谁都能塞同名 generator 下次开机生成
# 遮蔽 unit，判不就位；目录不存在时查最近祖先（可写
# 祖先能新建该目录同理）。测试模式默认无目录，测试
# 可覆写 _tsm_guard_systemd_generator_dirs 注入 fixture。
# 只计全局层在位判定，不计残留（不是本项目留下的）。
# 返回 0=危险，1=安全。
_tsm_guard_generator_dirs_dangerous() {
  local dir
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    _tsm_guard_dir_chain_trusted "$dir" || return 0
  done <<<"$(_tsm_guard_systemd_generator_dirs)"
  return 1
}

# slice/target/-.mount 整文件覆盖/mask 与
# default.target 指向（第十四轮 3 + 第十五轮中危
# 2/6 + 第二十一轮中危 2）：system.slice/
# multi-user.target/-.mount 等整文件出现在高优先级
# 目录（vendor 目录 /usr/lib、/lib 与 generator.late
# 除外，那里是发行版原件；/usr/local/lib/systemd/
# system 是管理员本地 unit 目录，优先级高于
# /usr/lib，纳入检查）即覆盖发行版定义——内容可把
# slice 资源压死、把 target 依赖改掉，指向
# /dev/null 更是 mask 使 target/slice 永不激活，
# boot service/timer 的 WantedBy 无从拉起，一律判
# 不就位，不逐项解析整文件内容。-.mount（根挂载）
# 整文件真被 systemd 加载、[Unit] Requires= 真生效
# （第二十一轮 probe 实测，Requires=missing.service
# 即阻断 local-fs 事务），与 slice/target 同列名单；
# 唯 generator 输出目录（generator.early/generator/
# generator.late）内的 -.mount 是 fstab generator
# 的合法产物（每开机生成根挂载 unit），该目录内
# 不计整文件覆盖，否则正常系统恒判不就位——
# generator 目录本身的信任与生成器落点另查。
# init.scope 整文件则确为惰性（probe 实测 PID1
# scope 不从文件加载、Requires 不生效），保持排除
# 不入名单，其 drop-in/依赖目录面仍照查。
# default.target 在高优先级目录是 set-default 的
# 正常落点，只核对指向：符号链接链跟随到尾后，
# 解析路径须落在搜索目录全集内且 basename 为
# multi-user.target/graphical.target（graphical 拉起
# multi-user，第十八轮 1 解析路径口径——指向搜索
# 路径外同名伪造文件内容可藏 Requires=missing，
# 只比 basename 会判安全），指向 rescue/emergency/
# 自定义//dev/null 或整文件形态判不就位；生产模式
# 链接还须 root 所有。
# 测试模式 fixture 目录即高优先级目录，可直接构造。
# 返回 0=危险，1=安全。
_tsm_guard_global_units_dangerous() { # unit_dir
  local unit_dir=$1 dir name target base owner default_seen=0
  local -a names=(system.slice -.slice -.mount)
  while IFS= read -r target; do
    [[ -n $target ]] && names+=("$target.target")
  done <<<"$(_tsm_guard_related_targets)"
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    # 搜索目录链信任（第十五轮中危 6）：可写搜索目录能
    # 新建 slice/target 覆盖或 default.target，判危险。
    _tsm_guard_dir_chain_trusted "$dir" || return 0
    case $dir in
      /usr/lib/systemd/system|/lib/systemd/system|\
      /run/systemd/generator.late)
        continue ;;
    esac
    for name in "${names[@]}"; do
      # generator 输出目录内的 -.mount 是 fstab
      # generator 合法产物，不计整文件覆盖（第二十
      # 一轮中危 2）；其余目录 -.mount 整文件照判。
      if [[ $name == -.mount ]]; then
        case $dir in
          /run/systemd/generator.early|\
          /run/systemd/generator|\
          /run/systemd/generator.late|\
          */systemd/generator.early|\
          */systemd/generator|\
          */systemd/generator.late)
            continue
            ;;
        esac
      fi
      [[ -e $dir/$name || -L $dir/$name ]] && return 0
    done
    # default.target 只认最高优先级那份（systemd 首个
    # 命中生效），低优先级同名链接不误报
    if ((default_seen)); then
      continue
    fi
    if [[ -L $dir/default.target ]]; then
      default_seen=1
      owner=$(stat -c '%u' -- "$dir/default.target" \
        2>/dev/null) || return 0
      if ! tsm_test_mode && [[ $owner != 0 ]]; then
        return 0
      fi
      target=$(readlink -f -- "$dir/default.target" \
        2>/dev/null) || return 0
      [[ -n $target ]] || return 0
      base=${target##*/}
      case $base in
        multi-user.target|graphical.target) ;;
        *) return 0 ;;
      esac
      _tsm_guard_resolved_in_search_dirs "$target" \
        "$unit_dir" || return 0
    elif [[ -e $dir/default.target ]]; then
      return 0
    fi
  done <<<"$(_tsm_guard_systemd_check_dirs "$unit_dir")"
  return 1
}

# 全局层危险覆盖（第十三轮 3/4 + 第十四轮 3/4/5 +
# 第十六轮 H1/中危 3 + 第十七轮 H1/中危 3 + 第十九
# 轮 1）：类型 drop-in（service.d/timer.d/target.d/
# socket.d/path.d/mount.d/automount.d/swap.d/
# device.d/scope.d，类型层 [Unit] Requires= 等对
# 该类型全部 unit 生效，mount.d 的 Requires=
# emergency.target 能把 emergency 拉进 local-fs
# 事务）、slice 层
# （slice.d/system.slice.d/-.slice.d/system-.slice.d，
# boot/window service 默认在 system.slice，父 slice
# -.slice）、相关 target 层（_tsm_guard_related_targets
# 各 .target.d，含开机事务 target 与 rescue/emergency/
# shutdown；另 default.target.d 与按 target 名连字符
# 累积前缀生成的前缀目录，如 multi-user 的
# multi-.target.d、network-online 的 network-.target.d、
# local-fs-pre 的 local-.target.d 与 local-fs-.target.d
# 两层——systemd 对 foo-bar.target 合并 target.d、
# foo-.target.d、foo-bar.target.d 三层，漏任一层即漏
# 毒化面）与 manager 层 system.conf(.d) 各作用域合并
# 判定，另查 slice/target 整文件覆盖/mask、
# default.target 指向、依赖目录精确/类型/前缀/别名
# 三层（.requires 条目与目录信任）、generator 目录
# 信任。
# 只在 unit 在位判定（boot_units_ok/install/start_timer
# poison 复检）时核对，不计入残留（第十二轮中危 6）：
# 全局层不是本项目留下的东西，unit 删净后无从毒化。
_tsm_guard_boot_type_dropins_dangerous() { # unit_dir
  _tsm_guard_scan_cached "type"$'\x1f'"$1" \
    _tsm_guard_boot_type_dropins_dangerous_impl "$1"
}

_tsm_guard_boot_type_dropins_dangerous_impl() {
  local unit_dir=$1 target subdir prefix_base found=1
  local -A seen_subdir=()
  # 多毒全报（第二十七轮低危）：不短路，全部作用域扫完
  # 累积肇事定位（干净时本就全扫；有毒时多扫其余作用域
  # 换一次报全，扫描结果有缓存兜底性能）。
  local saved_aggregate=$_TSM_GUARD_POISON_AGGREGATE
  _TSM_GUARD_POISON_AGGREGATE=1
  _tsm_guard_global_units_dangerous "$unit_dir" && found=0
  _tsm_guard_dropin_scope_dangerous service service.d \
    "$unit_dir" && found=0
  _tsm_guard_dropin_scope_dangerous timer timer.d \
    "$unit_dir" && found=0
  _tsm_guard_dropin_scope_dangerous target target.d \
    "$unit_dir" && found=0
  _tsm_guard_dropin_scope_dangerous target default.target.d \
    "$unit_dir" && found=0
  # 第十九轮 1：其余类型层 drop-in 作用域补全，
  # kind 与目录类型对应（device 无专属段，只评
  # [Unit]/[Install]）
  for subdir in socket.d path.d mount.d automount.d \
                swap.d device.d scope.d; do
    _tsm_guard_dropin_scope_dangerous "${subdir%.d}" \
      "$subdir" "$unit_dir" && found=0
  done
  for subdir in slice.d system.slice.d -.slice.d \
                system-.slice.d; do
    _tsm_guard_dropin_scope_dangerous slice "$subdir" \
      "$unit_dir" && found=0
  done
  # 第二十轮中危 5：特殊 unit 精确层 drop-in 与
  # -.slice/system.slice 同口径——-.mount.d（根挂
  # 载，kind=mount）与 init.scope.d（PID1 scope，
  # kind=scope）的 [Unit] Requires=emergency.target
  # 等依赖毒化照判，[Scope] 资源键安全值不误报。
  # 整文件覆盖口径区分（第二十一轮中危 2）：
  # -.mount 整文件真被加载、Requires 真生效，已入
  # global_units 名单整文件检查（generator 输出
  # 目录内 fstab 合法产物除外）；init.scope 整文件
  # 确为惰性（PID1 scope 不从文件加载），保持排除
  # 只查其 drop-in/依赖面。
  _tsm_guard_dropin_scope_dangerous mount -.mount.d \
    "$unit_dir" && found=0
  _tsm_guard_dropin_scope_dangerous scope init.scope.d \
    "$unit_dir" && found=0
  while IFS= read -r target; do
    [[ -n $target ]] || continue
    subdir=$target.target.d
    if [[ -z ${seen_subdir[$subdir]+x} ]]; then
      seen_subdir[$subdir]=1
      _tsm_guard_dropin_scope_dangerous target \
        "$subdir" "$unit_dir" && found=0
    fi
    # 连字符累积前缀目录：a-b-c.target 合并 a-.target.d
    # 与 a-b-.target.d 两层前缀 drop-in；多 target 共享
    # 前缀（local-/remote-/time- 等）只评一次。
    while IFS= read -r prefix_base; do
      [[ -n $prefix_base ]] || continue
      subdir=$prefix_base.d
      [[ -n ${seen_subdir[$subdir]+x} ]] && continue
      seen_subdir[$subdir]=1
      _tsm_guard_dropin_scope_dangerous target \
        "$subdir" "$unit_dir" && found=0
    done <<<"$(_tsm_guard_unit_prefix_bases "$target.target")"
  done <<<"$(_tsm_guard_related_targets)"
  _tsm_guard_global_dep_dirs_dangerous "$unit_dir" && found=0
  _tsm_guard_generator_dirs_dangerous && found=0
  _tsm_guard_manager_scope_dangerous "$unit_dir" && found=0
  _TSM_GUARD_POISON_AGGREGATE=$saved_aggregate
  return $found
}

# drop-in 覆盖全集：本项目名下（精确/前缀/window/
# .requires/.wants/.upholds/异名依赖链接）或全局层
# （类型/slice/target/manager）含危险键，任一即判不就位。
_tsm_guard_boot_dropins_present() { # unit_dir
  _tsm_guard_scan_cached "dropins"$'\x1f'"$1" \
    _tsm_guard_boot_dropins_present_impl "$1"
}

_tsm_guard_boot_dropins_present_impl() {
  # 顶层扫描入口清旧肇事（第二十六轮中危 2）：named 层
  # 在任何 dropin reset 之前命中时不挂上一轮定位。
  # 多毒全报（第二十七轮低危）：named 与 type 两层都扫，
  # 肇事定位跨层累积一次报全。
  _TSM_GUARD_POISON_REASON=""
  local found=1
  local saved_aggregate=$_TSM_GUARD_POISON_AGGREGATE
  _TSM_GUARD_POISON_AGGREGATE=1
  _tsm_guard_boot_named_dropins_present "$1" && found=0
  _tsm_guard_boot_type_dropins_dangerous "$1" && found=0
  _TSM_GUARD_POISON_AGGREGATE=$saved_aggregate
  return $found
}

# 开机 unit 残留（规范文件/遮蔽 unit/名下 drop-in 任一）：
# 终态（none/unlocked/rolled-back）与 unlock noop 据此重试
# 卸载，不留 unit 每开机空转判定（第十轮低危）。
# 任一搜索目录同名 unit / wants 链接残留（第十一轮低危）：
# 低优先级同名 unit 在规范文件删除后会被 systemd 加载，
# wants 链接残留会让 unit 继续被拉起；残留判定与卸载复检
# 都必须覆盖，不能只看高优先级遮蔽。
_tsm_guard_boot_any_unit_present() {
  _tsm_guard_scan_cached \
    "any"$'\x1f'"${TSM_TEST_MODE:-}"$'\x1f'"${TSM_STATE:-}" \
    _tsm_guard_boot_any_unit_present_impl
}

_tsm_guard_boot_any_unit_present_impl() {
  local dir name
  while IFS= read -r dir; do
    [[ -n $dir ]] || continue
    for name in tsm-guard-rollback.service tsm-guard-rollback.timer \
                tsm-guard-rollback.socket tsm-guard-rollback.path \
                multi-user.target.wants/tsm-guard-rollback.service \
                timers.target.wants/tsm-guard-rollback.timer; do
      [[ -e $dir/$name || -L $dir/$name ]] && return 0
    done
  done <<<"$(_tsm_guard_systemd_unit_search_dirs)"
  return 1
}

# 残留判定语义（第十二轮中危 6 + 第十三轮 4）：只认 unit
# 文件/依赖链接（enable 与异名 target 的 wants/requires/
# upholds 指向本项目）/精确名+前缀 drop-in（含 window 前缀
# 与 .requires/.wants/.upholds 条目）与通用触发面
# （异名 target/slice/service 等本体/drop-in、
# 类型层 drop-in 中明确指向本项目的触发键，
# 第二十轮中危 2/3）。全局层 drop-in 的一般危险
# 键（service.d/timer.d/socket.d/path.d/mount.d
# 等类型层/slice/target/system.conf）不计残留——
# 它不是本项目留下的东西，unit 删净后它无从毒化任何东西；
# 只在 unit 在位时由 boot_units_ok 核对。仅剩全局
# service.d/global.conf 时 residual/uninstall 判定无残留、
# 返回成功，不许终态 bootcheck/unlock 因全局策略无限重试
# 卸载一个不存在的 unit。
_tsm_guard_boot_units_residual_present() {
  _tsm_guard_scan_cached \
    "residual"$'\x1f'"${TSM_TEST_MODE:-}"$'\x1f'"${TSM_STATE:-}" \
    _tsm_guard_boot_units_residual_present_impl
}

_tsm_guard_boot_units_residual_present_impl() {
  local unit_dir
  unit_dir=$(_tsm_guard_boot_unit_dir)
  [[ -e $unit_dir/tsm-guard-rollback.service ||
     -L $unit_dir/tsm-guard-rollback.service ||
     -e $unit_dir/tsm-guard-rollback.timer ||
     -L $unit_dir/tsm-guard-rollback.timer ||
     -e $unit_dir/tsm-guard-rollback.socket ||
     -L $unit_dir/tsm-guard-rollback.socket ||
     -e $unit_dir/tsm-guard-rollback.path ||
     -L $unit_dir/tsm-guard-rollback.path ]] && return 0
  _tsm_guard_boot_shadow_present "$unit_dir" && return 0
  _tsm_guard_boot_any_unit_present && return 0
  _tsm_guard_boot_named_dropins_present "$unit_dir" 1
}

# 安装开机 unit：重启后 bootcheck 处理 pending（未到期重应用+重新武装，
# 过期回滚）与 confirmed（重应用锁定，规则不跨重启的问题由此兜底）。
# 测试模式写到状态目录。unlock 成功后卸载。每一步写返回值全查
# （第九轮 1），装后复检全文就位才报成功。
tsm_guard_install_boot_units() {
  local rc=0
  _tsm_guard_scan_scope_begin
  _tsm_guard_install_boot_units_impl || rc=$?
  _tsm_guard_scan_scope_end
  return $rc
}

_tsm_guard_install_boot_units_impl() {
  local unit_dir unit_dir_existed=1
  unit_dir=$(_tsm_guard_boot_unit_dir)
  # ExecStart 可执行性预检（第十四轮 7）：env/bash/manager
  # 任一不可执行时装出的 unit 到期/开机都跑不起来，拒绝
  # 安装报假绿。
  _tsm_guard_exec_precheck || return 1
  [[ -d $unit_dir ]] || unit_dir_existed=0
  mkdir -p "$unit_dir" || return 1
  # 新建 unit_dir 改变了扫描面（目录信任/作用域落点），
  # 此前缓存作废（第二十轮低危写后失效）。
  ((unit_dir_existed)) || _tsm_guard_scan_cache_invalidate
  if _tsm_guard_boot_shadow_present "$unit_dir"; then
    printf '错误：更高优先级 systemd unit 搜索目录存在同名 tsm-guard-rollback unit/generator，规范 unit 会被遮蔽，拒绝判定开机 unit 就位；请人工核查 unit-paths 全集并移除遮蔽文件后重试。\n' >&2
    return 1
  fi
  if _tsm_guard_boot_dropins_present "$unit_dir"; then
    printf '错误：存在 tsm-guard-rollback 相关 systemd drop-in/依赖目录覆盖配置（精确/前缀/window 名下、.requires/.wants/.upholds/异名依赖链接，或 service.d/timer.d/socket.d/path.d/mount.d/automount.d/swap.d/device.d/scope.d/slice/target/system.conf 全局危险键/属主 mode 不信任、slice/target/-.mount 整文件覆盖或 mask、default.target 指向异常），拒绝判定开机 unit 就位；请人工核查并移除毒化 drop-in/覆盖文件后重试。%s\n' "$(_tsm_guard_poison_suffix)" >&2
    return 1
  fi
  # 即将写 unit 文件/enable：写前扫描结果作废，装后
  # 复检现扫（第二十轮低危；install 双扫保留）。
  _tsm_guard_scan_cache_invalidate
  local service_text timer_text
  service_text=$(_tsm_guard_boot_service_text) || return 1
  timer_text=$(_tsm_guard_boot_timer_text) || return 1
  # 先写临时文件再 mv 落位：写一半失败不留下截断 unit。
  local tmp_service tmp_timer
  tmp_service=$(mktemp "$unit_dir/.tsm-guard-rollback.service.XXXXXX") || return 1
  if ! printf '%s\n' "$service_text" >"$tmp_service" ||
     ! chmod 644 "$tmp_service" ||
     ! tsm_fsync_path "$tmp_service" ||
     ! mv -f "$tmp_service" "$unit_dir/tsm-guard-rollback.service"; then
    rm -f "$tmp_service"
    printf '错误：开机 unit tsm-guard-rollback.service 写入失败。\n' >&2
    return 1
  fi
  tmp_timer=$(mktemp "$unit_dir/.tsm-guard-rollback.timer.XXXXXX") || return 1
  if ! printf '%s\n' "$timer_text" >"$tmp_timer" ||
     ! chmod 644 "$tmp_timer" ||
     ! tsm_fsync_path "$tmp_timer" ||
     ! mv -f "$tmp_timer" "$unit_dir/tsm-guard-rollback.timer"; then
    rm -f "$tmp_timer"
    printf '错误：开机 unit tsm-guard-rollback.timer 写入失败。\n' >&2
    return 1
  fi
  # unit 目录 fsync（第二十三轮低危）：断电后 mv
  # 落位不丢；失败只警告，复检仍把关内容。
  tsm_fsync_path "$unit_dir" ||
    log_warn "开机 unit 目录 fsync 失败（unit 已写入，断电时可能丢失）。"
  if ! tsm_test_mode; then
    tsm_timeout 15 tsm_cmd systemctl daemon-reload >/dev/null 2>&1 || {
      printf '错误：systemctl daemon-reload 失败，开机 unit 未生效。\n' >&2
      return 1
    }
    tsm_timeout 15 tsm_cmd systemctl enable tsm-guard-rollback.service tsm-guard-rollback.timer >/dev/null 2>&1 || {
      printf '错误：systemctl enable 开机 unit 失败（可能被 mask），锁定将不跨重启。\n' >&2
      return 1
    }
  fi
  # 补装后复检（第九轮 1）：写入/enable 任一假成功都在此暴露。
  if ! tsm_guard_boot_units_ok; then
    printf '错误：开机 unit 安装后复检未就位（内容/enable/drop-in/遮蔽异常），拒绝报安装成功。\n' >&2
    return 1
  fi
  return 0
}

# 开机 unit 是否存在（审计 M11）：普通文件且非符号链接；生产
# systemd 环境再查 enable 状态与 wants 符号链接确切指向本 unit
# （enable 链接被换成指向他人 unit 时 is-enabled 仍可能报绿）。
# 测试模式只查状态目录下的 unit 文件。
tsm_guard_boot_units_present() {
  local unit_dir
  unit_dir=$(_tsm_guard_boot_unit_dir)
  [[ -f $unit_dir/tsm-guard-rollback.service && ! -L $unit_dir/tsm-guard-rollback.service &&
     -f $unit_dir/tsm-guard-rollback.timer && ! -L $unit_dir/tsm-guard-rollback.timer ]] || return 1
  if ! tsm_test_mode && tsm_systemd_available; then
    tsm_timeout 10 tsm_cmd systemctl is-enabled tsm-guard-rollback.service >/dev/null 2>&1 || return 1
    tsm_timeout 10 tsm_cmd systemctl is-enabled tsm-guard-rollback.timer >/dev/null 2>&1 || return 1
    local link target want
    # 链接与目标逐一配对（第二十三轮低危）：service
    # 链接指向 timer 文件（交叉）此前同样放行。
    for link in "$unit_dir/multi-user.target.wants/tsm-guard-rollback.service" \
                "$unit_dir/timers.target.wants/tsm-guard-rollback.timer"; do
      [[ -L $link ]] || return 1
      target=$(readlink "$link") || return 1
      want=${link##*/}
      case $target in
        "$unit_dir/$want"|"../$want") ;;
        *) return 1 ;;
      esac
    done
  fi
  return 0
}

# 全文逐字节比对：期望文本（生成器）与文件内容完全一致才算数，
# 额外指令、重复键后值、尾随内容、NUL 截断一律不就位。mode
# 组/他人可写（777 等）同样不就位，生产模式还须 root 所有
# （第十轮低危：内容对但人人可改的 unit 不是就位）。
_tsm_guard_file_exact() { # 文件 期望文本（不含末尾换行，生成器捕获形态）
  local file=$1 want=$2 actual="" size want_bytes owner mode
  [[ -f $file && ! -L $file ]] || return 1
  owner=$(stat -c '%u' -- "$file" 2>/dev/null) || return 1
  mode=$(stat -c '%a' -- "$file" 2>/dev/null) || return 1
  [[ $mode =~ ^[0-7]{3,4}$ ]] && (( (8#$mode & 8#022) == 0 )) || return 1
  if ! tsm_test_mode && [[ $owner != 0 ]]; then return 1; fi
  IFS= read -r -d '' actual <"$file" || true
  [[ $actual == "$want"$'\n' ]] || return 1
  size=$(stat -c '%s' -- "$file" 2>/dev/null) || return 1
  want_bytes=$(printf '%s\n' "$want" | wc -c)
  want_bytes=${want_bytes//[[:space:]]/}
  [[ $size == "$want_bytes" ]]
}

# 开机 unit 就位判定（第九轮 1 + 第十轮 1 + 第十四轮 7）：
# 存在+enable+wants 指向+无高优先级遮蔽 unit/generator+
# 无 drop-in+两文件与期望内容全文一致且 mode/属主可信+
# ExecStart（env/bash/manager）可执行，缺一不可；预检
# 失败在此静默判不就位，install/start_timer 处明说原因。
tsm_guard_boot_units_ok() {
  _tsm_guard_exec_precheck 2>/dev/null || return 1
  tsm_guard_boot_units_present || return 1
  local unit_dir
  unit_dir=$(_tsm_guard_boot_unit_dir)
  _tsm_guard_boot_shadow_present "$unit_dir" && return 1
  _tsm_guard_boot_dropins_present "$unit_dir" && return 1
  local service_text timer_text
  service_text=$(_tsm_guard_boot_service_text 2>/dev/null) || return 1
  timer_text=$(_tsm_guard_boot_timer_text 2>/dev/null) || return 1
  _tsm_guard_file_exact "$unit_dir/tsm-guard-rollback.service" "$service_text" || return 1
  _tsm_guard_file_exact "$unit_dir/tsm-guard-rollback.timer" "$timer_text"
}

# 确保开机 unit 就位：已就位直接成功；否则补装，补装后 install
# 内部已复检。confirm/bootcheck 共用（第九轮 1）。
_tsm_guard_ensure_boot_units() {
  tsm_guard_boot_units_ok && return 0
  tsm_guard_install_boot_units
}

# 卸载开机 unit：每一步返回值全查并继续尝试其余步骤，任一失败
# 返回 1（第九轮 1），调用方据此警告/重试，不假报已卸载。
# 幂等（第十二轮低危）：已无残留时重复 uninstall 直接成功，
# 不因 systemctl disable 不存在的 unit 返回失败而让终态
# bootcheck/unlock 无限重试；生产 systemd 下仍尽力停内存中
# 的 timer 并 reload（文件删净但 timer 已加载时防再触发），
# 这几步失败不翻案——无文件残留时 timer 触发也只是终态
# bootcheck 空转判定。仅剩全局 service.d/timer.d 类型
# drop-in 同样按无残留成功（中危 6）。
tsm_guard_uninstall_boot_units() {
  local rc=0
  _tsm_guard_scan_scope_begin
  _tsm_guard_uninstall_boot_units_impl || rc=$?
  _tsm_guard_scan_scope_end
  return $rc
}

_tsm_guard_uninstall_boot_units_impl() {
  local unit_dir rc=0
  unit_dir=$(_tsm_guard_boot_unit_dir)
  if ! _tsm_guard_boot_units_residual_present; then
    if ! tsm_test_mode && tsm_systemd_available; then
      tsm_timeout 15 tsm_cmd systemctl stop tsm-guard-rollback.timer >/dev/null 2>&1 || true
      tsm_timeout 15 tsm_cmd systemctl stop 'tsm-guard-rollback-window*.timer' >/dev/null 2>&1 || true
      tsm_timeout 15 tsm_cmd systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    return 0
  fi
  # 即将 disable/删文件：残留判定缓存作废，卸载后
  # 复检现扫（第二十轮低危写后失效）。
  _tsm_guard_scan_cache_invalidate
  if ! tsm_test_mode && tsm_systemd_available; then
    # 不用 disable --now 停 service 本体：调用方可能正运行在
    # 该 oneshot service 内（bootcheck 回滚后卸载），stop 会
    # 杀掉自己导致删文件/reload 不执行。disable 去 enable
    # 链接、停 timer 防再触发，service 判定结束自然退出，
    # 文件删除+reload 后不会再被启动。
    tsm_timeout 15 tsm_cmd systemctl disable tsm-guard-rollback.timer tsm-guard-rollback.service >/dev/null 2>&1 || rc=1
    tsm_timeout 15 tsm_cmd systemctl stop tsm-guard-rollback.timer >/dev/null 2>&1 || rc=1
    tsm_timeout 15 tsm_cmd systemctl stop 'tsm-guard-rollback-window*.timer' >/dev/null 2>&1 || rc=1
    # 同名 socket/path 异路触发面一并停用（第十六轮低危），
    # 停失败不翻案：文件删除+reload 后不会再被加载，
    # 残留复检（shadow/any/named）仍把关。
    tsm_timeout 15 tsm_cmd systemctl stop tsm-guard-rollback.socket tsm-guard-rollback.path >/dev/null 2>&1 || true
  fi
  rm -f "$unit_dir/tsm-guard-rollback.service" "$unit_dir/tsm-guard-rollback.timer" \
    "$unit_dir/tsm-guard-rollback.socket" "$unit_dir/tsm-guard-rollback.path" || rc=1
  if [[ -e $unit_dir/tsm-guard-rollback.service || -L $unit_dir/tsm-guard-rollback.service ||
        -e $unit_dir/tsm-guard-rollback.timer || -L $unit_dir/tsm-guard-rollback.timer ||
        -e $unit_dir/tsm-guard-rollback.socket || -L $unit_dir/tsm-guard-rollback.socket ||
        -e $unit_dir/tsm-guard-rollback.path || -L $unit_dir/tsm-guard-rollback.path ]]; then
    rc=1
  fi
  if _tsm_guard_boot_shadow_present "$unit_dir"; then
    printf '警告：更高优先级 systemd unit 搜索目录仍有同名 tsm-guard-rollback unit/generator 遮蔽残留，请人工核查移除。\n' >&2
    rc=1
  fi
  # 只查本项目名下 drop-in/依赖链接残留（中危 6）：全局层
  # drop-in 不是本项目残留，不挡卸载。
  if _tsm_guard_boot_named_dropins_present "$unit_dir" 1; then
    printf '警告：tsm-guard-rollback 名下的 systemd drop-in/.requires/.wants/.upholds 或异名依赖链接仍存在，请人工核查移除。\n' >&2
    rc=1
  fi
  # 规范文件删掉后低优先级同名 unit/wants 链接仍会被加载
  # （第十一轮低危）：残留即卸载未完成，不假报成功。
  if _tsm_guard_boot_any_unit_present; then
    printf '警告：systemd unit 搜索目录仍有同名 tsm-guard-rollback unit 或 wants 链接残留，请人工核查移除。\n' >&2
    rc=1
  fi
  if ! tsm_test_mode && tsm_systemd_available; then
    tsm_timeout 15 tsm_cmd systemctl daemon-reload >/dev/null 2>&1 || rc=1
  fi
  return $rc
}

# 当前进程 cgroup 文件（测试可覆写本函数注入 fixture）。
_tsm_guard_self_cgroup_file() {
  printf '/proc/self/cgroup'
}

# 是否身处 systemd service cgroup（第十三轮低危）：不只看
# INVOCATION_ID（可被 unset/env -i 剥掉），直接查
# /proc/self/cgroup 路径含 .service 分量。setsid 只能脱离
# session/进程组，逃不出 cgroup，KillMode=control-group
# 照样连带杀掉，故不以 setsid 冒充逃逸；身处 service
# cgroup 一律拒绝 nohup 假武装。文件不可读时不据此拒绝
# （INVOCATION_ID 仍作第二信号），避免无 /proc 环境误杀。
_tsm_guard_in_systemd_service_cgroup() {
  local file line path
  file=$(_tsm_guard_self_cgroup_file)
  [[ -r $file ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    path=${line##*:}
    case $path in
      *.service|*.service/*) return 0 ;;
    esac
  done <"$file"
  return 1
}

# 进程可在检查 /proc 后立即退出；把打开失败也收进条件分支，
# 避免 set -e 因竞态中断整个 guard。读取失败不冒充退出或存活。
_tsm_guard_pid_state() { # pid
  local pid=$1 stat_content stat_rest
  [[ $pid =~ ^[0-9]+$ ]] && ((10#$pid > 0)) || return 1
  { stat_content=$(<"/proc/$pid/stat"); } 2>/dev/null || return 1
  [[ $stat_content == "$pid ("*') '* ]] || return 1
  stat_rest=${stat_content##*) }
  [[ $stat_rest =~ ^[A-Za-z][[:space:]][0-9]+[[:space:]] ]] || return 1
  printf '%s\n' "${stat_rest%% *}"
}

# 有界 wait（第十三轮低危）：轮询子进程状态最多 tries*0.05s，
# 已退出/僵尸才 wait 取退出码；超时返回 124 不无界阻塞
# （调用方可能持单实例锁，wait 住活进程会把 confirm/
# bootcheck 一并堵死）。进程已不存在但 wait 取不到码时
# 返回 wait 的 127，调用方按不可知处理。
_tsm_guard_wait_bounded() { # pid [tries]
  local pid=$1 tries=${2:-20} i state rc=0
  for ((i = 0; i < tries; i++)); do
    if [[ ! -e /proc/$pid ]]; then
      wait "$pid" 2>/dev/null || rc=$?
      return $rc
    fi
    if state=$(_tsm_guard_pid_state "$pid") && [[ $state == Z ]]; then
      wait "$pid" 2>/dev/null || rc=$?
      return $rc
    fi
    sleep 0.05
  done
  return 124
}

# nohup 回滚计时真武装（第十二轮中危 5 + 第十三轮低危）：
# spawn 前查 nohup 存在，spawn 后短暂等待查进程存活且
# cmdline 确属本工具 worker，任一不成立返回失败——不许
# nohup 缺失/脚本起不来时仍报 "nohup <pid>" 假武装、
# 锁网后无人回滚。INVOCATION_ID 非空或 /proc/self/cgroup
# 显示身处 systemd service cgroup 时，nohup 子进程随
# service 退出被 KillMode=control-group 一并杀掉（setsid
# 逃不出 cgroup），同样是假武装，直接拒绝。bootcheck
# 场景靠 Restart 退避重试判定（deadline 过后下一次重试
# 回滚），lock 场景是交互终端通常不在 service cgroup，
# 若在（经 systemd-run/某 service 拉起）明确报错让维护者
# 在终端重试。worker 经 env -i 显式全集环境启动，不继承
# 调用方 LD_PRELOAD/BASH_ENV/TSM_* 毒化。
_tsm_guard_start_nohup_timer() { # backend timeout
  local backend=$1 timeout=$2
  if [[ -n ${INVOCATION_ID:-} ]] ||
     _tsm_guard_in_systemd_service_cgroup; then
    printf '错误：当前进程身处 systemd service cgroup（INVOCATION_ID 或 /proc/self/cgroup 命中 .service），nohup 回滚计时会随 service cgroup 一并被杀（setsid 逃不出 cgroup），拒绝假武装。bootcheck 场景将靠 Restart 退避重试判定；lock 场景请在交互终端（非 service）重试。\n' >&2
    return 1
  fi
  if ! tsm_have nohup; then
    printf '错误：nohup 命令缺失（command -v nohup 失败），无法武装回滚计时，拒绝在无计时保障下继续。\n' >&2
    return 1
  fi
  local assignments kv
  local -a env_args=()
  assignments=$(_tsm_guard_exec_env_assignments) || return 1
  while IFS= read -r kv; do
    [[ -n $kv ]] && env_args+=("$kv")
  done <<<"$assignments"
  log_warn "回滚计时使用 nohup 后台进程：机器重启后计时消失且无开机兜底，确认窗口内请勿重启；重启后立即 tvm audit 复核。"
  nohup "$(_tsm_guard_exec_env_path)" -i "${env_args[@]}" bash \
    "$TSM_SCRIPTS_DIR/tvm-manager.sh" _guard-rollback \
    "$backend" "$timeout" </dev/null >/dev/null 2>&1 9>&- &
  local pid=$!
  # worker 先 sleep timeout（>=1s）再判定，0.2s 后应仍存活；
  # 已死/僵尸/cmdline 不属本工具（PID 复用）都按未武装。
  sleep 0.2
  local alive=0 cmdline="" state=""
  if kill -0 "$pid" 2>/dev/null && state=$(_tsm_guard_pid_state "$pid"); then
    if [[ $state != Z && -r /proc/$pid/cmdline ]]; then
      cmdline=$({ tr '\0' ' ' <"/proc/$pid/cmdline"; } 2>/dev/null) || cmdline=""
      case $cmdline in
        *tvm-manager.sh*_guard-rollback*|*tsm-manager.sh*_guard-rollback*) alive=1 ;;
      esac
    fi
  fi
  if ((alive == 0)); then
    # 有界回收：进程若还活着（cmdline 不符/D 状态等）先
    # kill 再有界 wait，绝不持锁无界 wait 住活进程。
    kill "$pid" 2>/dev/null || true
    local wait_rc=0
    _tsm_guard_wait_bounded "$pid" 20 || wait_rc=$?
    if ((wait_rc == 124)); then
      printf '错误：nohup 回滚计时进程无法确认存活且有界等待内未退出（pid=%s），计时未武装，拒绝假成功。\n' \
        "$pid" >&2
    elif ((wait_rc == 127)); then
      # wait rc=127 多为子进程已被 bash 自动回收、真实退出码
      # 不可知，不拿 127 冒充 worker 退出码。
      printf '错误：nohup 回滚计时进程启动后立即退出或无法确认存活（pid=%s），计时未武装，拒绝假成功。\n' \
        "$pid" >&2
    else
      printf '错误：nohup 回滚计时进程启动后立即退出（pid=%s，退出码=%s），计时未武装，拒绝假成功。\n' \
        "$pid" "$wait_rc" >&2
    fi
    return 1
  fi
  printf 'nohup %s\n' "$pid"
}

# 重武装前停旧计时（第二十七轮中危 3）：旧 window
# timer / nohup worker 与新窗口 deadline 无关，留着
# 会在旧时刻触发判定（pending 未到期时 bootcheck
# 重应用+重武装，虽不误回滚但与新计时双跑竞态），
# 且 poison 降级 nohup 路径此前根本不停旧 systemd
# timer。只停 timer 不停 service（bootcheck 在
# window service 内重武装时停 service 会杀自己）；
# nohup 旧 pid 经 cmdline 归属校验才 kill，本进程/
# 父进程不杀（worker 内重武装自保）。
_tsm_guard_stop_stale_timers() {
  if tsm_systemd_available; then
    tsm_timeout 15 tsm_cmd systemctl stop \
      'tsm-guard-rollback-window*.timer' >/dev/null 2>&1 ||
      true
  fi
  local old_kind old_pid
  old_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  old_pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
  case $old_kind in
    nohup|test) ;;
    *) return 0 ;;
  esac
  [[ $old_pid =~ ^[0-9]+$ ]] && ((10#$old_pid > 0)) ||
    return 0
  [[ $old_pid == "$$" || $old_pid == "$PPID" ]] && return 0
  tsm_guard_stop_timer "$old_kind" "$old_pid"
}

# 启动回滚计时。输出 "kind pid"（systemd 时 pid=0）。
# 假计时器注入仅有效测试模式允许。
tsm_guard_start_timer() {
  local rc=0
  _tsm_guard_scan_scope_begin
  _tsm_guard_start_timer_impl "$@" || rc=$?
  _tsm_guard_scan_scope_end
  return $rc
}

_tsm_guard_start_timer_impl() {
  local backend=$1 timeout=$2
  if [[ -n ${TSM_GUARD_TIMER_CMD:-} ]]; then
    if ! tsm_test_mode; then
      printf '错误：TSM_GUARD_TIMER_CMD 是测试注入钩子，生产模式下拒绝。\n' >&2
      return 1
    fi
    "$TSM_GUARD_TIMER_CMD" "$backend" "$timeout" 9>&- &
    printf 'test %s\n' "$!"
    return 0
  fi
  # ExecStart 可执行性预检（第十四轮 7）：env/bash/manager
  # 任一不可执行时 transient/nohup 武装都是假绿（到期
  # 无人回滚），明确报错拒绝武装，不降级成无计时锁网。
  _tsm_guard_exec_precheck || return 1
  # 重武装停旧 timer（第二十七轮中危 3）：含 poison
  # 降级 nohup 路径，旧 systemd timer 不留双跑。
  _tsm_guard_stop_stale_timers
  if tsm_systemd_available; then
    # boot unit 安装失败分两类（第十二轮中危 4）：poison 类
    # （drop-in/.requires/遮蔽导致不就位）下 transient window
    # unit 同样吃前缀/类型 drop-in 覆盖，武装它等于把回滚
    # 交给毒化配置——不武装 transient，降级 nohup（免疫
    # drop-in）照常锁网并明确警告；非 poison 失败（写入/
    # daemon-reload/enable 失败）transient 本身不受影响，
    # 照常武装，只警告重启兜底不可用。
    local poison=0 unit_dir
    # 已就位不重写/不双扫（第二十轮低危）：ensure 先
    # 全文就位判定，就位直接成功；不就位才 install
    # 补装（install 预检与 ensure 扫描同作用域缓存
    # 复用，写后失效装后现扫）。poison 分类复检与
    # install 预检同作用域，缓存命中不重扫。
    if ! _tsm_guard_ensure_boot_units; then
      unit_dir=$(_tsm_guard_boot_unit_dir)
      if _tsm_guard_boot_dropins_present "$unit_dir" ||
         _tsm_guard_boot_shadow_present "$unit_dir"; then
        poison=1
        log_warn "开机 unit 安装失败且复检命中 drop-in/依赖目录/全局层/遮蔽毒化（poison）：transient window timer 同样受前缀/类型/slice/manager 层覆盖，拒绝武装 transient 计时，降级 nohup 计时（免疫 drop-in）；重启后无开机兜底。注意：poison 未清除前 confirm 必然被拒（开机 unit 无法判定就位），本次锁网只能试运行到确认窗口到期自动回滚，不能靠 confirm 生效；如需生效，先移除毒化 drop-in/遮蔽/覆盖文件、tvm audit 复核后再重新 lock。$(_tsm_guard_poison_suffix)"
      else
        log_warn "开机兜底 unit 安装失败（未命中 drop-in/遮蔽毒化），重启后回滚兜底不可用。"
      fi
    fi
    if ((poison == 0)); then
      if tsm_have systemd-run; then
        # 只停旧 window timer，不停 service：bootcheck 在 window
        # service 内重武装时停 service 会杀掉自己（审计 M9）。
        tsm_timeout 15 tsm_cmd systemctl stop 'tsm-guard-rollback-window*.timer' >/dev/null 2>&1 || true
        # 唯一 unit 名：重武装不与正在运行的 window service 撞名。
        local unit
        unit="tsm-guard-rollback-window-$(date +%s)-$$"
        local -a env_args=()
        local kv assignments
        assignments=$(_tsm_guard_exec_env_assignments) || assignments=""
        while IFS= read -r kv; do
          [[ -n $kv ]] && env_args+=("$kv")
        done <<<"$assignments"
        # Restart=on-failure：bootcheck 等锁超时等瞬时失败时自动
        # 重试，计时器不被锁等待一次性消费（审计 M7）。
        # StartLimitIntervalSec=0 显式钉死（第八轮 3 + 第十二轮
        # 低危）：rc=1 持久失败无限重试，不进 failed 后静默放弃
        # 回滚/重应用；终局码 2 由 RestartPreventExitStatus 保证
        # 不重试。TimeoutStartSec=300 与 boot unit 一致钉死，
        # 不吃 DefaultTimeoutStartSec。真退避（第九轮 4）：
        # RestartSteps/RestartMaxDelaySec 让间隔从 30s 逐步增至
        # 上限 3600s；旧 systemd 不认识退避属性时 systemd-run
        # 会失败，此时只去掉退避属性（RestartSteps/
        # RestartMaxDelaySec）重试一次，StartLimitIntervalSec=0
        # 保留不丢（第十四轮 6：重试路径同样不许吃默认速率
        # 限制进 failed 放弃回滚），TimeoutStartSec 是老属性
        # 保留，不因退避属性整表降级 nohup。状态转
        # unlocked/rolled-back 后下一次
        # 判定 rc=0 自然停，unlock 也会停 window timer。
        # ExecStart 经 env -i 显式全集环境（第十三轮 3），
        # 不用 --setenv 叠加在 DefaultEnvironment 之上；
        # transient timer 本体钉 AccuracySec=1s/
        # RandomizedDelaySec=0（--timer-property），不吃
        # timer.d/全局随机延迟把回滚判定合并推迟。
        if ((${#env_args[@]} > 0)) &&
          tsm_timeout 15 systemd-run --quiet --collect \
          --unit="$unit" \
          --on-active="${timeout}s" \
          --timer-property=AccuracySec=1s \
          --timer-property=RandomizedDelaySec=0 \
          --property=TimeoutStartSec=300 \
          --property=StartLimitIntervalSec=0 \
          --property=Restart=on-failure \
          --property=RestartSec=30 \
          --property=RestartSteps=6 \
          --property=RestartMaxDelaySec=3600 \
          --property=RestartPreventExitStatus=2 \
          "$(_tsm_guard_exec_env_path)" -i "${env_args[@]}" bash \
          "$TSM_SCRIPTS_DIR/tvm-manager.sh" _guard-bootcheck >/dev/null 2>&1; then
          printf 'systemd 0\n'
          return 0
        fi
        log_warn "systemd transient timer 带退避属性启动失败（旧 systemd 可能不支持 RestartSteps/RestartMaxDelaySec），去掉退避属性重试（保留 StartLimitIntervalSec=0）。"
        unit="tsm-guard-rollback-window-$(date +%s)-$$-retry"
        if ((${#env_args[@]} > 0)) &&
          tsm_timeout 15 systemd-run --quiet --collect \
          --unit="$unit" \
          --on-active="${timeout}s" \
          --timer-property=AccuracySec=1s \
          --timer-property=RandomizedDelaySec=0 \
          --property=TimeoutStartSec=300 \
          --property=StartLimitIntervalSec=0 \
          --property=Restart=on-failure \
          --property=RestartSec=30 \
          --property=RestartPreventExitStatus=2 \
          "$(_tsm_guard_exec_env_path)" -i "${env_args[@]}" bash \
          "$TSM_SCRIPTS_DIR/tvm-manager.sh" _guard-bootcheck >/dev/null 2>&1; then
          printf 'systemd 0\n'
          return 0
        fi
        log_warn "systemd transient timer 启动失败，降级为 nohup 计时。"
      else
        log_warn "systemd 可用但 systemd-run 缺失，降级为 nohup 计时（开机兜底 unit 已尝试安装）。"
      fi
    fi
  fi
  _tsm_guard_start_nohup_timer "$backend" "$timeout"
}

# 孤儿计时清理（第二十七轮低危，uninstall 用）：状态终态
# 但 timer_kind/pid 已丢失/被覆盖时，stop_timer 按记录停
# 不到孤儿 window timer / nohup worker，timer_alive 对
# 未知 kind 又报不存活——卸载删状态后孤儿到期触发
# bootcheck，可能干扰重装后的新 pending。本函数不看
# 状态记录：systemd 侧停全部自有 timer 并 list-timers
# 复检（查不到/仍在场 fail-closed 返回 1）；nohup 侧扫
# /proc，只杀 cmdline 精确为本安装路径 manager +
# _guard-rollback 的 worker（他处安装/同名脚本不碰，
# 本进程与父进程不杀），kill 后复检存活。
# 孤儿 window service 在场判定（第二十九轮低危）：
# list-units 逐行解析列，第一列精确匹配自有
# window service 名，再看 ACTIVE/SUB：inactive/dead、
# failed/failed、active/exited 是终态不计（failed
# 不会自行重启，重启等待期是 activating/
# auto-restart）；DESCRIPTION 冒名不计；精确名行
# 形态未知 fail-closed 计在场。$1=list-units 输出。
_tsm_guard_orphan_service_present() {
  local line unit _load active sub rest
  while IFS= read -r line; do
    line=${line#"${line%%[![:space:]]*}"}
    case $line in
      '● '*|'○ '*) line=${line:2} ;;
    esac
    read -r unit _load active sub rest <<<"$line"
    [[ $unit =~ ^tsm-guard-rollback-window-[0-9]+-[0-9]+(-retry)?\.service$ ]] ||
      continue
    case $active/$sub in
      inactive/dead|failed/failed|active/exited) ;;
      active/running|active/auto-restart|\
      activating/*|deactivating/*|reloading/*|\
      */running|*/auto-restart|*/start*|*/stop*)
        return 0 ;;
      *)
        # 精确名但形态未知：fail-closed 计在场，
        # 除非明确终态组合。
        case $active in
          inactive|failed) ;;
          *) return 0 ;;
        esac
        ;;
    esac
  done <<<"$1"
  return 1
}

_tsm_guard_stop_orphan_timers() {
  local rc=0
  if tsm_systemd_available; then
    # 孤儿 window service 一并停（第二十八轮中低）：
    # 只停 timer 时已触发/failed 的 transient
    # service 残留，卸载后仍可能被 Restart 拉起
    # bootcheck 干扰新周期。uninstall 持锁执行，
    # 不会误杀正在判定回滚的自身（手动命令）。
    tsm_timeout 15 tsm_cmd systemctl stop \
      'tsm-guard-rollback-window*.timer' \
      'tsm-guard-rollback-window*.service' \
      tsm-guard-rollback.timer >/dev/null 2>&1 || true
    local svc_units=""
    if ! svc_units=$(tsm_timeout 10 tsm_cmd systemctl list-units \
        'tsm-guard-rollback-window*.service' --all \
        --no-legend --no-pager 2>/dev/null); then
      printf '警告：无法列出 systemd service 核查孤儿 window service，卸载中止。\n' >&2
      rc=1
    elif _tsm_guard_orphan_service_present "$svc_units"; then
      printf '警告：停止后仍有 tsm-guard-rollback window service 在场（孤儿 service），卸载中止。\n' >&2
      rc=1
    fi
    local units=""
    if ! units=$(tsm_timeout 10 tsm_cmd systemctl list-timers \
        'tsm-guard-rollback*.timer' --no-legend \
        --no-pager 2>/dev/null); then
      printf '警告：无法列出 systemd timer 核查孤儿回滚计时，卸载中止。\n' >&2
      rc=1
    elif printf '%s\n' "$units" | grep -Eq \
        '(^|[^A-Za-z0-9_.-])tsm-guard-rollback(-window-[0-9]+-[0-9]+(-retry)?)?\.timer([^A-Za-z0-9_.-]|$)'; then
      printf '警告：停止后仍有 tsm-guard-rollback timer 在场（孤儿计时），卸载中止。\n' >&2
      rc=1
    fi
  fi
  local proc pid cmdline stat_content stat_rest tries
  for proc in /proc/[0-9]*; do
    pid=${proc#/proc/}
    [[ $pid == "$$" || $pid == "$PPID" ]] && continue
    [[ -r $proc/cmdline ]] || continue
    cmdline=$(tr '\0' ' ' <"$proc/cmdline" 2>/dev/null ||
      true)
    case " $cmdline " in
      *" $TSM_SCRIPTS_DIR/tvm-manager.sh _guard-rollback "* | \
      *" $TSM_SCRIPTS_DIR/tsm-manager.sh _guard-rollback "*)
        ;;
      *) continue ;;
    esac
    kill "$pid" 2>/dev/null || true
    tries=0
    while ((tries < 20)); do
      [[ -e /proc/$pid ]] || break
      if [[ -r /proc/$pid/stat ]]; then
        stat_content=$(cat "/proc/$pid/stat" 2>/dev/null || true)
        stat_rest=${stat_content##*) }
        [[ ${stat_rest%% *} == Z ]] && break
      fi
      tries=$((tries + 1))
      sleep 0.05
    done
    if [[ -e /proc/$pid && -r /proc/$pid/stat ]]; then
      stat_content=$(cat "/proc/$pid/stat" 2>/dev/null || true)
      stat_rest=${stat_content##*) }
      if [[ ${stat_rest%% *} != Z ]]; then
        printf '警告：孤儿回滚 worker（pid=%s）停止后仍存活，卸载中止。\n' \
          "$pid" >&2
        rc=1
      fi
    fi
  done
  return $rc
}

# stop_timer cmdline 归属判定（第二十四轮低危）：argv
# token 边界精确匹配——manager token 须为
# (路径/)(tvm|tsm)-manager.sh 整 token、其后有整
# token _guard-rollback；子串形态
# （evil-tvm-manager.shx、_guard-rollbackx、
# /tmp/tvm-manager.sh.evil）不算本工具，不误杀。
_tsm_guard_timer_cmdline_own() { # cmdline（空格拼接 argv）
  local -a argv=()
  local tok seen_manager=0
  for tok in $1; do
    argv+=("$tok")
  done
  for tok in "${argv[@]}"; do
    if ((seen_manager)); then
      [[ $tok == _guard-rollback ]] && return 0
    fi
    case $tok in
      tvm-manager.sh|tsm-manager.sh|*/tvm-manager.sh|*/tsm-manager.sh)
        seen_manager=1 ;;
    esac
    # 测试计时命令整 token 命中即本工具（生产模式
    # 该变量被信任门拒绝，见 trust 检查）
    if [[ -n ${TSM_GUARD_TIMER_CMD:-} && $tok == "$TSM_GUARD_TIMER_CMD" ]]; then
      return 0
    fi
  done
  return 1
}

# 停止计时器：systemd 停 unit；pid 校验 cmdline 确属本工具才 kill，
# 防 PID 复用误杀。
tsm_guard_stop_timer() { # [kind pid]：调用方先捕获再写状态时传入，
  # 否则写状态覆盖 pid 后 stop 读到空值成空操作（低危）。
  local kind=${1:-} pid=${2:-}
  [[ -n $kind ]] || kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  [[ -n $pid ]] || pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
  if [[ $kind == systemd ]] && tsm_systemd_available; then
    # 只停 timer 不停 service：正在运行的 bootcheck 由单实例锁与
    # 状态判定串行化，停 service 可能误杀回滚判定本身（M9）。
    tsm_timeout 15 tsm_cmd systemctl stop 'tsm-guard-rollback-window*.timer' >/dev/null 2>&1 || true
  fi
  if [[ -n $pid && $pid != 0 && -r /proc/$pid/cmdline ]]; then
    local cmdline="" tries=0
    # fork 后 exec 前 cmdline 为空、或仍是父进程/中间态
    # cmdline（第二十三轮中危 1：只重试空值时，非空中间态
    # 被直接判 PID 复用放过计时器，9/10 复现）：空值与
    # 不匹配都短重试等 exec 落定，窗口耗尽仍不匹配才判
    # 复用不 kill。真复用进程多等约 1 秒，无副作用。
    while ((tries < 20)); do
      cmdline=$(tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null || true)
      _tsm_guard_timer_cmdline_own "$cmdline" && break
      [[ -e /proc/$pid ]] || break
      tries=$((tries + 1))
      sleep 0.05
    done
    if _tsm_guard_timer_cmdline_own "$cmdline"; then
      kill "$pid" 2>/dev/null || true
    else
      log_warn "计时器 PID $pid 的 cmdline 不属于本工具（可能已被复用），不 kill。"
    fi
  fi
}

# 当前规则集是否已完整锁定（审计校验全过）。采集失败视为不完整，
# 走重应用（偏向锁定）；双触发/竞态下第二次调用在此跳过，幂等。
tsm_guard_lock_intact() {
  local backend=$1
  case $backend in
    iptables)
      declare -F tsm_audit_fw_rules_check >/dev/null || return 1
      # 必需二进制缺失报不完整（审计 M6）：双缺失不许报锁定完整，
      # IPv6 启用而 ip6tables 缺失同理。
      tsm_have iptables || return 1
      if declare -F tsm_ipv6_enabled >/dev/null && tsm_ipv6_enabled && ! tsm_have ip6tables; then
        return 1
      fi
      local fam ipt rules bridges_before bridges_after
      bridges_before=$(tsm_docker_bridges | tr '\n' ' ')
      for fam in v4 v6; do
        if [[ $fam == v4 ]]; then ipt=iptables; else ipt=ip6tables; fi
        tsm_have "$ipt" || continue
        rules=$(tsm_timeout 15 "$ipt" -w 5 -S 2>/dev/null) || return 1
        printf '%s\n' "$rules" | tsm_audit_fw_rules_check "$bridges_before" "$fam" >/dev/null || return 1
        # 第二数据源交叉校验（第九轮 5）：平衡引号换行 comment
        # 藏的伪造锁定段单看 -S 与真实锁定不可区分，不交叉校验
        # 会骗过此处跳过重应用。助手缺失同样判不完整。
        declare -F _tsm_fw_ipt_crosscheck_ok >/dev/null || return 1
        _tsm_fw_ipt_crosscheck_ok "$ipt" "$rules" 2>/dev/null || return 1
      done
      # 网桥集竞态（第二十六轮中危 4）：采集期间网桥集
      # 变化时旧期望集结论不可信，判不完整走重应用。
      bridges_after=$(tsm_docker_bridges | tr '\n' ' ')
      [[ $bridges_after == "$bridges_before" ]] || return 1
      ;;
    nftables)
      declare -F tsm_audit_nft_rules_check >/dev/null || return 1
      tsm_have nft || return 1
      # 第二数据源交叉校验（第十轮 2）：平衡引号换行 comment
      # 伪造的锁定段单看文本与真实锁定不可区分，不交叉校验会
      # 骗过此处跳过重应用。采集/JSON/对照任一失败判不完整。
      declare -F _tsm_nft_collect_crosschecked >/dev/null || return 1
      local bridges_before bridges_after
      bridges_before=$(tsm_docker_bridges | tr '\n' ' ')
      _tsm_nft_collect_crosschecked || return 1
      printf '%s\n' "$_TSM_NFT_RULESET" | tsm_audit_nft_rules_check "$bridges_before" >/dev/null || return 1
      bridges_after=$(tsm_docker_bridges | tr '\n' ' ')
      [[ $bridges_after == "$bridges_before" ]] || return 1
      ;;
    *) return 1 ;;
  esac
  return 0
}

# 快照是否含 foreign 同名 nft 表（确定性失败，须人工核查）。
_tsm_guard_snapshot_foreign() {
  [[ -f $TSM_FW_SNAPSHOT ]] &&
    grep -Eq '^table inet (tsm|tsmhold) ' "$TSM_FW_SNAPSHOT"
}

# 恢复前取证文件保留上限清理（第九轮 4）：tsm_fw_restore 每次
# 新建 firewall.before-restore.*，无限重试下无界堆积。只保留
# 最新 N 份（默认 5，TSM_EVIDENCE_KEEP 可调 1..50），其余删除；
# 只删状态目录下普通非符号链接文件，符号链接/目录不碰。
_tsm_guard_prune_evidence() {
  [[ -d $TSM_STATE && ! -L $TSM_STATE ]] || return 0
  local keep=${TSM_EVIDENCE_KEEP:-5}
  _tsm_uint_in_range "$keep" 1 50 || keep=5
  local -a files=()
  local f
  for f in "$TSM_STATE"/firewall.before-restore.*; do
    if [[ -L $f ]]; then
      # 取证符号链接明说（第二十八轮中危）：不跟随
      # 不删除，但不静默——保留待人工核查。
      log_warn "恢复取证路径是符号链接，保留不删请人工核查：$f"
      continue
    fi
    [[ -f $f ]] && files+=("$f")
  done
  ((${#files[@]} > 10#$keep)) || return 0
  local sorted line count=0
  sorted=$(for f in "${files[@]}"; do
    printf '%s %s\n' "$(stat -c '%Y' -- "$f" 2>/dev/null || printf '0')" "$f"
  done | sort -k1,1nr -k2,2r)
  while IFS= read -r line; do
    [[ -n $line ]] || continue
    count=$((count + 1))
    ((count > 10#$keep)) || continue
    f=${line#* }
    # 删除前复核仍是普通非符号链接文件（防排序期间被换成链接）
    if [[ -f $f && ! -L $f ]]; then
      rm -f -- "$f" || log_warn "旧取证文件清理失败：$f"
    fi
  done <<<"$sorted"
  return 0
}

# nohup worker 真退避（第九轮 4）：间隔逐次翻倍有上限，不再
# 固定间隔无限重试。$1=已失败次数（从 1 起）$2=上次退出码
# $3=基础间隔秒。锁忙（75）上限 300s（持锁方结束即可判定，
# 不拖到小时级），其余瞬时失败上限 3600s。基础间隔 0 时恒 0
# （测试用）。
_tsm_guard_retry_delay() {
  local attempt=$1 rc=$2 base=$3 cap=3600 delay i
  ((10#$base == 0)) && { printf '0'; return 0; }
  ((rc == 75)) && cap=300
  delay=$((10#$base))
  for ((i = 1; i < attempt; i++)); do
    delay=$((delay * 2))
    ((delay >= cap)) && { delay=$cap; break; }
  done
  ((delay > cap)) && delay=$cap
  printf '%s' "$delay"
}

# 重应用锁定规则（开机后规则已消失时）。先审计：锁定完整则跳过，
# 避免暴露窗口与双触发重复应用；不完整时走 hold 链计划（先立
# fail-closed 临时链再重建自有链，M6）。不写快照、不改状态。
# 返回：0 成功且复验完整，1 瞬时失败可退避重试，2 确定性失败
# 须人工（foreign 表，第九轮 4），调用方据此决定是否重试。
tsm_guard_reapply_lock() {
  local backend=$1 plan
  # foreign 保护全程（审计 M5）：快照显示锁前已有他人同名 nft 表
  # 时，重应用不许自动 flush/delete 他人表。重试不会改变该
  # 事实，属确定性失败：终局码 2 不进无限重试环，留明确状态
  # 与告警等人工核查（第九轮 4）。
  if [[ $backend == nftables ]] && _tsm_guard_snapshot_foreign; then
    log_error "快照显示锁前已存在 table inet tsm/tsmhold（他人同名表），拒绝自动重应用（确定性失败，不自动重试）。请经救援控制台手动核查，处理后运行 tvm audit 并按指引 unlock/重新 lock。"
    return 2
  fi
  # foreign goto 确定性失败出口（第十轮 3）：goto 自有链使
  # lock_intact 恒假且重应用计划不删他人 goto，反复重试修不
  # 好；终局码 2 不进退避重试环，明说人工删除 goto 后重试。
  local goto_rc=0
  if declare -F tsm_fw_foreign_goto_present >/dev/null; then
    tsm_fw_foreign_goto_present "$backend" || goto_rc=$?
  fi
  if ((goto_rc == 0)); then
    log_error "存在 goto (-g) 引用自有链（TSM-LOCK/TSM-FWD/TSM-HOLD/DOCKER-USER），重应用无法修复他人 goto 规则（确定性失败，不自动重试）。请经救援控制台核查并删除该 goto 规则后运行 tvm audit，再按指引 unlock/重新 lock。"
    return 2
  fi
  if tsm_guard_lock_intact "$backend"; then
    log_info "锁定规则已完整存在，跳过重应用。"
    return 0
  fi
  plan=$(tsm_fw_reapply_plan "$backend") || return 1
  tsm_fw_exec_plan "$plan" || return 1
  # 重应用后复验完整性（第九轮低危）：计划执行成功不等于锁定
  # 完整（半应用/规则漂移/采集异常），复验不过按瞬时失败退避
  # 重试，不报假成功。
  if ! tsm_guard_lock_intact "$backend"; then
    log_error "锁定规则重应用后复验仍不完整（半应用/漂移/无法判定），不报成功，将退避重试；持续失败请经救援控制台 tvm audit 核查。"
    return 1
  fi
  return 0
}

# 操作包装：无论成功失败，返回前把单实例锁释放到进入时深度，
# 菜单进程不永久持锁（审计 H2）。
_tsm_release_to() {
  local target=$1
  while ((TSM_LOCK_DEPTH > target)); do tsm_lock_release; done
}

# 开机/计时判定主体：
# - confirmed：重应用锁定（运行时规则不跨重启，开机恢复零端口），
#   并查开机 unit 就位、缺失/损坏补装（第九轮 1）；
# - pending 未到期：重应用规则并重新武装剩余计时；
# - pending 已过期/形似损坏/deadline 远未来：回滚。
# 退出码：0 正常，1 瞬时失败（systemd 退避重试），2 终局失败
# （RestartPreventExitStatus=2，不进无限重试环：状态未知/
# rollback-failed/foreign 表/快照无坏等确定性失败须人工，
# 第九轮 4），75 锁忙（退避重试）。
tsm_guard_bootcheck() {
  local _depth=$TSM_LOCK_DEPTH _rc=0
  _tsm_guard_scan_scope_begin
  _tsm_guard_bootcheck_impl || _rc=$?
  _tsm_guard_scan_scope_end
  # 取证文件保留上限清理（第九轮 4）：每次判定后收口，
  # 无限重试也不无界堆积。锁忙（75）时另一进程可能正在
  # 恢复取证，不并发清理。
  ((_rc == 75)) || _tsm_guard_prune_evidence
  _tsm_release_to "$_depth"
  return $_rc
}

# bootcheck 路径确保开机 unit：systemd 可用（或测试模式）时查
# 全文就位并补装；无 systemd 时明确警告不跨重启，不写无用 unit。
_tsm_guard_bootcheck_ensure_units() {
  if tsm_systemd_available || tsm_test_mode; then
    if _tsm_guard_ensure_boot_units; then
      return 0
    fi
    log_error "开机兜底 unit 缺失/损坏且补装失败，锁定/回滚将不跨重启，请立即核查 systemd unit 与 drop-in。"
    return 1
  fi
  log_warn "$(_tsm_systemd_unavailable_reason)：锁定不跨重启，重启后须立即 tvm audit 复核。"
  return 0
}


# pending 重应用+刷新证明+按剩余时间重新武装（第二十
# 六轮中危 3 抽取，bootcheck 与 repair 共用）：deadline
# 绝不延长。返回 0 成功，1 瞬时失败（基线/武装/写
# 状态/补装 unit），2 重应用确定性失败，3 重应用瞬时
# 失败，4 重应用期间窗口到期。调用方决定回滚或报错。
# $3=1 表示调用方证据校验已失败（第三十三轮 A3）：
# 重写状态时 baseline_sha256 写全零留痕（格式合法、
# 与新基线文件必不符），confirm 证据校验真拒，不许
# 刷新基线哈希把基线维度证据缺口洗白。repair 路径
# 证据预检通过后不传此参，行为不受影响。返回 5=
# 证据失败且状态写盘被防降级确定性拒绝（第三十四
# 轮：剥 generation/snapshot_sha256 保留标记时全零
# 不落盘，此前映射瞬时 1 使 bootcheck 每次 rc=1
# 循环重武装；调用方映射终局 2，不循环）。
_tsm_guard_pending_reapply() { # backend deadline [evidence_failed]
  local backend=$1 deadline=$2 evidence_failed=${3:-0} rc=0
  tsm_guard_reapply_lock "$backend" || rc=$?
  if ((rc == 2)); then return 2; fi
  if ((rc != 0)); then return 3; fi
  # 重应用后刷新新连接证明（第十五轮中危 3）：基线/
  # 阈值以本次重应用时刻为准；捕获失败瞬时重试，
  # 不留无证明 pending。lock_uptime_ticks 同步刷新，
  # 读不到落 0，confirm 按旧 pending 口径 fail-closed。
  local lock_epoch=$(( $(date +%s) + 1 )) lock_boot_epoch=0
  local lock_uptime_ticks=0
  lock_boot_epoch=$(_tsm_guard_boot_epoch_now) ||
    lock_boot_epoch=0
  lock_uptime_ticks=$(_tsm_guard_lock_uptime_ticks_now) ||
    lock_uptime_ticks=0
  if ! _tsm_guard_baseline_capture; then
    log_error "pending 规则已重应用，但 confirm 新连接基线捕获失败。"
    return 1
  fi
  # 重应用/基线捕获耗时须扣除（第二十四轮 M2）：武装
  # 前重算 remain 并复检 deadline，已到期不武装。
  local now remain kind_pid="" kind="" pid=""
  now=$(date +%s)
  remain=$((10#$deadline - now))
  if ((remain <= 0)); then
    log_warn "pending 重应用期间确认窗口已到期，不再重新武装。"
    return 4
  fi
  ((remain > 86400)) && remain=86400
  # 基线哈希武装前算（第二十九轮中危 2）：算不出
  # 不武装未记录的 timer、不写降级状态。
  local baseline_hash=""
  baseline_hash=$(_tsm_file_sha256 \
    "$(_tsm_guard_baseline_path)" || true)
  if [[ -z $baseline_hash ]]; then
    log_error "pending 基线哈希计算失败（sha256sum 缺失/基线不可读），不重新武装。"
    return 1
  fi
  # 证据已失败：全零留痕代替实算哈希（见函数头）。
  # 实算仍先做，sha256sum 缺失等瞬时失败口径不变。
  if [[ $evidence_failed == 1 ]]; then
    baseline_hash=0000000000000000000000000000000000000000000000000000000000000000
  fi
  # 证据失败×写盘确定性拒绝预检（第三十四轮，
  # 第三十五轮 M1 修出口）：带标记状态证据字段被
  # 剥/畸形/标记畸形时 write_state 防降级必拒。
  # 此前预检命中直接终局不武装不 ensure——重启
  # 场景原计时已死、boot unit 可能缺失，自动回滚
  # 出口丢失而日志称等待。现预检只跳过注定被拒
  # 的完整写盘，仍武装一次计时+ensure boot
  # units+窄口径更新 timer 记录，再返回 5 映射
  # 终局 2（RestartPreventExitStatus=2 不成环）；
  # 武装/ensure/记录任一失败返回 1 退避。
  local write_refused=0
  if [[ $evidence_failed == 1 ]] &&
     _tsm_guard_evidence_trace_present; then
    local _old_fmt _old_gen _old_snap
    _old_fmt=$(tsm_guard_read state_format 2>/dev/null || true)
    _old_gen=$(tsm_guard_read generation 2>/dev/null || true)
    _old_snap=$(tsm_guard_read snapshot_sha256 2>/dev/null || true)
    if { _tsm_guard_key_present state_format &&
         [[ $_old_fmt != 2 ]]; } ||
       [[ ! $_old_gen =~ ^[A-Za-z0-9._-]{1,128}$ ]] ||
       [[ ! $_old_snap =~ ^[0-9a-f]{64}$ ]] ||
       ! _tsm_guard_key_present tailnet_ports; then
      write_refused=1
      log_error "pending 证据字段被剥离/畸形且带 state_format 标记，完整状态写盘将被防降级拒绝（确定性失败）；仍重新武装回滚计时并确保 boot unit，保住到期/重启回滚出口。"
    fi
  fi
  if ((write_refused == 0)); then
    kind_pid=$(tsm_guard_start_timer "$backend" "$remain") || return 1
    kind=${kind_pid%% *} pid=${kind_pid##* }
    if ! tsm_guard_write_state "$backend" "$deadline" "$pid" pending "$kind" "$lock_epoch" "$lock_boot_epoch" "$lock_uptime_ticks" "" "" "$baseline_hash"; then
      log_error "pending 状态重写失败（计时已武装，deadline 不变）。"
      # 证据失败时写盘被拒按确定性终局计（第三十
      # 四轮整类），与预检路径统一收口：补 ensure
      # 与 timer 记录更新后返回 5。
      if [[ $evidence_failed == 1 ]]; then
        write_refused=1
      else
        return 1
      fi
    else
      if ! _tsm_guard_bootcheck_ensure_units; then
        log_error "pending 规则已重应用并重新武装计时，但开机 unit 未就位。"
        return 1
      fi
      log_info "guard 仍在确认窗口内（剩余 ${remain}s），规则已重应用并重新武装回滚计时。"
      return 0
    fi
  fi
  # 写盘被拒收口（第三十五轮 M1）：武装（预检路径
  # 尚未武装；武装前重算 remain 防过期武装）+
  # ensure + timer 记录更新，三者都尝试后定码。
  local arm_rc=0 ensure_rc=0 record_rc=0
  if [[ -z $kind ]]; then
    now=$(date +%s)
    remain=$((10#$deadline - now))
    if ((remain <= 0)); then
      log_warn "pending 重应用期间确认窗口已到期，不再重新武装。"
      return 4
    fi
    ((remain > 86400)) && remain=86400
    kind_pid=$(tsm_guard_start_timer "$backend" "$remain") ||
      arm_rc=$?
    if ((arm_rc == 0)); then
      kind=${kind_pid%% *} pid=${kind_pid##* }
    fi
  fi
  _tsm_guard_bootcheck_ensure_units || ensure_rc=$?
  if ((arm_rc == 0)); then
    _tsm_guard_update_timer_record "$kind" "$pid" ||
      record_rc=$?
  fi
  if ((arm_rc != 0)); then
    if ((ensure_rc != 0)); then
      log_error "pending 证据失败且完整状态写盘被拒，回滚计时武装失败、boot unit 亦未就位，自动回滚出口未确认；返回瞬时失败（systemd 路径退避重试，手动调用不会自动重试，须重跑 bootcheck/repair 或 unlock），请勿仅等待，立即经救援控制台核查或 tvm unlock。"
    else
      log_error "pending 证据失败且完整状态写盘被拒，回滚计时武装失败，自动回滚出口未确认（boot unit 已确保）；返回瞬时失败（systemd 路径退避重试，手动调用不会自动重试，须重跑 bootcheck/repair 或 unlock），请勿仅等待，立即经救援控制台核查或 tvm unlock。"
    fi
    return 1
  fi
  if ((record_rc != 0)); then
    log_error "pending 证据失败且完整状态写盘被拒，回滚计时已重新武装（kind=$kind），但状态内 timer 记录更新失败，audit/repair 可能误判；返回瞬时失败（systemd 路径退避重试，手动调用不会自动重试，须重跑 bootcheck/repair 或 unlock），请经救援控制台核查或 tvm unlock。"
    return 1
  fi
  if ((ensure_rc != 0)); then
    log_error "pending 证据失败且完整状态写盘被拒，回滚计时已重新武装（kind=$kind，deadline 不变），但 boot unit 未就位，重启出口未确认；本机到期仍触发回滚判定，返回瞬时失败（systemd 路径退避补装，手动调用不会自动重试，须重跑 bootcheck/repair 补装）。"
    return 1
  fi
  if [[ $kind == nohup ]]; then
    log_error "pending 证据失败且完整状态写盘被拒；已重新武装 nohup 回滚计时（deadline 不变），但重启后计时消失且无 boot 兜底，请勿重启。confirm 将被拒；到期自动回滚，或经救援控制台核查后 tvm unlock/重新 lock。"
  else
    log_error "pending 证据失败且完整状态写盘被拒；已重新武装回滚计时并确保 boot unit（kind=$kind，deadline 不变）。confirm 将被拒；到期或重启后由 bootcheck 执行回滚判定，或经救援控制台核查后 tvm unlock/重新 lock。"
  fi
  return 5
}

_tsm_guard_bootcheck_impl() {
  local _rc=0
  tsm_lock_acquire_wait 30 || _rc=$?
  ((_rc == 0)) || return $_rc
  local status backend deadline now force_rollback=0
  status=$(tsm_guard_status)
  backend=$(tsm_guard_effective_backend || true)
  case $status in
    confirmed)
      if ! tsm_guard_backend_valid "$backend"; then
        log_error "guard confirmed 但后端未知/损坏，无法重应用锁定，请立即 tvm audit 核查。"
        return 2
      fi
      # 证据绑定（第三十一轮 A3）：快照缺失/代次/
      # 哈希不符/字段全剥时红字非零，但仍重应用
      # 锁定——不因证据问题放弃恢复零端口；证据
      # 不足是确定性失败，重应用成功后以终局码 2
      # 收尾（不进退避重试环），等人工 unlock/
      # 重新 lock 升级证据绑定。
      local evidence_rc=0 evidence_out=""
      evidence_out=$(_tsm_guard_evidence_content_check \
        "$backend" confirmed 2>&1) || evidence_rc=$?
      local evidence_suffix=""
      if ((evidence_rc != 0)); then
        evidence_suffix=" 证据校验未过：$evidence_out 恢复依据不可信，请经救援控制台核查后 tvm unlock/重新 lock。"
        # 证据红字先落日志再重应用（第三十四轮低
        # 披露：信号窗口内被杀时证据已留痕，不等
        # 出口汇总）。
        log_error "guard confirmed 证据校验未过：$evidence_out 恢复依据不可信，仍重应用锁定。"
      fi
      local reapply_rc=0 ensure_rc=0
      tsm_guard_reapply_lock "$backend" || reapply_rc=$?
      # 无论重应用结果都查补开机 unit（第九轮 1）：unit 损坏时
      # 本次靠 window timer/手动触发跑到判定，下次重启无兜底。
      _tsm_guard_bootcheck_ensure_units || ensure_rc=$?
      if ((reapply_rc == 2)); then
        log_error "guard confirmed 重应用遇确定性失败（终局，不自动重试），状态保留 confirmed，公网可能已暴露，请立即经救援控制台核查。$evidence_suffix"
        return 2
      fi
      if ((reapply_rc != 0)); then
        log_error "guard confirmed 但锁定规则重应用失败，公网可能已暴露，将退避重试，请立即 tvm audit 核查。$evidence_suffix"
        return 1
      fi
      if ((ensure_rc != 0)); then
        log_error "guard confirmed 锁定已重应用，但开机 unit 未就位，将退避重试补装。$evidence_suffix"
        return 1
      fi
      if ((evidence_rc != 0)); then
        log_error "guard confirmed 证据校验未过：$evidence_out 锁定规则已重应用、开机 unit 就位，但恢复依据不可信（终局，不自动重试），请经救援控制台核查后 tvm unlock/重新 lock。"
        return 2
      fi
      log_info "guard confirmed：锁定规则已重应用（开机恢复），开机 unit 就位。"
      return 0
      ;;
    pending) ;;
    pending*)
      # pending 形似损坏（pendingX 等）：按已过期回滚，不 fail-open。
      log_warn "guard 状态形似 pending 但损坏（status=$(tsm_strip_ctrl "$status")），按已过期回滚。"
      force_rollback=1
      ;;
    none|unlocked|rolled-back)
      # 终态但开机 unit 残留（此前卸载失败，含 none/noop 与
      # 遮蔽/drop-in 残留，第十轮低危）：重试卸载，失败返回 1
      # 退避重试，不留 unit 在重启时空转判定。
      if _tsm_guard_boot_units_residual_present; then
        if ! tsm_guard_uninstall_boot_units; then
          log_error "guard 已是 $status，但开机 unit 卸载失败，将退避重试；请核查 systemd unit。"
          return 1
        fi
        log_info "guard $status：残留开机 unit 已卸载。"
      fi
      return 0
      ;;
    rollback-failed)
      log_error "guard 处于 rollback-failed，防火墙状态不明，请经救援控制台核查。"
      return 2
      ;;
    *)
      log_error "guard 状态未知或损坏（status=$(tsm_strip_ctrl "$status")），拒绝自动判定，请 tvm audit 核查；核查后 tvm unlock 或经救援控制台手动恢复。"
      return 2
      ;;
  esac
  if ! tsm_guard_backend_valid "$backend"; then
    log_error "guard pending 但后端未知/损坏，无法自动回滚，请立即经救援控制台检查防火墙。"
    tsm_guard_write_state "${backend:-unknown}" 0 0 rollback-failed "" ||
      log_error "rollback-failed 状态写入也失败，请经救援控制台手动检查。"
    return 2
  fi
  deadline=$(tsm_guard_read deadline_epoch)
  now=$(date +%s)
  local deadline_rc=0
  tsm_guard_deadline_check "$deadline" "$now" || deadline_rc=$?
  if ((deadline_rc == 2)); then
    log_warn "guard deadline 远在未来（deadline=$deadline），视为状态损坏，按已过期回滚。"
    force_rollback=1
  fi
  # pending 证据绑定（第三十二轮 A3，第三十三轮
  # 前移）：与 confirmed 同口径，证据全剥/快照
  # 缺失/代次哈希双不符时仍重应用/回滚（不砖、
  # 不阻断恢复），但红字携带到每个出口终局：
  # 重应用成功终局 2 且基线哈希全零留痕使
  # confirm 真被拒；瞬时失败保留退避码 1 但文案
  # 报证据；回滚成功但证据失败终局 2。校验须在
  # 所有 pending 出口分支前统一执行（未到期重
  # 应用、pending_rc 各分支、deadline 过期、
  # pending-like/远未来 force_rollback、回滚
  # 成功/确定性/瞬时），且在重应用重写状态
  # 之前，免得新基线洗白旧证据缺口。后端未知
  # 出口在校验前已终局 2（后端本身不可信时
  # 证据校验无从以哪个后端为准）。
  local evidence_rc=0 evidence_out="" evidence_suffix=""
  evidence_out=$(_tsm_guard_evidence_content_check \
    "$backend" pending 2>&1) || evidence_rc=$?
  if ((evidence_rc != 0)); then
    evidence_suffix=" 证据校验未过：$evidence_out 恢复依据不可信。"
    log_error "guard pending 证据校验未过：$evidence_out 恢复依据不可信，仍执行重应用/回滚判定。"
  fi
  if ((force_rollback == 0 && deadline_rc == 0)); then
    local pending_rc=0 evidence_failed=0
    ((evidence_rc != 0)) && evidence_failed=1
    _tsm_guard_pending_reapply "$backend" "$deadline" \
      "$evidence_failed" || pending_rc=$?
    case $pending_rc in
      0)
        if ((evidence_rc != 0)); then
          log_error "guard pending 证据校验未过：$evidence_out 锁定规则已重应用并重新武装回滚计时（deadline 不变），但恢复依据不可信（终局，不自动重试）；confirm 将被拒，请等待自动回滚或经救援控制台核查后 tvm unlock/重新 lock。"
          return 2
        fi
        return 0 ;;
      5)
        # 证据失败写盘确定性拒绝（第三十四轮，
        # 第三十五轮 M1）：已武装一次计时+ensure
        # 后终局 2，Prevent 不重试不成环；状态
        # 保持 pending，到期/重启回滚出口已保。
        log_error "guard pending 证据校验未过：$evidence_out 状态写盘被防降级拒绝，已重新武装回滚计时并确保 boot unit（终局，不自动重试）；confirm 将被拒，到期自动回滚或经救援控制台核查后 tvm unlock/重新 lock。"
        return 2 ;;
      1)
        # 瞬时失败退避重试，但证据失败不许被吞
        # （第三十三轮 A3）：至少报 evidence_out。
        # 武装可能失败，不无条件称等待自动回滚。
        if ((evidence_rc != 0)); then
          log_error "guard pending 证据校验未过：$evidence_out 重应用/重新武装瞬时失败（退避重试），恢复依据不可信；confirm 将被拒，请勿仅等待，自动回滚出口以武装结果为准（见上），或经救援控制台核查后 tvm unlock/重新 lock。"
        fi
        return 1 ;;
      2)
        log_error "pending 期间规则重应用遇确定性失败，执行回滚判定以免状态与规则脱节。$evidence_suffix" ;;
      3)
        log_error "pending 期间规则重应用失败，执行回滚以免状态与规则脱节。$evidence_suffix" ;;
      4)
        if ((evidence_rc != 0)); then
          log_error "pending 重应用期间确认窗口已到期，执行回滚。$evidence_suffix"
        fi
        ;;
    esac
  fi
  log_warn "锁网确认超时，自动回滚防火墙。"
  # 确定性恢复失败分类（第九轮 4）：快照无/坏、foreign 表重试
  # 不会自愈，写 rollback-failed 终局码 2 等人工；执行/校验类
  # 失败可能是锁竞争等瞬时问题，保留 pending 退避重试回滚，
  # 不一失败就写 rollback-failed 把可自愈失败变终局。
  local restore_deterministic=0
  if [[ ! -f $TSM_FW_SNAPSHOT ]] ||
     ! tsm_fw_snapshot_validate "$backend" 2>/dev/null ||
     { [[ $backend == nftables ]] && _tsm_guard_snapshot_foreign; }; then
    restore_deterministic=1
  fi
  if tsm_fw_restore "$backend"; then
    _tsm_guard_baseline_clear || true
    if ! tsm_guard_write_state "$backend" 0 0 rolled-back ""; then
      log_error "防火墙已回滚但状态写入失败（仍为 pending），下次判定重试写入。$evidence_suffix"
      return 1
    fi
    if ! tsm_guard_uninstall_boot_units; then
      log_error "防火墙已回滚，但开机 unit 卸载失败，将退避重试卸载。$evidence_suffix"
      return 1
    fi
    if ((evidence_rc != 0)); then
      log_error "防火墙已回滚到锁网前快照，但证据校验未过：$evidence_out 恢复依据不可信（终局，不自动重试），请经救援控制台核查后重新 lock。"
      return 2
    fi
    log_warn "防火墙已回滚到锁网前快照。"
    return 0
  fi
  if ((restore_deterministic)); then
    if tsm_guard_write_state "$backend" "$deadline" 0 rollback-failed ""; then
      log_error "自动回滚确定性失败（快照无/坏或 foreign 表，终局不自动重试）！状态已记录为 rollback-failed，请立即经救援控制台检查防火墙，处理后运行 tvm unlock 转残留清理。$evidence_suffix"
    else
      log_error "自动回滚确定性失败且状态写入失败！请立即经救援控制台检查防火墙。$evidence_suffix"
    fi
    return 2
  fi
  log_error "自动回滚瞬时失败（状态保留 pending），将退避重试回滚；持续失败请经救援控制台检查防火墙。$evidence_suffix"
  return 1
}

# nohup 计时器主体：睡满后走同一回滚判定。
tsm_guard_rollback_worker() {
  local backend=$1 timeout=$2
  : "$backend" # 后端以状态文件为准，参数仅兼容旧调用
  if [[ ! $timeout =~ ^(0|[1-9][0-9]*)$ ]] || ((${#timeout} > 6)); then
    log_warn "回滚计时参数无效（$timeout），立即执行回滚判定。"
    tsm_guard_bootcheck
    return $?
  fi
  sleep "$timeout"
  # deadline 以状态文件为准；睡满即视为到期（容差由 bootcheck 判定）。
  # 等锁超时（75）/瞬时失败（1）退避重试，不一次性消费（审计
  # M8）；终局失败（2）停止重试。默认无限退避重试不静默放弃
  # （第八轮 3，与 systemd 路径一致），间隔逐次翻倍有上限
  # （第九轮 4）；重试间隔/次数可调（测试用，
  # TSM_ROLLBACK_RETRY_MAX=0 为无限）。
  # 数值环境变量白名单校验后才进算术/sleep（防算术注入，M11）
  local retry_max=${TSM_ROLLBACK_RETRY_MAX:-0} retry_sec=${TSM_ROLLBACK_RETRY_SEC:-30}
  _tsm_uint_in_range "$retry_max" 0 1000 || retry_max=0
  _tsm_uint_in_range "$retry_sec" 0 3600 || retry_sec=30
  local attempt=0 rc=0 delay
  while :; do
    rc=0
    tsm_guard_bootcheck || rc=$?
    ((rc == 0 || rc == 2)) && return $rc
    attempt=$((attempt + 1))
    if ((10#$retry_max > 0 && attempt > 10#$retry_max)); then
      log_error "回滚判定重试 $attempt 次仍失败（rc=$rc），放弃；请经救援控制台核查。"
      return $rc
    fi
    delay=$(_tsm_guard_retry_delay "$attempt" "$rc" "$retry_sec")
    sleep "$delay"
  done
}

# 锁网状态门：pending 已过期先触发回滚判定；pending/confirmed/
# rollback-failed/未知状态拒绝（未知状态 fail-closed，审计 M3）。
# 输出当前状态到 stdout，错误信息到 stderr。
# $1=readonly 时只分类报告、绝不触发回滚/写日志
# （第二十六轮 H2：lock --dry-run 此前经本门调用
# bootcheck，pending 过期时 dry-run 实际执行回滚解锁）。
# readonly 返回 2 专指 pending 已过期/损坏（第二十七轮
# 低危）：正式 lock 会先回滚判定、成功后可继续，不是
# 必然被拒绝，dry-run 报告口径须与真拒绝区分（假阴性）。
_tsm_lock_status_gate() {
  local mode=${1:-mutating} status deadline now class
  status=$(tsm_guard_status)
  class=$(tsm_guard_status_class "$status")
  if [[ $class == pending || $class == pending-like ]]; then
    deadline=$(tsm_guard_read deadline_epoch 2>/dev/null || true)
    now=$(date +%s)
    if [[ $class == pending-like ]] || ! tsm_guard_deadline_check "$deadline" "$now"; then
      if [[ $mode == readonly ]]; then
        local pending_kind=损坏
        if [[ $class == pending ]] &&
           tsm_epoch_valid "$deadline" &&
           ((now > 10#$deadline)); then
          pending_kind=已过期
        fi
        printf '注意：已有%s的 pending 锁网（status=%s）；正式 lock 会先执行回滚判定，回滚成功后可继续锁网，本次只读预检未做任何变更。\n' \
          "$pending_kind" "$(tsm_strip_ctrl "$status")" >&2
        return 2
      fi
      log_warn "发现已过期/损坏的 pending 锁网（status=$(tsm_strip_ctrl "$status")），先执行回滚判定。"
      # 不吞 bootcheck 信号（第三十四轮低披露，
      # 第三十五轮低危扩格）：rc=2 终局、rc=1
      # 瞬时（如回滚成功但 boot unit 卸载失败，
      # 证据失败信号被降级）即使状态已转
      # rolled-back 也明说并拒绝本次 lock，复核
      # 后重试才继续。bootcheck 本身码义不变
      # （rc=1 保留 systemd 退避重试卸载语义），
      # 只在状态门拦截。
      local boot_rc=0
      tsm_guard_bootcheck || boot_rc=$?
      if ((boot_rc == 2)); then
        printf '错误：过期 pending 回滚判定终局失败（rc=2，证据校验未过或确定性失败，见上），拒绝本次 lock。请 tvm audit 复核、经救援控制台核查后重试 lock。\n' >&2
        return 1
      fi
      if ((boot_rc == 75)); then
        printf '错误：过期 pending 回滚判定等锁超时（rc=75，另一 tvm 进程持锁），拒绝本次 lock。稍后重试。\n' >&2
        return 1
      fi
      if ((boot_rc != 0)); then
        printf '错误：过期 pending 回滚判定未完全成功（rc=%s，见上：可能为开机 unit 卸载失败/证据校验未过），拒绝本次 lock。请 tvm audit 复核、经救援控制台核查后重试 lock。\n' \
          "$boot_rc" >&2
        return 1
      fi
      status=$(tsm_guard_status)
    fi
  fi
  case $status in
    pending)
      printf '错误：已有待确认的锁网（guard pending）。先 confirm 或等回滚，再重试。\n' >&2
      return 1
      ;;
    confirmed)
      printf '错误：当前已处于锁定状态（guard confirmed）。如需重新锁网，先 tvm unlock 恢复快照。\n' >&2
      return 1
      ;;
    rollback-failed)
      printf '错误：上次回滚失败（rollback-failed），防火墙状态不明。先经救援控制台核查并手动恢复，再重试。\n' >&2
      return 1
      ;;
    none|unlocked|rolled-back)
      printf '%s' "$status"
      ;;
    confirmed*)
      printf '错误：guard 状态形似 confirmed 但损坏（status=%s），拒绝锁网。先 tvm audit 核查；确认规则确已锁定后，将状态文件 status 修正为 confirmed 再 tvm unlock，或经救援控制台手动恢复。\n' \
        "$(tsm_strip_ctrl "$status")" >&2
      return 1
      ;;
    *)
      printf '错误：guard 状态未知或损坏（status=%s），拒绝锁网。先 tvm audit 核查，必要时经救援控制台手动恢复后清理状态文件。\n' \
        "$(tsm_strip_ctrl "$status")" >&2
      return 1
      ;;
  esac
}

_tsm_other_backend() {
  case $1 in
    iptables) printf 'nftables' ;;
    nftables) printf 'iptables' ;;
    *) return 1 ;;
  esac
}

_tsm_backend_binary() {
  case $1 in
    iptables) printf 'iptables' ;;
    nftables) printf 'nft' ;;
    *) return 1 ;;
  esac
}

# 另一后端从未用过的证明（第八轮 4，谨慎口径）：状态为
# unlocked/rolled-back 且状态与快照都明确记录本次后端、开机
# unit 已卸载，才算上一周期确为本后端且已完整解锁（解锁当时
# 另一后端已被核查）。状态/快照缺失或记录另一后端一律不算
# 证明——与「另一后端锁定后卸载工具+状态丢失」不可区分。
_tsm_other_backend_never_used() { # $1=本次后端
  local chosen=$1 status state_backend snap_backend=""
  status=$(tsm_guard_status)
  case $status in
    unlocked|rolled-back) ;;
    *) return 1 ;;
  esac
  state_backend=$(tsm_guard_read backend 2>/dev/null || true)
  [[ ${state_backend,,} == "$chosen" ]] || return 1
  declare -F tsm_fw_snapshot_backend >/dev/null || return 1
  snap_backend=$(tsm_fw_snapshot_backend 2>/dev/null || true)
  [[ $snap_backend == "$chosen" ]] || return 1
  # boot unit 文件残留（哪怕未 enable）说明上一周期未完整卸载，
  # 不算证明。
  local unit_dir=/etc/systemd/system
  tsm_test_mode && unit_dir=$TSM_STATE/systemd
  [[ ! -e $unit_dir/tsm-guard-rollback.service &&
     ! -e $unit_dir/tsm-guard-rollback.timer ]]
}

# lock 前另一后端门（审计 M7 + 第八轮 4）：另一后端有残留/
# 无法判定拒绝；另一后端二进制缺失且无法证明从未用过同样
# 拒绝——否则另一后端锁定后卸载工具、状态丢失，再 lock 会
# 覆盖快照形成双后端锁定。指引安装对应工具后重试。
_tsm_lock_other_backend_gate() { # $1=本次后端
  local backend=$1 other other_bin other_rc=0
  other=$(_tsm_other_backend "$backend") || return 1
  other_bin=$(_tsm_backend_binary "$other") || return 1
  if ! tsm_have "$other_bin"; then
    if _tsm_other_backend_never_used "$backend"; then
      return 0
    fi
    printf '错误：另一防火墙后端（%s）的工具 %s 缺失，无法确认无 TSM 锁定残留，拒绝锁网以免覆盖原快照形成双后端锁定。请安装 %s 包（提供 %s 命令）后重试，或经救援控制台核查。\n' \
      "$other" "$other_bin" "$other" "$other_bin" >&2
    return 1
  fi
  tsm_fw_residual_present "$other" || other_rc=$?
  if ((other_rc == 0 || other_rc == 3)); then
    printf '错误：另一防火墙后端（%s）存在 TSM 锁定残留，拒绝锁网以免覆盖原快照。先运行 tvm unlock 清理残留，再重试。\n' "$other" >&2
    return 1
  elif ((other_rc == 2)); then
    printf '错误：无法判定另一防火墙后端（%s）是否有 TSM 残留，拒绝锁网。请经救援控制台核查后重试。\n' "$other" >&2
    return 1
  fi
  return 0
}

# lock 共享预检（第二十六轮中危 5）：dry-run 与正式
# lock 共用同一清单，不再两边各维护一份。返回
# 0=全过 1=失败（正式 lock 拒绝）2=仅降级（poison/
# nohup：正式 lock 可试运行但 confirm 必拒或不跨重启，
# dry-run 按未完全通过报）。只读：不写状态/快照/日志，
# 快照可行性用生成函数只读跑一遍（不落盘）。
_tsm_lock_preflight_extra() { # backend [held=1 持锁复检]
  local backend=$1 held=${2:-0} fail=0 degraded=0 bin rc=0
  bin=$(_tsm_backend_binary "$backend") || return 1
  if ! tsm_have sha256sum; then
    printf '预检未过：sha256sum 缺失（coreutils），证据哈希无法落盘，正式 lock 将被拒绝。\n' >&2
    fail=1
  fi
  if ! tsm_have "$bin"; then
    printf '预检未过：后端 %s 的工具 %s 缺失，正式 lock 将被拒绝。\n' \
      "$backend" "$bin" >&2
    fail=1
  fi
  if [[ $backend == iptables ]] && tsm_ipv6_enabled &&
     ! tsm_have ip6tables; then
    printf '预检未过：IPv6 已启用但无 ip6tables，正式 lock 将被拒绝。\n' >&2
    fail=1
  fi
  if tsm_have "$bin"; then
    rc=0
    tsm_fw_residual_present "$backend" || rc=$?
    if ((rc == 0 || rc == 3)); then
      printf '预检未过：本后端（%s）存在 TSM 锁定残留，先运行 tvm unlock 清理。\n' \
        "$backend" >&2
      fail=1
    elif ((rc == 2)); then
      printf '预检未过：无法判定本后端（%s）是否有 TSM 残留。\n' \
        "$backend" >&2
      fail=1
    fi
    if ! _tsm_fw_snapshot_generate "$backend" >/dev/null; then
      printf '预检未过：防火墙快照可行性校验失败（见上），正式 lock 将被拒绝。\n' >&2
      fail=1
    fi
  fi
  # 路径形态与可写性（快照/基线/状态目录）
  local baseline_path
  baseline_path=$(_tsm_guard_baseline_path)
  if [[ -L $TSM_FW_SNAPSHOT || -d $TSM_FW_SNAPSHOT ]]; then
    printf '预检未过：快照路径 %s 是符号链接或目录。\n' "$TSM_FW_SNAPSHOT" >&2
    fail=1
  fi
  if [[ -L $baseline_path ]] ||
     { [[ -e $baseline_path ]] && [[ ! -f $baseline_path ]]; }; then
    printf '预检未过：confirm 基线路径 %s 异常（符号链接/非普通文件）。\n' \
      "$baseline_path" >&2
    fail=1
  fi
  if [[ -L $TSM_STATE ]] ||
     { [[ -e $TSM_STATE ]] && [[ ! -d $TSM_STATE ]]; }; then
    printf '预检未过：状态目录 %s 是符号链接或非目录。\n' "$TSM_STATE" >&2
    fail=1
  elif [[ -d $TSM_STATE && ! -w $TSM_STATE ]]; then
    printf '预检未过：状态目录 %s 不可写，快照无法落盘。\n' "$TSM_STATE" >&2
    fail=1
  fi
  # 单实例锁忙（瞬时判定，不创建锁文件）；持锁
  # 复检时锁忙是自身持有，跳过此项（第二十八轮）。
  if ((held == 0)) && [[ -e $TSM_LOCK ]] && tsm_have flock &&
     ! flock -n "$TSM_LOCK" true 2>/dev/null; then
    printf '预检未过：已有另一个 tvm 进程持锁，正式 lock 将被拒绝（75）。\n' >&2
    fail=1
  fi
  # poison / nohup 降级披露
  if tsm_systemd_available; then
    local unit_dir
    unit_dir=$(_tsm_guard_boot_unit_dir)
    if _tsm_guard_boot_dropins_present "$unit_dir" ||
       _tsm_guard_boot_shadow_present "$unit_dir"; then
      printf '预检降级：systemd drop-in/遮蔽毒化（poison），正式 lock 只能试运行到确认窗口到期自动回滚，confirm 必然被拒。%s\n' \
        "$(_tsm_guard_poison_suffix)" >&2
      degraded=1
    fi
    if ! tsm_have systemd-run; then
      printf '预检降级：systemd-run 缺失，回滚计时降级 nohup。\n' >&2
      degraded=1
    fi
  else
    printf '预检降级：%s，锁定不跨重启（nohup 计时）。\n' \
      "$(_tsm_systemd_unavailable_reason)" >&2
    degraded=1
  fi
  ((fail)) && return 1
  ((degraded)) && return 2
  return 0
}

# 异类防火墙/虚拟化管理器检测（第二十七轮中危 9）：
# ufw/firewalld 的 input 链可能 DROP tailnet 流量或
# 在重载时覆盖/重排规则，Podman/libvirt 的网桥与
# 转发不在 Docker 放行集内。只检测不自动处置，
# lock 前警告明说共存风险。输出空格分隔名单。
# _tsm_unit_state 已移入 tvm-common.sh（第二十九轮，
# ssh.socket 判定共用同一状态矩阵）。
# 管理器是否实际在场（第二十八轮中危）：二进制
# 存在但 unit 明确 disabled/masked/not-found 时
# 不警告（减假阳性：装了 ufw 但停用是常见形态）；
# active/enabled 或状态未知（systemctl 缺失/
# systemd 未运行/查询超时或报错判 unknown）时
# 按在场计 fail-safe。
_tsm_foreign_manager_present() { # 二进制 unit
  tsm_have "$1" || return 1
  case $(_tsm_unit_state "$2") in
    disabled|not-found) return 1 ;;
    *) return 0 ;;
  esac
}

_tsm_foreign_fw_managers() {
  local out=""
  _tsm_foreign_manager_present ufw ufw.service &&
    out+="ufw "
  _tsm_foreign_manager_present firewall-cmd \
    firewalld.service && out+="firewalld "
  # nftables.service 开机加载 /etc/nftables.conf，
  # 常含 flush ruleset，会清掉锁定表（第二十八轮
  # 中危名单补全）；二进制 nft 本身不算，unit
  # 启用/运行才算。
  # unknown（activating/查询超时/报错，第三十二轮
  # A1）与 active/enabled 同按在场警告：状态判不出
  # 时不假定停用，与 _tsm_foreign_manager_present
  # 的 unknown fail-safe 口径一致；明确 disabled/
  # not-found 才不警告。
  case $(_tsm_unit_state nftables.service) in
    active|enabled|unknown) out+="nftables.service " ;;
  esac
  _tsm_foreign_manager_present shorewall \
    shorewall.service && out+="shorewall "
  _tsm_foreign_manager_present ferm ferm.service &&
    out+="ferm "
  _tsm_foreign_manager_present fail2ban-client \
    fail2ban.service && out+="fail2ban "
  tsm_have podman && out+="Podman "
  if tsm_have virsh || tsm_have libvirtd; then
    out+="libvirt "
  fi
  local path name
  for path in /sys/class/net/virbr* /sys/class/net/podman* \
              /sys/class/net/cni-podman*; do
    [[ -e $path ]] || continue
    name=${path##*/}
    case $name in
      virbr*) case " $out " in *" libvirt "*) ;; *)
        out+="libvirt($name) " ;; esac ;;
      *) case " $out " in *" Podman "*) ;; *)
        out+="Podman($name) " ;; esac ;;
    esac
  done
  printf '%s' "${out% }"
}

# 转发警告（第二十五轮中危 5 + 第二十七轮中危 9）：
# 本机开着 ip_forward 时转发多半是路由器/NAT/VPN
# 网关或容器网络用途，锁网的 FORWARD DROP 只放行
# tailnet/established 与 Docker 网桥 RETURN，其余
# 转发一并切断——Docker 存在不抑制警告（此前有
# Docker 网桥就静默，兼作网关的机器锁完才发现
# 内网断网）。异类防火墙管理器共存另行警告。
# 只警告不拒绝（确认窗口+回滚仍在）。
_tsm_lock_forwarding_warn() {
  _TSM_LOCK_COEXIST_WARNED=""
  local fwd4=0 fwd6=0
  if tsm_test_mode && [[ -n ${TSM_IP_FORWARD4+x} ]]; then
    fwd4=$TSM_IP_FORWARD4
  elif [[ -r /proc/sys/net/ipv4/ip_forward ]]; then
    fwd4=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null ||
      echo 0)
  fi
  if tsm_test_mode && [[ -n ${TSM_IP_FORWARD6+x} ]]; then
    fwd6=$TSM_IP_FORWARD6
  elif [[ -r /proc/sys/net/ipv6/conf/all/forwarding ]]; then
    fwd6=$(cat /proc/sys/net/ipv6/conf/all/forwarding \
      2>/dev/null || echo 0)
  fi
  if [[ $fwd4 == 1 || $fwd6 == 1 ]]; then
    printf '警告：本机开启了 IP 转发（ipv4=%s ipv6=%s）：锁网后 FORWARD 只放行 tailnet/established 与 Docker 网桥（docker0/br-<12位十六进制>）RETURN，其余转发（路由器/NAT/VPN 网关、libvirt/Podman/自定义网桥网络）将被 DROP。若本机兼作网关或跑非 Docker 容器/虚拟机网络，确认可接受再继续。\n' \
      "$fwd4" "$fwd6" >&2
  fi
  local managers
  managers=$(_tsm_foreign_fw_managers)
  # 记录用户实际看到的共存名单（第二十九轮中危
  # 5）：确认后 TOCTOU 复检与此比对，新出现拒绝。
  _TSM_LOCK_COEXIST_WARNED=$managers
  if [[ -n $managers ]]; then
    printf '警告：检测到异类防火墙/虚拟化管理器（%s）：其 input 链可能 DROP tailnet 流量导致 confirm 失败（靠回滚兜底），规则重载可能覆盖或重排锁定规则，Podman/libvirt 网桥转发不在 Docker 放行集内将被 DROP。audit 只报共存不查其链内容；共存前请在测试机验证，或停用后锁网。\n' \
      "$managers" >&2
  fi
  # 自定义名网桥出路（第二十七轮中危 6）
  local custom
  custom=$(tsm_custom_bridges | tr '\n' ' ')
  if [[ -n ${custom//[[:space:]]/} ]]; then
    printf '警告：发现未识别的网桥接口（%s）：不在 Docker 网桥放行集（docker0/br-<12位十六进制>）内，锁网后其转发将被 DROP。若是 Docker 自定义网桥名（com.docker.network.bridge.name），请重建该网络去掉自定义名、让 Docker 分配 br-<12位十六进制> 接口后运行 tvm repair 纳入；本项目不自动放行任意网桥名。\n' \
      "$custom" >&2
  fi
  return 0
}

# 锁网主流程。参数：--dry-run / --yes-i-have-rescue-console
tsm_lock() {
  local _depth=$TSM_LOCK_DEPTH _rc=0
  _tsm_lock_impl "$@" || _rc=$?
  # 取证清理收口；dry-run 不做任何变更、锁忙不并发清理。
  case " $* " in
    *" --dry-run "*) ;;
    *) ((_rc == 75)) || _tsm_guard_prune_evidence ;;
  esac
  _tsm_release_to "$_depth"
  return $_rc
}

# lock 立即回滚收口（第九轮低危）：rolled-back 写成功后卸开机
# unit，不留 unit 空转，也不挡另一后端从未用过证明（证明要求
# unit 已卸载）；写失败保留 unit 供开机判定重试回滚。
_tsm_lock_rolled_back_cleanup() { # backend
  _tsm_guard_baseline_clear || true
  if tsm_guard_write_state "$1" 0 0 rolled-back ""; then
    tsm_guard_uninstall_boot_units ||
      log_warn "已回滚，但开机 unit 卸载失败，请手动检查 tsm-guard-rollback.service/timer。"
  else
    log_error "已回滚但 rolled-back 状态写入失败（仍为 pending）；下次 tvm lock 将先触发回滚判定。"
  fi
}

_tsm_lock_impl() {
  local dry_run=0 rescue_yes=0 arg
  for arg in "$@"; do
    case $arg in
      --dry-run) dry_run=1 ;;
      --yes-i-have-rescue-console) rescue_yes=1 ;;
      *)
        printf '错误：lock 未知参数：%s\n' "$arg" >&2
        return 64
        ;;
    esac
  done
  local backend
  backend=$(tsm_fw_backend)
  if [[ $backend == none ]]; then
    printf '错误：未检测到 iptables 或 nftables，无法锁网。\n' >&2
    return 1
  fi
  local plan
  plan=$(tsm_fw_plan "$backend") || return 1

  if ((dry_run)); then
    # dry-run 前置预检（第二十五轮中危 6）：与正式 lock
    # 同口径跑状态门/另一后端门/Tailscale 前置/ExecStart
    # 预检，任一不过退出码 1 并明说正式 lock 将被拒绝，
    # 不再恒返回 0 误导自动化。dry-run 本身不要求 root，
    # 非 root 时明说正式 lock 须 sudo。
    local dry_rc=0
    printf '== 锁网 dry-run（后端=%s，不执行）==\n' "$backend"
    printf '版本 %s\n%s\n' "$TSM_VERSION_LABEL" "$plan"
    printf '确认窗口：%ss，超时自动回滚到快照。\n' "$TSM_GUARD_TIMEOUT"
    if ! tsm_test_mode && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      printf '预检未过：当前非 root，正式 lock 须 sudo 运行（dry-run 计划仅供预览）。\n' >&2
      dry_rc=1
    fi
    local gate_rc=0
    _tsm_lock_status_gate readonly >/dev/null || gate_rc=$?
    if ((gate_rc == 2)); then
      # 过期 pending 假阴性修正（第二十七轮低危）：正式
      # lock 先回滚判定、成功后可继续，不报「将被拒绝」；
      # 但 dry-run 未执行回滚，不按全部通过计、退出码非零。
      printf '预检未完全通过：pending 已过期/损坏，正式 lock 会先执行回滚判定，回滚成功后可继续锁网（不是必然被拒绝）；dry-run 只读未执行回滚，不按全部通过计。想先清理可运行 sudo tvm unlock，或直接正式 lock。\n' >&2
      dry_rc=1
    elif ((gate_rc != 0)); then
      printf '预检未过：guard 状态门拒绝（见上），正式 lock 将被拒绝。\n' >&2
      dry_rc=1
    fi
    _tsm_lock_other_backend_gate "$backend" || {
      printf '预检未过：另一后端门拒绝（见上），正式 lock 将被拒绝。\n' >&2
      dry_rc=1
    }
    if [[ -z ${TSM_GUARD_TIMER_CMD:-} ]] || ! tsm_test_mode; then
      _tsm_guard_exec_precheck || dry_rc=1
    fi
    if ! tsm_tailscale_lock_preconditions >/dev/null; then
      printf '预检未过：Tailscale 管理通道前置条件未满足（见上），正式 lock 将被拒绝。\n' >&2
      dry_rc=1
    fi
    # 白名单含实际 SSH 端口前置（第四十四轮 M4）：
    # dry-run 与正式 lock 同口径，缺实际端口正式
    # lock 拒绝；setup 模块未加载时跳过（判定在
    # setup.sh，guard 只调用不复制口径）。
    if declare -F tsm_setup_lock_whitelist_check >/dev/null; then
      # effective 失败不吞错（第四十六轮低危）：
      # 参数替换失败会把畸形集变空集（全端口）
      # 冒充通过，先捕获并明说。
      local _eff_ports=""
      if ! _eff_ports=$(tsm_tailnet_ports_effective); then
        printf '预检未过：生效白名单集畸形（见上），正式 lock 将被拒绝。\n' >&2
        dry_rc=1
      elif ! tsm_setup_lock_whitelist_check "$_eff_ports"; then
        printf '预检未过：白名单缺 sshd 实际监听端口（见上），正式 lock 将被拒绝。\n' >&2
        dry_rc=1
      fi
    fi
    local extra_rc=0
    _tsm_lock_preflight_extra "$backend" || extra_rc=$?
    if ((extra_rc == 1)); then
      dry_rc=1
    elif ((extra_rc == 2)); then
      printf '预检降级：正式 lock 可试运行但 confirm 必拒或不跨重启（见上），不按全部通过计。\n' >&2
      dry_rc=1
    fi
    _tsm_lock_forwarding_warn
    if ((dry_rc == 0)); then
      printf 'dry-run 预检全部通过（未验证：救援控制台确认、真实规则应用与计时武装结果）。\n'
    fi
    return $dry_rc
  fi

  tsm_require_root || return 1

  # ExecStart 可执行性预检（第十四轮 7）：交互确认/快照
  # 之前先查 env/bash/manager，任一不可执行直接拒绝
  # 锁网，不让用户确认完才在武装计时时失败。测试注入
  # 计时器（TSM_GUARD_TIMER_CMD）不走真实 ExecStart，
  # 有效测试模式下跳过，与 start_timer 语义一致。
  if [[ -z ${TSM_GUARD_TIMER_CMD:-} ]] || ! tsm_test_mode; then
    _tsm_guard_exec_precheck || return 1
  fi

  # 前置校验与交互确认不持单实例锁：用户思考期间不阻塞
  # confirm/bootcheck（审计 M7）。拿锁后复查状态防竞态。
  local status
  status=$(_tsm_lock_status_gate) || return 1
  # 另一后端门在交互确认前先查（第八轮 4），拿锁后复查防竞态
  _tsm_lock_other_backend_gate "$backend" || return 1

  # 前置条件：tailnet 管理通道必须已通且长期可用
  local ip
  ip=$(tsm_tailscale_lock_preconditions) || return 1
  printf 'tailnet 地址：%s（锁网后管理通道）\n' "$ip"

  # 白名单含实际 SSH 端口前置（第四十四轮 M4）：
  # 确认前查，缺实际端口拒绝锁网不进确认；面板
  # 端口不在白名单明说。证据链/判定不变。
  if declare -F tsm_setup_lock_whitelist_check >/dev/null; then
    local _eff_ports=""
    _eff_ports=$(tsm_tailnet_ports_effective) || {
      printf '错误：生效白名单集畸形（见上），拒绝锁网。\n' >&2
      return 1
    }
    tsm_setup_lock_whitelist_check "$_eff_ports" || return 1
  fi

  local extra_rc=0
  _tsm_lock_preflight_extra "$backend" || extra_rc=$?
  if ((extra_rc == 1)); then
    printf '错误：lock 预检未过（见上），拒绝锁网。\n' >&2
    return 1
  elif ((extra_rc == 2)); then
    printf '注意：lock 预检降级（见上），本次只能试运行/不跨重启。\n' >&2
  fi
  _tsm_lock_forwarding_warn
  printf '警告：本版本为 %s，锁网前请确认救援控制台可用。\n' "$TSM_VERSION_LABEL" >&2
  printf '将执行以下防火墙变更（后端=%s）：\n%s\n' "$backend" "$plan"
  printf '锁网后公网入站全部拒绝（含 Docker 发布端口转发），仅 tailnet 可达。\n'
  if ((rescue_yes)); then
    printf '已通过 --yes-i-have-rescue-console 声明救援控制台可用（其余前置条件已校验）。\n'
  else
    tsm_confirm_yes "确认一：VPS 服务商网页控制台/VNC 救援路径已验证可用？" || {
      printf '已取消，未做任何变更。\n'
      return 1
    }
    tsm_confirm_yes "确认二：已用 tailnet 地址 SSH 登录验证过，且确认锁网？${TSM_GUARD_TIMEOUT} 秒内需经 tailnet 新连接执行 tvm confirm，否则自动回滚。" || {
      printf '已取消，未做任何变更。\n'
      return 1
    }
  fi

  tsm_lock_acquire || return $?
  status=$(_tsm_lock_status_gate) || return 1

  # 确认后 TOCTOU 复检（第二十八轮中危）：交互
  # 确认期间管理通道可能断（tailscaled 掉线/sshd
  # 改绑）、poison 可能新出现。持锁后、写快照前
  # 复跑前置与预检：通道失效或预检新失败拒绝；
  # 降级新出现（确认时未降级）同样拒绝——用户是
  # 按未降级口径确认的，不静默变试运行。
  local ip2="" extra_rc2=0 recheck_err=""
  recheck_err=$(mktemp) || recheck_err=/dev/null
  if ! ip2=$(tsm_tailscale_lock_preconditions \
      2>"$recheck_err"); then
    cat "$recheck_err" >&2 2>/dev/null || true
    [[ $recheck_err == /dev/null ]] || rm -f "$recheck_err"
    printf '错误：确认期间管理通道前置条件已失效（见上），拒绝锁网且未做任何变更。修复后重新 lock。\n' >&2
    return 1
  fi
  [[ $recheck_err == /dev/null ]] || rm -f "$recheck_err"
  if [[ $ip2 != "$ip" ]]; then
    printf '错误：确认期间 tailnet 地址已变化（%s -> %s），拒绝锁网且未做任何变更。请重新验证新连接后 lock。\n' \
      "$ip" "$ip2" >&2
    return 1
  fi
  _tsm_lock_preflight_extra "$backend" 1 || extra_rc2=$?
  if ((extra_rc2 == 1)); then
    printf '错误：确认期间 lock 预检已失效（见上），拒绝锁网且未覆盖旧快照。\n' >&2
    return 1
  elif ((extra_rc2 == 2 && extra_rc != 2)); then
    printf '错误：确认期间新出现降级项（poison/nohup，见上），与确认时口径不一致，拒绝锁网。清除降级因素后重新 lock，或明知试运行重新确认。\n' >&2
    return 1
  fi

  # 共存 TOCTOU 复检（第二十九轮中危 5）：确认
  # 期间新出现异类管理器（用户未看到警告）拒绝，
  # 名单不变/消失可继续。
  local _coexist_now="" _coexist_new="" _cm
  _coexist_now=$(_tsm_foreign_fw_managers)
  for _cm in $_coexist_now; do
    case " ${_TSM_LOCK_COEXIST_WARNED:-} " in
      *" $_cm "*) ;;
      *) _coexist_new+="$_cm " ;;
    esac
  done
  if [[ -n ${_coexist_new//[[:space:]]/} ]]; then
    printf '错误：确认期间新出现共存管理器（%s），与确认时口径不一致，拒绝锁网且未覆盖旧快照。核查后重新 lock 并重新确认。\n' \
      "${_coexist_new% }" >&2
    return 1
  fi

  # 另一后端残留/二进制缺失复查（审计 M7 + 第八轮 4）：确认
  # 期间另一后端残留出现或工具被卸载，同样拒绝覆盖快照。
  _tsm_lock_other_backend_gate "$backend" || return 1

  # 本后端残留复检（第二十七轮中危 4）：预检与应用
  # 之间（交互确认/拿锁等待）本后端残留可能出现，
  # 快照生成虽也会拒绝，但那时旧快照已被覆盖。
  # 持锁后、写快照前再查，残留/无法判定拒绝且不
  # 动旧快照。
  local own_rc=0
  tsm_fw_residual_present "$backend" || own_rc=$?
  if ((own_rc != 1)); then
    printf '错误：本后端（%s）存在 TSM 锁定残留或无法判定（rc=%s），拒绝锁网且未覆盖旧快照。先运行 tvm unlock 清理残留，或经救援控制台核查后重试。\n' \
      "$backend" "$own_rc" >&2
    return 1
  fi

  # 代次生成（第二十八轮中危）：快照 meta 与状态
  # 同代次绑定，证据哈希随状态落盘。
  local generation snapshot_hash=""
  generation="$(date +%s)-$$-$(head -c 8 /dev/urandom \
    2>/dev/null | od -An -tx1 2>/dev/null | tr -d ' \n')"
  [[ $generation =~ ^[0-9]+-[0-9]+-[0-9a-f]{16}$ ]] ||
    generation="$(date +%s)-$$-$RANDOM$RANDOM"
  tsm_fw_snapshot "$backend" "$generation" || {
    printf '错误：防火墙快照失败或不完整，拒绝锁网（无完整快照不锁网）。\n' >&2
    return 1
  }
  snapshot_hash=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT" || true)
  if [[ -z $snapshot_hash ]]; then
    printf '错误：快照哈希计算失败（sha256sum 缺失/快照不可读），拒绝锁网（证据无法钉死）。\n' >&2
    return 1
  fi
  log_info "防火墙快照已保存：$TSM_FW_SNAPSHOT"

  # 状态先写（pending + deadline），再武装计时，最后应用规则：
  # 任一步崩溃，pending 状态 + 计时/开机兜底都能把规则滚回去。
  local deadline=$(( $(date +%s) + 10#$TSM_GUARD_TIMEOUT ))
  # 规则应用前无新连接证明：清旧基线、lock_epoch=0，
  # 应用途中 confirm 必然被拒（第十五轮中危 3）。
  _tsm_guard_baseline_clear || {
    printf '错误：confirm 基线路径异常（符号链接/非普通文件），拒绝锁网。\n' >&2
    return 1
  }
  tsm_guard_write_state "$backend" "$deadline" 0 pending "" 0 0 0 \
      "$generation" "$snapshot_hash" "" || {
    printf '错误：guard 状态写入失败，拒绝锁网。\n' >&2
    return 1
  }
  local kind_pid kind pid
  if ! kind_pid=$(tsm_guard_start_timer "$backend" "$TSM_GUARD_TIMEOUT"); then
    log_error "回滚计时启动失败，未应用规则，取消锁网。"
    _tsm_lock_rolled_back_cleanup "$backend"
    return 1
  fi
  kind=${kind_pid%% *} pid=${kind_pid##* }
  if ! tsm_guard_write_state "$backend" "$deadline" "$pid" pending "$kind"; then
    log_error "guard 状态写入失败（计时器信息未落盘），未应用规则，取消锁网。"
    tsm_guard_stop_timer "$kind" "$pid"
    _tsm_lock_rolled_back_cleanup "$backend"
    return 1
  fi

  # deadline 过期复检（第二十三轮低危）：武装耗时
  # （poison 扫描等）可能已吃掉整个确认窗口，此时
  # 再应用规则只会立刻被回滚判定/confirm 拒绝，
  # 取消锁网不应用。
  if ! tsm_guard_deadline_check "$deadline" "$(date +%s)"; then
    log_error "确认窗口在武装期间已过期，未应用规则，取消锁网。"
    tsm_guard_stop_timer "$kind" "$pid"
    _tsm_lock_rolled_back_cleanup "$backend"
    return 1
  fi
  if ! tsm_fw_exec_plan "$plan"; then
    log_error "锁网规则应用失败，立即回滚。"
    tsm_guard_stop_timer "$kind" "$pid"
    if tsm_fw_restore "$backend"; then
      _tsm_lock_rolled_back_cleanup "$backend"
    else
      tsm_guard_write_state "$backend" "$deadline" 0 rollback-failed "" ||
        log_error "rollback-failed 状态写入也失败。"
      log_error "回滚也失败！请经救援控制台手动恢复。"
    fi
    return 1
  fi

  # 应用后复验（第二十七轮中危 5）：计划生成与应用
  # 之间网桥集可能变化（确认期间新建 Docker 网络），
  # 旧计划应用成功也不等于锁定完整。lock_intact
  # 含网桥集精确比对，复验不过立即回滚，不留
  # pending 假锁等 confirm 才发现。
  if ! tsm_guard_lock_intact "$backend"; then
    log_error "锁网规则应用后复验不完整（网桥集变化/规则漂移/无法判定），立即回滚。确认期间新建 Docker 网络时请重试 lock；持续失败请 tvm audit 核查。"
    tsm_guard_stop_timer "$kind" "$pid"
    if tsm_fw_restore "$backend"; then
      _tsm_lock_rolled_back_cleanup "$backend"
    else
      tsm_guard_write_state "$backend" "$deadline" 0 rollback-failed "" ||
        log_error "rollback-failed 状态写入也失败。"
      log_error "回滚也失败！请经救援控制台手动恢复。"
    fi
    return 1
  fi

  # 规则应用后立即捕获新连接基线并落 lock_epoch 阈值
  # （应用时刻+1s，避开同秒旧进程误判）、uptime 域
  # lock_uptime_ticks 阈值（第十七轮中危 2，不经 btime，
  # 墙钟跳变不影响先后）与兼容字段 lock_boot_epoch；
  # 阈值读不到落 0 走旧 pending 口径。任一落盘失败
  # 立即回滚，不留无法证明新连接的锁（第十五轮中危 3）。
  local lock_epoch=$(( $(date +%s) + 1 )) lock_boot_epoch=0
  local lock_uptime_ticks=0
  lock_boot_epoch=$(_tsm_guard_boot_epoch_now) ||
    lock_boot_epoch=0
  lock_uptime_ticks=$(_tsm_guard_lock_uptime_ticks_now) ||
    lock_uptime_ticks=0
  local baseline_hash="" baseline_ok=0
  if _tsm_guard_baseline_capture; then
    baseline_hash=$(_tsm_file_sha256 \
      "$(_tsm_guard_baseline_path)" || true)
    [[ -n $baseline_hash ]] && baseline_ok=1
  fi
  if ((baseline_ok == 0)) ||
     ! tsm_guard_write_state "$backend" "$deadline" "$pid" \
         pending "$kind" "$lock_epoch" "$lock_boot_epoch" \
         "$lock_uptime_ticks" "$generation" \
         "$snapshot_hash" "$baseline_hash"; then
    log_error "锁网规则已应用，但 confirm 新连接基线/状态落盘失败，立即回滚。"
    tsm_guard_stop_timer "$kind" "$pid"
    if tsm_fw_restore "$backend"; then
      _tsm_lock_rolled_back_cleanup "$backend"
    else
      tsm_guard_write_state "$backend" "$deadline" 0 rollback-failed "" ||
        log_error "rollback-failed 状态写入也失败。"
      log_error "回滚也失败！请经救援控制台手动恢复。"
    fi
    return 1
  fi

  log_info "锁网已应用，等待确认（${TSM_GUARD_TIMEOUT}s 内执行 tvm confirm，计时器=$kind）。"
  printf '锁网已应用。现在请经 tailnet（%s）新开连接并执行：tvm confirm\n' "$ip"
  printf '%s 秒内未确认将自动回滚。注意：在旧公网会话里 confirm 会被拒绝。\n' "$TSM_GUARD_TIMEOUT"
  # 回滚时刻量化披露（第十三轮低危）：deadline 是判定下限
  # 不是完成时刻——systemd window/boot timer 精度钉 1s，
  # 判定还要等单实例锁（最多 30s）并执行恢复计划；判定
  # 失败时 Restart/nohup 退避重试（30s 起、逐步至 3600s）
  # 会把实际回滚完成时刻继续推后，不承诺 deadline 整点恢复。
  printf '回滚判定 deadline_epoch=%s（计时器=%s）：判定不早于该时刻，timer 精度 1s，另加等锁（最多 30s）与恢复执行时间；判定失败重试退避 30s 起逐步至 3600s，实际恢复完成可能晚于 deadline。\n' \
    "$deadline" "$kind"
}

# --- confirm 通道实连校验 ---
# 环境变量可伪造，只作线索；必须在 ss 已建立连接里找到与之吻合的
# sshd/tailscaled 连接（对端为 tailnet、本地为 tailnet）才算数。
# 注意真实 ss 格式：带 state 过滤时输出无 State 列
# （Recv-Q Send-Q Local Peer Process）；不带过滤时有 State 列。
# 解析器两种都认，带 State 列时只认 ESTAB。
tsm_confirm_ss_established() {
  tsm_timeout 10 ss -tnp state established 2>/dev/null
}

# sshd 每连接进程启动时刻的 uptime 域 ticks
# （第十七轮中危 2）：/proc/<pid>/stat starttime 本身
# 就是开机后 CLK_TCK ticks，与 lock_uptime_ticks
# 直接比较，不经 btime/墙钟——墙钟前跳不会抬高旧
# 进程的 starttime。读不到返回 1，调用方退回基线
# 元组判定。测试可覆写注入。
_tsm_confirm_process_starttime_ticks() { # pid
  local pid=$1 stat rest starttime
  [[ $pid =~ ^[0-9]+$ ]] || return 1
  stat=$(cat "/proc/$pid/stat" 2>/dev/null) || return 1
  rest=${stat##*) }
  local -a fields=()
  read -ra fields <<<"$rest"
  starttime=${fields[19]:-}
  _tsm_guard_ticks_valid "$starttime" || return 1
  printf '%s' "$starttime"
}

# sshd 每连接进程启动时刻（epoch 秒，旧 pending 降级
# 路径用）：btime + starttime/CLK_TCK。btime 随墙钟
# 跳变漂移，此值只与 lock_epoch 比较且另须元组不在
# 基线，不单独证明新连接。CLK_TCK 读不到返回 1，
# 不猜 100（猜小会抬高进程时刻冒充新连接）。
# 测试可覆写注入。
_tsm_confirm_process_start_epoch() { # pid
  local pid=$1 starttime btime clk
  starttime=$(_tsm_confirm_process_starttime_ticks "$pid") ||
    return 1
  btime=$(awk '/^btime /{print $2; exit}' /proc/stat 2>/dev/null)
  [[ $btime =~ ^[0-9]+$ ]] && ((${#btime} <= 11)) || return 1
  clk=$(_tsm_guard_clk_tck) || return 1
  printf '%s' $((10#$btime + starttime / clk))
}

_tsm_confirm_baseline_has() { # 基线文件 元组行
  local file=$1 tuple=$2 line
  [[ -f $file && ! -L $file ]] || return 1
  while IFS= read -r line || [[ -n $line ]]; do
    [[ $line == "$tuple" ]] && return 0
  done <"$file"
  return 1
}

# stdin 读 ss 输出；参数：对端地址 [对端端口] [本地地址]
# [本地端口] [lock_epoch] [基线文件] [lock_boot_epoch]
# [lock_uptime_ticks]。带 lock_epoch 时只认新连接
# （第十五轮中危 3 + 第十七轮中危 2 uptime 域）：
# sshd/sshd-session 有合理 lock_uptime_ticks 时以进程
# starttime ticks 与之直接比较，须 >= 才算锁后新进程
# （同元组锁后新进程接受；墙钟回拨/前跳都不改变
# starttime，旧进程不能冒充）；starttime 读不到时
# 退回元组不在基线。无合理 ticks 的旧 pending 降级：
# lock_boot_epoch 不再单独采信（btime 随墙钟前跳
# 漂移会抬高旧进程 epoch 时刻越过旧阈值），sshd 另须
# 元组不在基线内，进程 epoch 时刻可读时还须
# >= lock_epoch，读不到时只认元组不在基线。
# tailscaled 口径不变：守护进程启动时刻证明不了连接
# 新旧，只认元组不在基线内。锁前建立、靠 conntrack
# 存活的旧会话不算数。
tsm_confirm_connection_match() {
  local want_peer=$1 want_sport=${2:-} want_local=${3:-} want_dport=${4:-}
  local lock_epoch=${5:-0} baseline_file=${6:-}
  local lock_boot_epoch=${7:-0}
  local lock_uptime_ticks=${8:-0}
  tsm_epoch_valid "$lock_boot_epoch" || lock_boot_epoch=0
  _tsm_guard_ticks_valid "$lock_uptime_ticks" ||
    lock_uptime_ticks=0
  # lock_boot_epoch 仅保留参数兼容（旧调用方），判定
  # 不再单独采信，见上方降级口径
  : "$lock_boot_epoch"
  local line first _recv _send local_addr peer_addr rest
  local lhost lport phost pport found=0
  # 命中后继续读尽 stdin：提前 return 会让上游 printf 吃 SIGPIPE，
  # pipefail 下管道返回 141，连接多的机器 confirm 恒被拒（审计 H1）。
  while IFS= read -r line; do
    ((found == 1)) && continue
    read -r first _recv _send local_addr peer_addr rest <<<"$line"
    case $first in
      Recv-Q|State) continue ;; # 表头
      ESTAB) ;;                 # 带 State 列的已建立连接
      [0-9]*)                   # 无 State 列：字段整体前移一位
        rest=$peer_addr
        peer_addr=$local_addr
        local_addr=$_send
        ;;
      *) continue ;;            # LISTEN/TIME-WAIT 等非已建立状态不算
    esac
    [[ -n ${peer_addr:-} && $peer_addr == *:* ]] || continue
    lport=${local_addr##*:}; lhost=${local_addr%:*}
    pport=${peer_addr##*:}; phost=${peer_addr%:*}
    lhost=${lhost#[}; lhost=${lhost%]}
    phost=${phost#[}; phost=${phost%]}
    [[ $phost == "$want_peer" ]] || continue
    [[ -z $want_sport || $pport == "$want_sport" ]] || continue
    [[ -z $want_local || $lhost == "$want_local" ]] || continue
    [[ -z $want_dport || $lport == "$want_dport" ]] || continue
    [[ $(tsm_addr_class "$lhost") == tailnet ]] || continue
    # 进程列全部 users 条目任一命中白名单才算数（OpenSSH >=9.8
    # 每连接进程名为 sshd-session，审计 M1）；进程名含空格的条目
    # 完整提取后不在白名单内，不能绕过校验；进程不可见（无 users
    # 列）无法核对，拒绝而非放行。
    local users_rest=${rest:-} name pid tuple start_epoch
    local start_ticks
    while [[ $users_rest =~ \(\"([^\"]+)\"(,pid=([0-9]+))? ]]; do
      name=${BASH_REMATCH[1]}
      pid=${BASH_REMATCH[3]:-}
      case $name in
        sshd|sshd-session|tailscaled)
          if [[ $lock_epoch == 0 ]]; then
            found=1; break
          fi
          tuple="$phost $pport $lhost $lport $name"
          if [[ $name == tailscaled ]]; then
            _tsm_confirm_baseline_has "$baseline_file" "$tuple" ||
              { found=1; break; }
          elif [[ $lock_uptime_ticks != 0 && -n $pid ]] &&
               start_ticks=$(_tsm_confirm_process_starttime_ticks "$pid") &&
               _tsm_guard_ticks_valid "$start_ticks"; then
            # uptime 域直接比较（第十七轮中危 2）：同元组
            # 锁后新进程接受，旧进程 starttime 不随墙钟
            # 回拨/前跳改变，永不达标。可读但未达标时
            # 不退回元组判定（进程确为锁前启动）。
            ((start_ticks >= lock_uptime_ticks)) &&
              { found=1; break; }
          elif [[ $lock_uptime_ticks == 0 && -n $pid ]] &&
               start_epoch=$(_tsm_confirm_process_start_epoch "$pid") &&
               [[ $start_epoch =~ ^[0-9]+$ ]]; then
            if ((start_epoch >= lock_epoch)) &&
               ! _tsm_confirm_baseline_has \
                 "$baseline_file" "$tuple"; then
              # 旧 pending 降级：lock_boot_epoch 不单独
              # 采信，进程时刻达标还不够，元组须不在
              # 基线（墙钟前跳抬高旧进程 epoch 也不能
              # 冒充同元组新连接）。
              found=1; break
            fi
          else
            _tsm_confirm_baseline_has "$baseline_file" "$tuple" ||
              { found=1; break; }
          fi
          ;;
      esac
      users_rest=${users_rest#*"\"$name\""}
    done
  done
  ((found == 1))
}

# sudo 剥掉 SSH_CONNECTION 时，经 loginctl 找当前会话的对端地址。
# 输出对端地址；找不到返回 1。只认 sshd 服务的会话。
tsm_loginctl_session_peer() {
  tsm_have loginctl || return 1
  local sid=${XDG_SESSION_ID:-} remote service
  if [[ -n $sid ]]; then
    remote=$(tsm_timeout 10 loginctl show-session "$sid" -p RemoteHost --value 2>/dev/null) || remote=""
    service=$(tsm_timeout 10 loginctl show-session "$sid" -p Service --value 2>/dev/null) || service=""
    if [[ -n $remote && $service == sshd ]]; then
      printf '%s' "$remote"
      return 0
    fi
    return 1
  fi
  [[ -n ${SUDO_USER:-} ]] || return 1
  local sessions line id user found="" count=0
  sessions=$(tsm_timeout 10 loginctl list-sessions --no-legend 2>/dev/null) || return 1
  while IFS= read -r line; do
    read -r id _ user _ <<<"$line"
    [[ $user == "$SUDO_USER" && -n $id ]] || continue
    remote=$(tsm_timeout 10 loginctl show-session "$id" -p RemoteHost --value 2>/dev/null) || remote=""
    service=$(tsm_timeout 10 loginctl show-session "$id" -p Service --value 2>/dev/null) || service=""
    if [[ -n $remote && $service == sshd ]]; then
      found=$remote
      count=$((count + 1))
    fi
  done <<<"$sessions"
  if ((count == 1)); then
    printf '%s' "$found"
    return 0
  fi
  return 1
}

# 校验当前确有经 tailnet 的 SSH 新连接实连（第十五轮
# 中危 3 + 第十七轮中危 2）；成功输出对端地址。pending
# 无 lock_epoch/基线（旧状态或规则未应用完）fail-closed。
# 新连接阈值合理性校验与旧 pending 降级：
# lock_uptime_ticks 须为合理 ticks 且落在当前 uptime
# 的确认窗口内（不早于约 90000s 前、不晚于约 2s 后；
# 过旧说明阈值在旧进程之前、过新说明重启后旧阈值或
# 状态损坏），不合理则清零降级；lock_boot_epoch 须与
# lock_epoch 相差不超过 300s（写入时两者同为应用
# 时刻+1s，相差过大说明墙钟跳变/状态损坏），不合理
# 同样清零。降级后 sshd 另须元组不在基线，墙钟前跳
# 抬高旧进程 epoch 时刻也不能冒充同元组新连接；
# 新元组新连接仍可确认，不因降级砖死。
# 窗口内 ticks 与 lock_epoch 年龄交叉校验（第十八轮
# 5）：两者写入时同为锁规则应用时刻（各 +1s 余量），
# ticks 推算年龄 (now_ticks-lock_ticks)/CLK_TCK 与
# epoch 年龄 now-lock_epoch 量级须一致；窗口内伪造
# 小 ticks（阈值压到旧 sshd 进程 starttime 之前）
# 而 lock_epoch 仍为近期时年龄相差悬殊，不一致
# fail-closed 拒绝 confirm（不降级放行）。容差
# 60s：吸收两阈值捕获先后、uptime 百分秒取整与
# NTP 小步进校时；墙钟大跳变后拒绝是预期出路，
# 等自动回滚或 unlock 后重新 lock。过旧/过新 ticks
# 已在上方清零降级，不进交叉校验。
tsm_confirm_verify_channel() {
  local ss_text lock_epoch lock_boot_epoch lock_uptime_ticks
  local baseline_file now now_ticks clk diff
  local ticks_age epoch_age
  lock_epoch=$(tsm_guard_read lock_epoch 2>/dev/null || true)
  lock_boot_epoch=$(tsm_guard_read lock_boot_epoch 2>/dev/null || true)
  lock_uptime_ticks=$(tsm_guard_read lock_uptime_ticks 2>/dev/null || true)
  tsm_epoch_valid "$lock_boot_epoch" || lock_boot_epoch=0
  _tsm_guard_ticks_valid "$lock_uptime_ticks" ||
    lock_uptime_ticks=0
  baseline_file=$(_tsm_guard_baseline_path)
  now=$(date +%s)
  if ! tsm_epoch_valid "$lock_epoch" || [[ $lock_epoch == 0 ]] ||
     ((lock_epoch > now + 300)) ||
     ! _tsm_guard_baseline_valid; then
    printf '错误：pending 缺少新连接证明（lock_epoch/基线缺失或异常，可能是旧版本状态或锁规则尚未应用完），拒绝确认。请等自动回滚或 tvm unlock 后重新 lock，再经 tailnet 新开连接 confirm。\n' >&2
    return 1
  fi
  if [[ $lock_boot_epoch != 0 ]]; then
    diff=$((lock_boot_epoch - lock_epoch))
    ((diff < 0)) && diff=$((-diff))
    ((diff > 300)) && lock_boot_epoch=0
  fi
  if [[ $lock_uptime_ticks != 0 ]] &&
     now_ticks=$(_tsm_guard_uptime_ticks_raw) &&
     clk=$(_tsm_guard_clk_tck); then
    if ((lock_uptime_ticks > now_ticks + 2 * clk)) ||
       ((now_ticks > 90000 * clk &&
         lock_uptime_ticks < now_ticks - 90000 * clk)); then
      lock_uptime_ticks=0
    fi
    if [[ $lock_uptime_ticks != 0 ]]; then
      # 年龄交叉校验（第十八轮 5，容差 60s 见上）
      ticks_age=$(((now_ticks - lock_uptime_ticks) / clk))
      epoch_age=$((now - lock_epoch))
      diff=$((ticks_age - epoch_age))
      ((diff < 0)) && diff=$((-diff))
      if ((diff > 60)); then
        printf '错误：新连接证明不一致（lock_uptime_ticks 推算年龄 %ss 与 lock_epoch 年龄 %ss 相差超过 60s，状态可能被伪造/损坏或墙钟大跳变），拒绝确认。请等自动回滚或 tvm unlock 后重新 lock，再经 tailnet 新开连接 confirm。\n' \
          "$ticks_age" "$epoch_age" >&2
        return 1
      fi
    fi
  fi
  ss_text=$(tsm_confirm_ss_established) || {
    printf '错误：无法读取已建立连接（ss 失败），不能证明管理通道，拒绝确认。\n' >&2
    return 1
  }
  if [[ -n ${SSH_CONNECTION:-} ]]; then
    local src sport dst dport
    read -r src sport dst dport <<<"$SSH_CONNECTION"
    if [[ -z ${src:-} || $(tsm_addr_class "$src") != tailnet ]]; then
      printf '错误：当前连接来源 %s 不是 tailnet 地址，拒绝确认。请经 tailnet 新开连接再 confirm。\n' "${src:-未知}" >&2
      return 1
    fi
    if ! printf '%s\n' "$ss_text" | tsm_confirm_connection_match "$src" "${sport:-}" "${dst:-}" "${dport:-}" "$lock_epoch" "$baseline_file" "$lock_boot_epoch" "$lock_uptime_ticks"; then
      printf '错误：已建立连接中找不到与 SSH_CONNECTION 吻合的 tailnet SSH 新连接（锁网前建立的旧会话不算数，环境变量可伪造不单独采信），拒绝确认。请断开后经 tailnet 新开连接再 confirm。\n' >&2
      return 1
    fi
    printf '%s' "$src"
    return 0
  fi
  local peer
  peer=$(tsm_loginctl_session_peer) || {
    printf '错误：未检测到 SSH 连接来源（sudo 可能剥掉了 SSH_CONNECTION）。请用 sudo --preserve-env=SSH_CONNECTION tvm confirm，或以 root 经 tailnet 直连后 confirm。\n' >&2
    return 1
  }
  if [[ $(tsm_addr_class "$peer") != tailnet ]]; then
    printf '错误：当前会话来源 %s 不是 tailnet 地址，拒绝确认。\n' "$peer" >&2
    return 1
  fi
  if ! printf '%s\n' "$ss_text" | tsm_confirm_connection_match "$peer" "" "" "" "$lock_epoch" "$baseline_file" "$lock_boot_epoch" "$lock_uptime_ticks"; then
    printf '错误：已建立连接中找不到来自 %s 的 tailnet SSH 新连接（锁网前建立的旧会话不算数），拒绝确认。请断开后经 tailnet 新开连接再 confirm。\n' "$peer" >&2
    return 1
  fi
  printf '%s' "$peer"
}

tsm_confirm() {
  local _depth=$TSM_LOCK_DEPTH _rc=0
  _tsm_confirm_impl "$@" || _rc=$?
  _tsm_release_to "$_depth"
  return $_rc
}

_tsm_confirm_impl() {
  tsm_require_root || return 1
  local status class
  status=$(tsm_guard_status)
  class=$(tsm_guard_status_class "$status")
  if [[ $class == pending-like ]]; then
    printf '错误：guard 状态形似 pending 但损坏（status=%s），拒绝确认。运行 tvm unlock 回滚，或等开机/计时判定自动回滚。\n' \
      "$(tsm_strip_ctrl "$status")" >&2
    return 1
  fi
  if ! tsm_guard_status_valid "$status"; then
    printf '错误：guard 状态未知或损坏（status=%s），拒绝确认。先 tvm audit 核查；形似 confirmed 时核查后修正 status 再 tvm unlock。\n' \
      "$(tsm_strip_ctrl "$status")" >&2
    return 1
  fi
  if [[ $status != pending ]]; then
    printf '没有待确认的锁网。\n'
    return 1
  fi
  local backend deadline now
  backend=$(tsm_guard_effective_backend || true)
  if ! tsm_guard_backend_valid "$backend"; then
    printf '错误：guard 后端未知或损坏，拒绝确认。等待自动回滚或经救援控制台核查。\n' >&2
    return 1
  fi
  deadline=$(tsm_guard_read deadline_epoch)
  now=$(date +%s)
  if ! tsm_guard_deadline_check "$deadline" "$now"; then
    printf '错误：确认窗口已过期或 deadline 损坏（deadline=%s），拒绝确认。等待自动回滚，或运行 tvm unlock 回滚。\n' "${deadline:-未知}" >&2
    return 1
  fi
  # 通道校验在拿锁前做（loginctl 逐会话查询可能慢，不持锁等待，
  # 审计 M7）；拿锁后复查状态/deadline 防竞态。
  local src proof_epoch proof_boot_epoch proof_uptime_ticks
  proof_epoch=$(tsm_guard_read lock_epoch 2>/dev/null || true)
  proof_boot_epoch=$(tsm_guard_read lock_boot_epoch 2>/dev/null || true)
  proof_uptime_ticks=$(tsm_guard_read lock_uptime_ticks 2>/dev/null || true)
  src=$(tsm_confirm_verify_channel) || return 1
  tsm_lock_acquire || return $?
  # 通道校验期间 bootcheck 刷新了新连接证明：按新证明复验，
  # 不用旧基线放行（第十五轮中危 3）。
  if [[ $(tsm_guard_read lock_epoch 2>/dev/null || true) != "$proof_epoch" ||
        $(tsm_guard_read lock_boot_epoch 2>/dev/null || true) != "$proof_boot_epoch" ||
        $(tsm_guard_read lock_uptime_ticks 2>/dev/null || true) != "$proof_uptime_ticks" ]]; then
    src=$(tsm_confirm_verify_channel) || return 1
  fi
  if ! tsm_guard_pending; then
    printf '错误：待确认状态已变化（可能已回滚），拒绝确认。\n' >&2
    return 1
  fi
  backend=$(tsm_guard_effective_backend || true)
  if ! tsm_guard_backend_valid "$backend"; then
    printf '错误：guard 后端未知或损坏，拒绝确认。\n' >&2
    return 1
  fi
  deadline=$(tsm_guard_read deadline_epoch)
  now=$(date +%s)
  if ! tsm_guard_deadline_check "$deadline" "$now"; then
    printf '错误：确认窗口已过期或 deadline 损坏（deadline=%s），拒绝确认。等待自动回滚，或运行 tvm unlock 回滚。\n' "${deadline:-未知}" >&2
    return 1
  fi
  # 证据校验（第二十八轮中危）：基线内容+快照
  # 完整性/代次/哈希不过拒绝确认，保留回滚计时，
  # 不出现「已确认但恢复依据是旧快照/被改基线」。
  _tsm_guard_evidence_verify "$backend" pending || {
    printf '拒绝确认（证据校验未过，见上）。先运行 tvm repair 核查证据（repair 不代替确认）；证据无法修复则保留回滚计时，等待自动回滚或 tvm unlock 后重新 lock。\n' >&2
    return 1
  }
  # 规则漂移校验（审计 M5）：pending 期间规则被 flush/改动时拒绝
  # 确认，保留计时器走自动回滚，不出现「已确认但暴露」。
  if ! tsm_guard_lock_intact "$backend"; then
    printf '错误：锁定规则不完整或无法判定（可能已被 flush/漂移，或锁后新建 Docker 网桥未纳入），拒绝确认。先运行 tvm repair 纳入新网桥/重应用漂移规则（repair 不代替确认），在确认窗口内经 tailnet 新连接重试 tvm confirm；repair 失败则保留回滚计时，等待自动回滚或经救援控制台核查。\n' >&2
    return 1
  fi
  # boot unit 复查（审计 M11 + 第九轮 1）：systemd 环境下 unit
  # 全文就位才算数，缺失/损坏/drop-in 覆盖先补装并复检，补装
  # 或复检失败拒绝确认（保留计时走回滚），不出现「已确认但
  # 重启裸奔」；无 systemd（nohup 降级）明确警告不跨重启后放行。
  if tsm_systemd_available; then
    if ! _tsm_guard_ensure_boot_units; then
      printf '错误：开机兜底 unit 缺失/损坏且补装或复检失败，拒绝确认（锁定将不跨重启）。保留回滚计时；poison（drop-in/全局层/遮蔽毒化）未清除前 confirm 必然被拒，本次只能等确认窗口到期自动回滚，请排查 systemd unit/drop-in 后重新 lock，或等自动回滚。%s\n' "$(_tsm_guard_poison_suffix)" >&2
      return 1
    fi
  elif [[ $(tsm_guard_read timer_kind 2>/dev/null || true) == systemd ]]; then
    # 武装时 systemd 在场、confirm 时不可见（第二十
    # 三轮低危）：poison 检查被整段跳过即绕过开机
    # unit 就位判定，拒绝确认保留回滚。
    printf '错误：回滚计时由 systemd 武装但当前 systemd 不可用，无法复查开机 unit/poison，拒绝确认。保留回滚计时，等待自动回滚或排查 systemd 后重试。\n' >&2
    return 1
  else
    log_warn "$(_tsm_systemd_unavailable_reason)：锁定不跨重启，重启后须立即 tvm audit 复核并重新锁网。"
  fi
  # 写状态前最后复查 deadline：通道/规则/unit 校验耗时不构成
  # deadline 后宽限（低危修复）。
  now=$(date +%s)
  if ! tsm_guard_deadline_check "$deadline" "$now"; then
    printf '错误：确认窗口已过期（deadline=%s），拒绝确认。等待自动回滚，或运行 tvm unlock 回滚。\n' "$deadline" >&2
    return 1
  fi
  # 先捕获计时器信息、写 confirmed 成功再停计时（审计 M1/低危）：
  # 写失败仍 pending 且计时保留，绝不假报已确认；写后状态 pid
  # 已覆盖，必须用捕获值停计时。
  local timer_kind timer_pid
  timer_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  timer_pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
  if ! tsm_guard_write_state "$backend" 0 0 confirmed ""; then
    printf '错误：confirmed 状态写入失败，未确认生效。回滚计时保留，等待自动回滚或排查状态目录后重试。\n' >&2
    return 1
  fi
  tsm_guard_stop_timer "$timer_kind" "$timer_pid"
  _tsm_guard_baseline_clear || true
  log_ok "锁网已确认生效（后端=$backend，确认来源=$src）。"
  printf '锁网已确认生效。建议立即跑一次 tvm audit 复核零公网暴露。\n'
}

# confirm 基线内容完整性（第二十七轮中危 2）：文件
# 存在且信任（_tsm_guard_baseline_present）之外，
# 每行须为捕获器形态（tailnet 对端/本地地址、端口、
# sshd/sshd-session/tailscaled）；空文件合法（锁时无
# 旧会话）。损坏行按基线损坏计，不假成功。
_tsm_guard_baseline_valid() {
  _tsm_guard_baseline_present || return 1
  local path line phost pport lhost lport proc extra
  path=$(_tsm_guard_baseline_path)
  while IFS= read -r line || [[ -n $line ]]; do
    [[ -n $line ]] || return 1
    read -r phost pport lhost lport proc extra <<<"$line"
    [[ -z ${extra:-} && -n ${proc:-} ]] || return 1
    [[ $pport =~ ^[0-9]+$ && $lport =~ ^[0-9]+$ ]] ||
      return 1
    ((10#$pport >= 1 && 10#$pport <= 65535 &&
      10#$lport >= 1 && 10#$lport <= 65535)) || return 1
    [[ $(tsm_addr_class "$phost") == tailnet ]] || return 1
    [[ $(tsm_addr_class "$lhost") == tailnet ]] || return 1
    case $proc in
      sshd|sshd-session|tailscaled) ;;
      *) return 1 ;;
    esac
  done <"$path"
  return 0
}

# 文件 sha256（证据内容钉死，第二十八轮中危）：
# 读不到/无工具输出空，调用方在状态有哈希时
# fail-closed，不静默跳过比对。
_tsm_file_sha256() { # 文件
  [[ -f $1 && ! -L $1 ]] || return 1
  tsm_have sha256sum || return 1
  local out
  out=$(sha256sum -- "$1" 2>/dev/null) || return 1
  out=${out%% *}
  [[ $out =~ ^[0-9a-f]{64}$ ]] || return 1
  printf '%s' "$out"
}

# 快照是否 foreign/污染（第二十八轮中危）：nft
# 快照含他人同名表、iptables 快照取证段含本项目
# 锁定跳转——pre-lock 快照不应含锁定痕迹，此类
# 快照作恢复依据会整表删除他人表或恢复出锁定
# 跳转，confirm/repair 不报成功、明说人工核查。
_tsm_guard_snapshot_contaminated() { # backend
  [[ -f $TSM_FW_SNAPSHOT && ! -L $TSM_FW_SNAPSHOT ]] ||
    return 1
  case $1 in
    nftables)
      grep -Eq '^table inet (tsm|tsmhold) ' \
        "$TSM_FW_SNAPSHOT" ;;
    iptables)
      grep -Eq '^-A (INPUT|FORWARD) .*-j TSM-(LOCK|FWD)( |$)' \
        "$TSM_FW_SNAPSHOT" ;;
    *) return 1 ;;
  esac
}

# 证据形态校验（第二十九轮中危 2）：返回 0=完整，
# 2=真 legacy（无标记且无任何证据痕迹），1=带标记/
# 有证据痕迹但缺失或畸形。标记存在或任一证据字段/
# 快照 generation 非空即要求完整——部分剥离不降级。
# 边界：标记不是 MAC，全剥与真 legacy 不可区分，
# 状态文件 600 信任是边界，不宣称防 root 篡改。
_tsm_guard_evidence_shape_check() { # status
  local status=$1 fmt="" gen snap base
  local require=0
  if [[ $(_tsm_guard_key_count status) -gt 1 ]]; then
    printf '错误：guard 状态 status 键重复出现，状态歧义，拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  fmt=$(tsm_guard_read state_format 2>/dev/null || true)
  gen=$(tsm_guard_read generation 2>/dev/null || true)
  snap=$(tsm_guard_read snapshot_sha256 2>/dev/null || true)
  base=$(tsm_guard_read baseline_sha256 2>/dev/null || true)
  if _tsm_guard_key_present state_format; then
    require=1
    if [[ $fmt != 2 ]]; then
      printf '错误：guard 状态 state_format 畸形或为未知版本（%s），拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' \
        "$(tsm_strip_ctrl "${fmt:-空}")" >&2
      return 1
    fi
  fi
  _tsm_guard_evidence_trace_present && require=1
  ((require)) || return 2
  if [[ ! $gen =~ ^[A-Za-z0-9._-]{1,128}$ ]]; then
    printf '错误：guard 状态 generation 缺失或畸形（带证据标记的状态字段被剥离/改动），拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  if [[ ! $snap =~ ^[0-9a-f]{64}$ ]]; then
    printf '错误：guard 状态 snapshot_sha256 缺失或畸形（非 64 位小写 hex，字段被剥离/改动），拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  # tailnet_ports 字段绑定（第四十五轮追加2）：
  # 带标记/证据痕迹的已锁状态字段缺失即剥离
  # （降级全端口），畸形同样证据不足；空值在场
  # 是显式全端口旧形态，合法。
  if ! _tsm_guard_key_present tailnet_ports; then
    printf '错误：guard 状态 tailnet_ports 字段缺失（带证据标记的状态字段被剥离，白名单降级全端口），证据不足，拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  local _ports
  _ports=$(tsm_guard_read tailnet_ports 2>/dev/null || true)
  if ! tsm_tailnet_ports_shape_validate "$_ports"; then
    printf '错误：guard 状态 tailnet_ports 畸形（%s），证据不足，拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' \
      "$(tsm_strip_ctrl "$_ports")" >&2
    return 1
  fi
  if [[ $status == pending ]]; then
    if [[ ! $base =~ ^[0-9a-f]{64}$ ]]; then
      printf '错误：guard 状态 baseline_sha256 缺失或畸形（非 64 位小写 hex，字段被剥离/改动），拒绝继续。等待自动回滚或 tvm unlock 后重新 lock。\n' >&2
      return 1
    fi
  elif [[ -n $base ]]; then
    printf '错误：guard 状态 %s 残留 baseline_sha256（confirm 后应已清除），证据形态异常，拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' \
      "$status" >&2
    return 1
  fi
  return 0
}

# confirm/repair 共用证据校验（第二十八轮中危）：
# 快照完整性+信任+foreign、代次绑定、快照/基线
# 内容哈希、pending 基线内容形态。带 state_format
# 标记或任一证据痕迹即要求完整（第二十九轮），
# 缺失/畸形拒绝；真 legacy（无标记无痕迹）只验
# 完整性与形态并警告。代次/哈希对不上 fail-closed。
_tsm_guard_evidence_verify() { # backend status
  local backend=$1 status=$2
  if [[ -L $TSM_FW_SNAPSHOT ]] ||
     ! tsm_fw_snapshot_validate "$backend"; then
    printf '错误：防火墙快照缺失或损坏（或不信任：%s），无完整恢复依据，拒绝继续。经救援控制台核查快照；确认规则状态后 tvm unlock 转残留清理，或手动恢复后重新 lock。\n' \
      "$TSM_FW_SNAPSHOT" >&2
    return 1
  fi
  if _tsm_guard_snapshot_contaminated "$backend"; then
    printf '错误：快照含 foreign/污染痕迹（锁前已存在 table inet tsm/tsmhold 或 TSM 锁定跳转），拒绝以此快照为恢复依据报成功。请经救援控制台手动核查，处理后 tvm unlock/重新 lock。\n' >&2
    return 1
  fi
  local shape_rc=0
  _tsm_guard_evidence_shape_check "$status" || shape_rc=$?
  if ((shape_rc == 1)); then
    return 1
  elif ((shape_rc == 2)); then
    printf '警告：旧格式 guard 状态无证据标记（legacy），按旧口径校验完整性；建议 unlock 后重新 lock 升级证据绑定。\n' >&2
  fi
  local gen snap_gen snap_hash want_hash
  gen=$(tsm_guard_read generation 2>/dev/null || true)
  if [[ -n $gen ]]; then
    snap_gen=$(tsm_fw_snapshot_meta generation 2>/dev/null || true)
    if [[ $snap_gen != "$gen" ]]; then
      printf '错误：快照代次与 guard 状态不一致（状态 generation=%s，快照=%s），疑似旧周期快照冒充，拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' \
        "$(tsm_strip_ctrl "$gen")" \
        "$(tsm_strip_ctrl "${snap_gen:-无}")" >&2
      return 1
    fi
  fi
  want_hash=$(tsm_guard_read snapshot_sha256 2>/dev/null || true)
  if [[ -n $want_hash ]]; then
    snap_hash=$(_tsm_file_sha256 "$TSM_FW_SNAPSHOT" || true)
    if [[ $snap_hash != "$want_hash" ]]; then
      printf '错误：快照内容哈希与锁网时记录不一致，快照可能被改动，拒绝继续。经救援控制台核查后 tvm unlock/重新 lock。\n' >&2
      return 1
    fi
  fi
  if [[ $status == pending ]]; then
    if ! _tsm_guard_baseline_valid; then
      printf '错误：confirm 新连接基线缺失或损坏（%s），pending 无基线则 confirm 无法证明新连接。等待自动回滚或运行 tvm unlock 后重新 lock。\n' \
        "$(_tsm_guard_baseline_path)" >&2
      return 1
    fi
    want_hash=$(tsm_guard_read baseline_sha256 2>/dev/null || true)
    if [[ -n $want_hash ]]; then
      snap_hash=$(_tsm_file_sha256 \
        "$(_tsm_guard_baseline_path)" || true)
      if [[ $snap_hash != "$want_hash" ]]; then
        printf '错误：confirm 基线内容哈希与锁网时记录不一致，基线可能被改动（掏空洗白旧会话），拒绝继续。等待自动回滚或 tvm unlock 后重新 lock。\n' >&2
        return 1
      fi
    fi
  fi
  return 0
}

# audit/bootcheck 内容级证据校验（第三十一轮
# A3）：此前证据只进 confirm/repair，audit 只查
# 形态、bootcheck 不查——confirmed 快照缺失/代次/
# 哈希不符 audit 仍 rc=0 无输出，证据全剥
# bootcheck 照样重应用 rc=0，与「证据不足绝不
# 报干净」冲突。本校验在形态之上做内容级核对
# （快照完整性/污染/代次/哈希，pending 另含基线
# 形态与哈希，复用 _tsm_guard_evidence_verify）；
# 无标记无痕迹（真 legacy 与字段全剥不可区分）
# 同样判证据不足——audit 报红、bootcheck 红字
# 非零但仍重应用，恢复出口是 unlock 后重新
# lock 升级证据绑定，不砖。原因打 stderr，
# 返回 0=证据完好，1=证据不足/不符。
_tsm_guard_evidence_content_check() { # backend status
  local backend=$1 status=$2 shape_rc=0
  _tsm_guard_evidence_shape_check "$status" || shape_rc=$?
  if ((shape_rc == 2)); then
    printf '证据不足：guard 状态无证据标记且无证据字段（真 legacy 与字段全剥不可区分），恢复依据不可信。经救援控制台核查后 tvm unlock/重新 lock 升级证据绑定。\n' >&2
    return 1
  fi
  if ((shape_rc == 1)); then
    printf '证据字段缺失或畸形（见上），恢复依据不可信。\n' >&2
    return 1
  fi
  if ! _tsm_guard_evidence_verify "$backend" "$status"; then
    printf '证据内容校验未过（见上），恢复依据不可信。\n' >&2
    return 1
  fi
  return 0
}

# repair 前恢复依据校验（第二十七轮中危 2）：快照
# 缺失/损坏/后端不一致时 unlock/回滚无据，repair
# 重应用成功也只是把无恢复依据的锁定续命，明确
# 失败不报成功；pending 另须 confirm 基线完整，
# 否则 confirm 新连接证明无据。confirmed 基线已
# 在 confirm 时清除，不要求。
_tsm_repair_evidence_check() { # backend status
  _tsm_guard_evidence_verify "$1" "$2"
}

# repair（第二十五轮中危 3 + 第二十六轮中危 3 状态
# 矩阵）：confirmed 补装 boot unit 并重应用漂移规则
# （含锁后新建 Docker 网桥纳入，网桥集比对已进
# lock_intact）；pending 查 deadline/timer 存活/规则
# 完整性，漂移或 timer 死亡时按 bootcheck 同口径重
# 应用+刷新证明+按剩余时间重新武装（deadline 不延
# 长），不代替 confirm。降级（无 systemd/poison）不
# 以成功退出码收尾。
tsm_repair() {
  local _depth=$TSM_LOCK_DEPTH _rc=0
  _tsm_repair_impl "$@" || _rc=$?
  _tsm_release_to "$_depth"
  return $_rc
}

_tsm_repair_impl() {
  if (($# > 0)); then
    printf '错误：repair 不接受参数：%s\n' "$1" >&2
    return 64
  fi
  tsm_require_root || return 1
  local status backend
  status=$(tsm_guard_status)
  case $status in
    confirmed|pending) ;;
    rollback-failed)
      printf '错误：guard 处于 rollback-failed，防火墙状态不明，repair 不能修复。经救援控制台核查后运行 tvm unlock 转残留清理。\n' >&2
      return 1 ;;
    pending*|confirmed*)
      printf '错误：guard 状态形似 %s 但损坏，拒绝 repair。运行 tvm unlock 回滚/清理，或经救援控制台核查。\n' \
        "$(tsm_strip_ctrl "$status")" >&2
      return 1 ;;
    none|unlocked|rolled-back)
      printf '错误：guard 状态为 %s，未锁定，无可修复的锁定。直接 tvm lock。\n' "$status" >&2
      return 1 ;;
    *)
      printf '错误：guard 状态未知或损坏（status=%s），拒绝 repair。先 tvm audit 核查，必要时经救援控制台手动恢复。\n' \
        "$(tsm_strip_ctrl "$status")" >&2
      return 1 ;;
  esac
  backend=$(tsm_guard_effective_backend || true)
  if ! tsm_guard_backend_valid "$backend"; then
    printf '错误：guard 后端未知或损坏，拒绝 repair。经救援控制台核查。\n' >&2
    return 1
  fi
  tsm_lock_acquire || return $?
  # 持锁复查状态与后端防竞态（repair 期间回滚/解锁已发生）
  if [[ $(tsm_guard_status) != "$status" ]] ||
     [[ $(tsm_guard_effective_backend || true) != "$backend" ]]; then
    printf '错误：guard 状态/后端已变化，拒绝 repair。请重新 tvm audit。\n' >&2
    return 1
  fi
  # 另一后端残留/无法判定拒绝（双后端锁定不修一半）
  local other other_bin other_rc=0
  other=$(_tsm_other_backend "$backend")
  other_bin=$(_tsm_backend_binary "$other")
  if ! tsm_have "$other_bin"; then
    printf '错误：另一防火墙后端（%s）的工具 %s 缺失，无法确认无残留，拒绝 repair。请安装 %s 后重试。\n' \
      "$other" "$other_bin" "$other_bin" >&2
    return 1
  fi
  tsm_fw_residual_present "$other" || other_rc=$?
  if ((other_rc != 1)); then
    printf '错误：另一防火墙后端（%s）存在 TSM 残留或无法判定（rc=%s），拒绝 repair。先 tvm audit/unlock 核查。\n' \
      "$other" "$other_rc" >&2
    return 1
  fi
  # 快照/基线完整性（第二十七轮中危 2）：恢复依据
  # 缺失/损坏明确失败，不重应用续命假成功。
  _tsm_repair_evidence_check "$backend" "$status" ||
    return 1
  # 后端回写（第二十八轮中危）：状态 backend 损坏/
  # 缺失而快照后端可信时，repair 把后端写回状态，
  # 后续 bootcheck/confirm 不再靠回退猜测。pending
  # 另验新连接证明字段齐全（lock_epoch 非零），
  # 无证明 pending repair 不报成功。
  local state_backend
  state_backend=$(tsm_guard_read backend 2>/dev/null || true)
  if [[ ${state_backend,,} != "$backend" ]]; then
    local rb_deadline rb_pid rb_kind rb_epoch rb_boot rb_ticks
    rb_deadline=$(tsm_guard_read deadline_epoch 2>/dev/null || true)
    rb_pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
    rb_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
    rb_epoch=$(tsm_guard_read lock_epoch 2>/dev/null || true)
    rb_boot=$(tsm_guard_read lock_boot_epoch 2>/dev/null || true)
    rb_ticks=$(tsm_guard_read lock_uptime_ticks 2>/dev/null || true)
    if tsm_guard_write_state "$backend" "${rb_deadline:-0}" \
        "${rb_pid:-0}" "$status" "$rb_kind" \
        "${rb_epoch:-0}" "${rb_boot:-0}" "${rb_ticks:-0}"; then
      printf '注意：guard 状态 backend 已按快照记录回写为 %s。\n' \
        "$backend" >&2
    else
      printf '错误：guard 状态 backend 回写失败，repair 不报成功。请排查状态目录后重跑。\n' >&2
      return 1
    fi
  fi
  if [[ $status == pending ]]; then
    local proof_epoch
    proof_epoch=$(tsm_guard_read lock_epoch 2>/dev/null || true)
    if ! tsm_epoch_valid "$proof_epoch" ||
       [[ $proof_epoch == 0 ]]; then
      printf '错误：pending 缺少新连接证明（lock_epoch 缺失/异常），repair 不报成功。等待自动回滚或 tvm unlock 后重新 lock。\n' >&2
      return 1
    fi
  fi
  local degraded=0
  tsm_systemd_available || degraded=1
  if [[ $status == confirmed ]]; then
    # 顺序与 bootcheck 对齐：先重应用、后补装 unit，
    # 任一失败不放弃另一项（第二十六轮中危 3）。
    local reapply_rc=0 ensure_rc=0
    if tsm_guard_lock_intact "$backend"; then
      printf '锁定规则完整（含 Docker 网桥集），无需重应用。\n'
    else
      printf '锁定规则不完整或已漂移，正在重应用（hold 罩护）...\n'
      tsm_guard_reapply_lock "$backend" || reapply_rc=$?
      if ((reapply_rc == 0)); then
        printf '规则已重应用。\n'
      elif ((reapply_rc == 2)); then
        printf '错误：规则重应用遇确定性失败（foreign 表/goto 引用），重试不会自愈。请经救援控制台核查后 tvm unlock 再重新 lock。\n' >&2
      else
        printf '错误：规则重应用失败（瞬时），锁定可能不完整。请 tvm audit 核查后重跑 tvm repair。\n' >&2
      fi
    fi
    if ((degraded)); then
      printf '注意：systemd 不可用，锁定不跨重启，repair 只能重应用当前规则。\n' >&2
    elif ! _tsm_guard_ensure_boot_units; then
      ensure_rc=1
      printf '错误：开机兜底 unit 补装或复检失败。%s请排查 systemd unit/drop-in 后重跑 tvm repair。\n' \
        "$(_tsm_guard_poison_suffix)" >&2
    else
      printf '开机兜底 unit 已就位。\n'
    fi
    if ((reapply_rc != 0 || ensure_rc != 0)); then
      return 1
    fi
    if ((degraded)); then
      printf 'repair 降级完成：当前规则已核对/重应用，但不跨重启，不按完全修复计。\n' >&2
      return 1
    fi
    printf 'repair 完成。建议立即 tvm audit 复核零公网暴露。\n'
    return 0
  fi
  # pending：先查 deadline 与 timer 形态，过期不假成功
  local deadline now timer_kind
  deadline=$(tsm_guard_read deadline_epoch 2>/dev/null || true)
  now=$(date +%s)
  if ! tsm_guard_deadline_check "$deadline" "$now"; then
    printf '错误：guard pending 已过期或 deadline 损坏（deadline=%s），repair 不代替回滚。等待自动回滚或运行 tvm unlock。\n' \
      "${deadline:-未知}" >&2
    return 1
  fi
  timer_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  if [[ $timer_kind == systemd ]] && ! tsm_systemd_available; then
    printf '错误：回滚计时由 systemd 武装但当前 systemd 不可用，无法确认计时存活，拒绝报修复成功。经救援控制台核查或 tvm unlock。\n' >&2
    return 1
  fi
  local intact=0 alive=0
  tsm_guard_lock_intact "$backend" && intact=1
  _tsm_guard_timer_alive && alive=1
  if ((intact && alive)); then
    if ((degraded)); then
      printf 'pending 规则完整、回滚计时存活，但 systemd 不可用：未补装 boot unit，锁定不跨重启，repair 降级未完全修复。仍须经 tailnet 新连接执行 tvm confirm。\n' >&2
      return 1
    fi
    if ! _tsm_guard_ensure_boot_units; then
      printf '错误：开机兜底 unit 补装或复检失败。%s请排查 systemd unit/drop-in 后重跑 tvm repair。\n' \
        "$(_tsm_guard_poison_suffix)" >&2
      return 1
    fi
    printf 'pending 状态：规则完整、回滚计时存活、boot unit 已就位；仍须经 tailnet 新连接执行 tvm confirm，repair 不代替确认。\n'
    return 0
  fi
  # legacy pending 拒绝重应用（第三十四轮）：无
  # 标记无痕迹状态经 pending_reapply 重写会写入
  # baseline_sha256 部分证据（无代次/快照哈希/
  # 标记），此后 shape 校验要求完整、confirm 必
  # 拒——repair 报成功却制造不可 confirm 状态，
  # 与 content_check 口径冲突。预检同口径：真
  # legacy 明确拒绝重应用并指引出路，不报成功
  # 后死循环；完整+存活不重应用路径不受影响，
  # confirm 仍走 legacy 口径。
  local shape_rc=0
  _tsm_guard_evidence_shape_check pending >/dev/null 2>&1 ||
    shape_rc=$?
  if ((shape_rc == 2)); then
    # 计时死亡文案分流（第三十五轮低危）：计时
    # 不存活时不会自动回滚，不指引用户空等。
    if ((alive)); then
      printf '错误：guard 状态为 legacy 旧格式（无证据标记），repair 拒绝重应用：重写状态会制造不可 confirm 的部分证据。等待自动回滚或运行 tvm unlock 后重新 lock 升级证据绑定。\n' >&2
    else
      printf '错误：guard 状态为 legacy 旧格式（无证据标记），repair 拒绝重应用：重写状态会制造不可 confirm 的部分证据。回滚计时不存活或无法确认、不会自动回滚，请立即运行 tvm unlock 后重新 lock 升级证据绑定，失败经救援控制台核查。\n' >&2
    fi
    return 1
  fi
  printf 'pending 状态：规则%s、回滚计时%s，正在重应用并按剩余时间重新武装（deadline 不延长）...\n' \
    "$([[ $intact == 1 ]] && echo 完整 || echo 已漂移)" \
    "$([[ $alive == 1 ]] && echo 存活 || echo 不存活)"
  local pending_rc=0
  _tsm_guard_pending_reapply "$backend" "$deadline" || pending_rc=$?
  if ((pending_rc != 0)); then
    # 出口现检存活（第三十五轮低危）：重武装可能
    # 已停旧/装新，旧 $alive 不作数。
    if _tsm_guard_timer_alive; then
      printf '错误：pending repair 未成功（rc=%s），状态仍为 pending、deadline 不变。等待自动回滚或运行 tvm unlock。\n' \
        "$pending_rc" >&2
    else
      printf '错误：pending repair 未成功（rc=%s），状态仍为 pending、deadline 不变。回滚计时不存活或无法确认、不会自动回滚，请立即运行 tvm unlock，失败经救援控制台核查。\n' \
        "$pending_rc" >&2
    fi
    return 1
  fi
  now=$(date +%s)
  local deadline_ok=1 alive_now=0
  tsm_guard_deadline_check "$deadline" "$now" ||
    deadline_ok=0
  _tsm_guard_timer_alive && alive_now=1
  if ((deadline_ok == 0 || alive_now == 0)); then
    if ((alive_now)); then
      printf '错误：pending repair 后复检未过（deadline 已过或计时不存活），不报成功。等待自动回滚或运行 tvm unlock。\n' >&2
    else
      printf '错误：pending repair 后复检未过（deadline 已过或计时不存活），不报成功。回滚计时不存活或无法确认、不会自动回滚，请立即运行 tvm unlock，失败经救援控制台核查。\n' >&2
    fi
    return 1
  fi
  if ((degraded)); then
    printf 'pending repair 降级完成：规则已重应用、计时已重新武装，但 systemd 不可用不跨重启。仍须经 tailnet 新连接执行 tvm confirm。\n' >&2
    return 1
  fi
  printf 'pending repair 完成：规则已重应用、计时已重新武装；仍须经 tailnet 新连接执行 tvm confirm，repair 不代替确认。\n'
  return 0
}

# uninstall（第二十五轮中危 7 + 第二十六轮 H1/中危 6）：
# 清单式清理本项目落盘物。锁定中拒绝；状态终态但双
# 后端任一有防火墙残留/仅 policy DROP/无法判定同样
# 拒绝并指引 unlock——状态与规则脱节时删快照/状态/
# boot unit 会销毁恢复依据、可能锁人门外。清单与实
# 际删除逐项对齐；入口只删与安装器生成形态逐字节
# 一致的 wrapper，注释提及路径的他人脚本不误删；
# state/snapshot 最后删，前置步骤失败保留恢复依据。
tsm_uninstall() {
  local _depth=$TSM_LOCK_DEPTH _rc=0
  _tsm_uninstall_impl "$@" || _rc=$?
  _tsm_release_to "$_depth"
  return $_rc
}

# 双后端残留门（H1）：双后端均无残留（rc=1）才放行；
# 工具缺失仅在另一后端从未用过证明成立且无 boot
# unit 残留时豁免。返回 0 放行，1 拒绝（已打印原因）。
_tsm_uninstall_residual_gate() {
  local backend bin rc other
  for backend in iptables nftables; do
    bin=$(_tsm_backend_binary "$backend")
    if ! tsm_have "$bin"; then
      other=$(_tsm_other_backend "$backend")
      if _tsm_other_backend_never_used "$other" &&
         ! _tsm_guard_boot_units_residual_present; then
        continue
      fi
      printf '错误：防火墙后端 %s 的工具 %s 缺失，无法确认无 TSM 锁定残留，拒绝卸载。请安装 %s 后先 tvm unlock/audit 核查，再卸载。\n' \
        "$backend" "$bin" "$bin" >&2
      return 1
    fi
    rc=0
    tsm_fw_residual_present "$backend" || rc=$?
    case $rc in
      1) ;;
      0)
        printf '错误：%s 存在 TSM 锁定残留（状态与规则可能脱节），拒绝卸载。先运行 tvm unlock 清理残留并 tvm audit 复核，再卸载。\n' \
          "$backend" >&2
        return 1 ;;
      3)
        printf '错误：%s INPUT 策略为 DROP（可能是锁定残留），拒绝卸载。先运行 tvm unlock 按明说确认处理，再卸载。\n' \
          "$backend" >&2
        return 1 ;;
      *)
        printf '错误：无法判定 %s 是否有 TSM 锁定残留，拒绝卸载。经救援控制台核查后先 tvm unlock/audit，再卸载。\n' \
          "$backend" >&2
        return 1 ;;
    esac
  done
  return 0
}

_tsm_uninstall_impl() {
  local assume_yes=0 arg
  for arg in "$@"; do
    case $arg in
      --yes) assume_yes=1 ;;
      *)
        printf '错误：uninstall 未知参数：%s（可用：--yes）\n' "$arg" >&2
        return 64 ;;
    esac
  done
  tsm_require_root || return 1
  local status
  status=$(tsm_guard_status)
  case $status in
    pending|confirmed|rollback-failed)
      printf '错误：guard 状态为 %s，仍在锁定/回滚失败中，拒绝卸载。先运行 tvm unlock 解锁并 tvm audit 复核，再卸载。\n' \
        "$status" >&2
      return 1 ;;
  esac
  if ! tsm_guard_status_valid "$status"; then
    printf '错误：guard 状态未知或损坏（status=%s），拒绝卸载。先 tvm audit 核查，必要时经救援控制台手动恢复。\n' \
      "$(tsm_strip_ctrl "$status")" >&2
    return 1
  fi
  _tsm_uninstall_residual_gate || return 1
  local unit_dir bin_link=/usr/local/bin/tvm
  unit_dir=$(_tsm_guard_boot_unit_dir)
  if tsm_test_mode && [[ -n ${TSM_BIN_LINK:-} ]]; then
    bin_link=$TSM_BIN_LINK
  fi
  printf '将清理以下本项目落盘物：\n'
  printf '  - 回滚计时器（systemd transient / nohup worker，含状态未记录的孤儿 timer/worker）\n'
  printf '  - 开机 unit：%s/tsm-guard-rollback.{service,timer,socket,path} 及 enable 链接\n' "$unit_dir"
  printf '  - confirm 基线：%s.baseline\n' "$TSM_GUARD_STATE"
  printf '  - 全局命令入口 %s（仅当与安装器生成形态逐字节一致时）\n' "$bin_link"
  printf '  - 恢复取证文件：%s/firewall.before-restore.*（符号链接形态保留并明说，不跟随删除）\n' "$TSM_STATE"
  printf '  - 崩溃遗留临时文件：%s/.guard.state.*、.firewall.snapshot.*、.guard.baseline.*（符号链接保留明说）\n' "$TSM_STATE"
  printf '  - 防火墙快照：%s（最后删除）\n' "$TSM_FW_SNAPSHOT"
  printf '  - guard 状态：%s（最后删除）\n' "$TSM_GUARD_STATE"
  printf '不会删除（请手动处理）：\n'
  printf '  - 程序目录：%s（手动 rm -rf）\n' "$TSM_ROOT"
  printf '  - 配置文件：%s（及旧 tsm.conf）\n' "$TSM_CONF"
  printf '  - 日志及轮转：%s 与 %s.1/.2/.3\n' "$TSM_LOG" "$TSM_LOG"
  printf '  - 单实例锁文件：%s（持锁期间删路径名会让新进程并发持锁，保留）\n' "$TSM_LOCK"
  printf '  - 状态/配置目录本身、旧 tsm 全局入口（如存在）\n'
  printf '  - WebDAV 数据目录、Tailscale、cloudflared、sshd/面板绑定（不会自动改回公网监听）\n'
  if ((assume_yes == 0)); then
    tsm_confirm_yes "确认按上清单卸载？" || {
      printf '已取消，未做任何变更。\n'
      return 1
    }
  fi
  tsm_lock_acquire || return $?
  if [[ $(tsm_guard_status) != "$status" ]]; then
    printf '错误：guard 状态已变化，拒绝卸载。请重新 tvm audit。\n' >&2
    return 1
  fi
  # 持锁复扫残留（确认期间残留新出现同样拒绝，零删除）
  _tsm_uninstall_residual_gate || return 1
  local rc=0 timer_kind timer_pid
  timer_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  timer_pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
  tsm_guard_stop_timer "$timer_kind" "$timer_pid"
  if _tsm_guard_timer_alive; then
    printf '错误：回滚计时器停止后仍存活，卸载中止，状态/快照保留。请核查后重跑 tvm uninstall。\n' >&2
    return 1
  fi
  # 孤儿计时（第二十七轮低危）：状态记录丢失的 window
  # timer / nohup worker 不看记录一并停并复检，停不掉
  # 中止卸载、状态/快照保留，不删恢复依据留孤儿触发。
  if ! _tsm_guard_stop_orphan_timers; then
    printf '错误：孤儿回滚计时清理未完全成功，卸载中止，状态/快照保留。请核查后重跑 tvm uninstall。\n' >&2
    return 1
  fi
  if ! tsm_guard_uninstall_boot_units; then
    printf '错误：开机 unit 卸载未完全成功，卸载中止，状态/快照保留。请按上文警告手动核查后重跑。\n' >&2
    return 1
  fi
  if ! _tsm_guard_baseline_clear; then
    printf '错误：confirm 基线路径异常，卸载中止，状态/快照保留。\n' >&2
    return 1
  fi
  # 入口精确所有权（中危 6）：非符号链接普通文件且
  # 内容与 run.sh 生成 wrapper 逐字节一致才删；注释
  # 提及路径、额外行、指向他处一律保留并警告。
  if [[ -e $bin_link || -L $bin_link ]]; then
    local expected expected_r49 actual=""
    # 与 run.sh 生成形态逐字一致（第四十八轮
    # M-A′ env -i 白名单 wrapper）：单引号包路径
    expected=$(printf "#!/usr/bin/env -S -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u LD_DEBUG -u LD_TRACE_LOADED_OBJECTS -u PYTHONPATH -u PYTHONHOME -u SHELLOPTS -u BASHOPTS PATH=/usr/sbin:/usr/bin:/sbin:/bin /bin/bash --posix\n_tsm_wrap_keep=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \"HOME=\${HOME:-/root}\" LANG=C.UTF-8 LC_ALL=C.UTF-8 TMPDIR=/tmp)\n[[ -n \${SSH_CONNECTION:-} ]] && _tsm_wrap_keep+=(\"SSH_CONNECTION=\$SSH_CONNECTION\")\n[[ -n \${SUDO_USER:-} ]] && _tsm_wrap_keep+=(\"SUDO_USER=\$SUDO_USER\")\n[[ -n \${TSM_STATE:-} ]] && _tsm_wrap_keep+=(\"TSM_STATE=\$TSM_STATE\")\n[[ -n \${TSM_CONF:-} ]] && _tsm_wrap_keep+=(\"TSM_CONF=\$TSM_CONF\")\n[[ -n \${TSM_LOG:-} ]] && _tsm_wrap_keep+=(\"TSM_LOG=\$TSM_LOG\")\n[[ -n \${TSM_LOCK:-} ]] && _tsm_wrap_keep+=(\"TSM_LOCK=\$TSM_LOCK\")\n[[ -n \${TSM_GUARD_STATE:-} ]] && _tsm_wrap_keep+=(\"TSM_GUARD_STATE=\$TSM_GUARD_STATE\")\n[[ -n \${TSM_FW_SNAPSHOT:-} ]] && _tsm_wrap_keep+=(\"TSM_FW_SNAPSHOT=\$TSM_FW_SNAPSHOT\")\n[[ -n \${TSM_TRUST_FILE:-} ]] && _tsm_wrap_keep+=(\"TSM_TRUST_FILE=\$TSM_TRUST_FILE\")\n[[ -n \${TSM_CLOUDFLARED_CONF:-} ]] && _tsm_wrap_keep+=(\"TSM_CLOUDFLARED_CONF=\$TSM_CLOUDFLARED_CONF\")\nexec /usr/bin/env -i \"\${_tsm_wrap_keep[@]}\" /bin/bash --posix '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
      "$TSM_ROOT")
    expected_r49=$(printf "#!/usr/bin/env -S -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u LD_TRACE_LOADED_OBJECTS -u PYTHONPATH -u PYTHONHOME -u SHELLOPTS -u BASHOPTS PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /bin/bash --posix\n_tsm_wrap_keep=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \"HOME=\${HOME:-/root}\" LANG=C.UTF-8 LC_ALL=C.UTF-8 TMPDIR=/tmp)\n[[ -n \${SSH_CONNECTION:-} ]] && _tsm_wrap_keep+=(\"SSH_CONNECTION=\$SSH_CONNECTION\")\n[[ -n \${SUDO_USER:-} ]] && _tsm_wrap_keep+=(\"SUDO_USER=\$SUDO_USER\")\n[[ -n \${TSM_STATE:-} ]] && _tsm_wrap_keep+=(\"TSM_STATE=\$TSM_STATE\")\n[[ -n \${TSM_CONF:-} ]] && _tsm_wrap_keep+=(\"TSM_CONF=\$TSM_CONF\")\n[[ -n \${TSM_LOG:-} ]] && _tsm_wrap_keep+=(\"TSM_LOG=\$TSM_LOG\")\n[[ -n \${TSM_LOCK:-} ]] && _tsm_wrap_keep+=(\"TSM_LOCK=\$TSM_LOCK\")\n[[ -n \${TSM_GUARD_STATE:-} ]] && _tsm_wrap_keep+=(\"TSM_GUARD_STATE=\$TSM_GUARD_STATE\")\n[[ -n \${TSM_FW_SNAPSHOT:-} ]] && _tsm_wrap_keep+=(\"TSM_FW_SNAPSHOT=\$TSM_FW_SNAPSHOT\")\n[[ -n \${TSM_TRUST_FILE:-} ]] && _tsm_wrap_keep+=(\"TSM_TRUST_FILE=\$TSM_TRUST_FILE\")\n[[ -n \${TSM_CLOUDFLARED_CONF:-} ]] && _tsm_wrap_keep+=(\"TSM_CLOUDFLARED_CONF=\$TSM_CLOUDFLARED_CONF\")\nexec /usr/bin/env -i \"\${_tsm_wrap_keep[@]}\" /bin/bash --posix '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
      "$TSM_ROOT")
    # 旧形态 wrapper（第四十九轮 env -i 形态、
    # 第四十八轮 env -i 形态、第四十七轮 env
    # -u 形态与第四十七轮前形态）同样是本安
    # 装器产物，卸载认五形态逐字节一致才删。
    local expected_r48 expected_r47 expected_old
    expected_r48=$(printf "#!/usr/bin/env -S -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u LD_DEBUG -u PYTHONPATH -u PYTHONHOME -u SHELLOPTS -u BASHOPTS PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /bin/bash --posix\n_tsm_wrap_keep=(PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \"HOME=\${HOME:-/root}\" LANG=C.UTF-8 LC_ALL=C.UTF-8 TMPDIR=/tmp)\n[[ -n \${SSH_CONNECTION:-} ]] && _tsm_wrap_keep+=(\"SSH_CONNECTION=\$SSH_CONNECTION\")\n[[ -n \${SUDO_USER:-} ]] && _tsm_wrap_keep+=(\"SUDO_USER=\$SUDO_USER\")\n[[ -n \${TSM_STATE:-} ]] && _tsm_wrap_keep+=(\"TSM_STATE=\$TSM_STATE\")\n[[ -n \${TSM_CONF:-} ]] && _tsm_wrap_keep+=(\"TSM_CONF=\$TSM_CONF\")\n[[ -n \${TSM_LOG:-} ]] && _tsm_wrap_keep+=(\"TSM_LOG=\$TSM_LOG\")\n[[ -n \${TSM_LOCK:-} ]] && _tsm_wrap_keep+=(\"TSM_LOCK=\$TSM_LOCK\")\n[[ -n \${TSM_GUARD_STATE:-} ]] && _tsm_wrap_keep+=(\"TSM_GUARD_STATE=\$TSM_GUARD_STATE\")\n[[ -n \${TSM_FW_SNAPSHOT:-} ]] && _tsm_wrap_keep+=(\"TSM_FW_SNAPSHOT=\$TSM_FW_SNAPSHOT\")\n[[ -n \${TSM_TRUST_FILE:-} ]] && _tsm_wrap_keep+=(\"TSM_TRUST_FILE=\$TSM_TRUST_FILE\")\n[[ -n \${TSM_CLOUDFLARED_CONF:-} ]] && _tsm_wrap_keep+=(\"TSM_CLOUDFLARED_CONF=\$TSM_CLOUDFLARED_CONF\")\nexec /usr/bin/env -i \"\${_tsm_wrap_keep[@]}\" /bin/bash --posix '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
      "$TSM_ROOT")
    expected_r47=$(printf "#!/bin/bash\nexec /usr/bin/env -u BASH_ENV -u ENV -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u PYTHONPATH -u PYTHONHOME /bin/bash '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
      "$TSM_ROOT")
    expected_old=$(printf "#!/usr/bin/env bash\nexec bash '%s/scripts/tvm-manager.sh' \"\$@\"\n" \
      "$TSM_ROOT")
    [[ -f $bin_link && ! -L $bin_link ]] && actual=$(cat -- "$bin_link" 2>/dev/null)
    if [[ -f $bin_link && ! -L $bin_link &&
          ( $actual == "${expected%$'\n'}" ||
            $actual == "${expected_r49%$'\n'}" ||
            $actual == "${expected_r48%$'\n'}" ||
            $actual == "${expected_r47%$'\n'}" ||
            $actual == "${expected_old%$'\n'}" ) ]]; then
      rm -f -- "$bin_link" || rc=1
      if [[ -e $bin_link || -L $bin_link ]]; then
        printf '警告：全局命令入口 %s 删除失败，请手动删除。\n' "$bin_link" >&2
        rc=1
      fi
    else
      printf '警告：%s 不是本安装器生成的入口形态（或为符号链接/目录），保留不删，请人工核查。\n' \
        "$bin_link" >&2
      rc=1
    fi
  fi
  local evidence
  for evidence in "$TSM_STATE"/firewall.before-restore.*; do
    if [[ -L $evidence ]]; then
      printf '警告：恢复取证路径 %s 是符号链接，保留不删请人工核查。\n' \
        "$evidence" >&2
      rc=1
      continue
    fi
    [[ -f $evidence ]] || continue
    rm -f -- "$evidence" || rc=1
  done
  local tmpf
  for tmpf in "$TSM_STATE"/.guard.state.* \
              "$TSM_STATE"/.firewall.snapshot.* \
              "$TSM_STATE"/.guard.baseline.*; do
    if [[ -L $tmpf ]]; then
      printf '警告：临时文件路径 %s 是符号链接，保留不删请人工核查。\n' \
        "$tmpf" >&2
      rc=1
    elif [[ -f $tmpf ]]; then
      rm -f -- "$tmpf" || rc=1
    fi
  done
  # state/snapshot 最后删，类型异常不盲删
  local f
  for f in "$TSM_FW_SNAPSHOT" "$TSM_GUARD_STATE"; do
    if [[ -L $f ]] || { [[ -e $f ]] && [[ ! -f $f ]]; }; then
      printf '警告：%s 是符号链接或非普通文件，保留不删，请人工核查。\n' "$f" >&2
      rc=1
      continue
    fi
    rm -f -- "$f" || rc=1
    if [[ -e $f || -L $f ]]; then
      printf '警告：%s 删除失败，请手动删除。\n' "$f" >&2
      rc=1
    fi
  done
  if ((rc == 0)); then
    printf '卸载完成。程序目录、配置、日志与锁文件保留在原处，见上清单手动删除；sshd/面板绑定未改动，公网监听不会自动恢复。\n'
  else
    printf '卸载未完全成功（见上警告），请手动核查后重跑 tvm uninstall。\n' >&2
  fi
  return $rc
}

# 残留文件清理（第二十八轮中危）：unlock 成功后
# confirm 基线、崩溃遗留临时文件一并清；符号链接
# 形态（基线/临时/取证）不跟随不盲删，明说保留
# 并返回 1，调用方不报完全成功。取证普通文件在
# unlock 时保留（uninstall 才删）。
_tsm_guard_cleanup_residual_files() {
  local rc=0 f
  if ! _tsm_guard_baseline_clear; then
    printf '警告：confirm 基线路径异常（符号链接/非普通文件），保留不删请人工核查：%s\n' \
      "$(_tsm_guard_baseline_path)" >&2
    rc=1
  fi
  for f in "$TSM_STATE"/.guard.state.* \
           "$TSM_STATE"/.firewall.snapshot.* \
           "$TSM_STATE"/.guard.baseline.*; do
    if [[ -L $f ]]; then
      printf '警告：临时文件路径是符号链接，保留不删请人工核查：%s\n' \
        "$f" >&2
      rc=1
    elif [[ -f $f ]]; then
      rm -f -- "$f" || rc=1
    fi
  done
  for f in "$TSM_STATE"/firewall.before-restore.*; do
    if [[ -L $f ]]; then
      printf '警告：恢复取证路径是符号链接，保留不删请人工核查：%s\n' \
        "$f" >&2
      rc=1
    fi
  done
  return $rc
}

tsm_unlock() {
  local _depth=$TSM_LOCK_DEPTH _rc=0
  _tsm_unlock_impl "$@" || _rc=$?
  # 取证清理收口；dry-run 不做任何变更、锁忙不并发清理。
  case " $* " in
    *" --dry-run "*) ;;
    *) ((_rc == 75)) || _tsm_guard_prune_evidence ;;
  esac
  _tsm_release_to "$_depth"
  return $_rc
}

# unlock 候选后端：状态/快照记录的后端优先；都未知时查双后端
# （状态+快照全删时 auto 只看 iptables 会漏 nft 锁定，审计 M6）。
_tsm_unlock_candidates() {
  local known
  known=$(tsm_guard_effective_backend || true)
  if tsm_guard_backend_valid "$known"; then
    printf '%s\n' "$known"
    # 另一后端残留一并查（已知后端不代表另一后端干净）
    if [[ $known == iptables ]] && tsm_have nft; then printf 'nftables\n'; fi
    if [[ $known == nftables ]] && tsm_have iptables; then printf 'iptables\n'; fi
    return 0
  fi
  if tsm_have iptables; then printf 'iptables\n'; fi
  if tsm_have nft; then printf 'nftables\n'; fi
  return 0
}

# nft 整表删除明说确认（审计 M8 + 第八轮 1 + 第九轮低危）：
# 整表删除 table inet tsm/tsmhold 前一律单独明说确认，含
# own-backend nft 快照解锁（恢复计划同样整表删除）、另一后端
# nft 残留、残留清理与 fallback；通用解锁确认与 fallback
# 确认都不算整表明说确认。nft_delete_consented（unlock 流程
# 的 local，bash 动态作用域）只在明说确认成功后置 1。
_tsm_confirm_nft_table_delete() {
  tsm_confirm_yes "警告：nft 解锁/残留清理将整表删除 table inet tsm 与 table inet tsmhold。若这是他人同名表，其全部规则将不可逆丢失。确认整表删除？"
}

# 整表删除确认最后一道（第九轮 3）：持单实例锁时绝不交互
# 提示（终端遗弃在提示处会无限期推迟自动回滚、confirm 直接
# 75），未预先明说确认直接拒绝不删；未持锁的直接调用才补问。
_tsm_unlock_ensure_nft_consent() {
  [[ ${nft_delete_consented:-0} == 1 ]] && return 0
  if ((TSM_LOCK_DEPTH > 0)); then
    printf '错误：nft 整表删除未经锁外明说确认，拒绝在持锁状态下交互提示或删表。未做整表删除，请重跑 tvm unlock 并在提示时确认。\n' >&2
    return 1
  fi
  if _tsm_confirm_nft_table_delete; then
    nft_delete_consented=1
    return 0
  fi
  return 1
}

# unlock 另一后端二进制缺失判定（第八轮 4）：输出缺失的后端名
# （无缺失输出空）。已知后端时查另一后端；后端未知时任一工具
# 缺失都意味着该后端残留无法判定。缺失按无法判定处理，unlock
# 不报完全成功（只清一侧报成功会漏另一侧锁定）。
_tsm_unlock_missing_other() { # $1=已知后端（可空）
  local known=${1:-} other other_bin
  if tsm_guard_backend_valid "$known"; then
    other=$(_tsm_other_backend "$known") || return 0
    other_bin=$(_tsm_backend_binary "$other") || return 0
    tsm_have "$other_bin" || printf '%s' "$other"
    return 0
  fi
  if ! tsm_have iptables; then
    printf 'iptables'
  elif ! tsm_have nft; then
    printf 'nftables'
  fi
  return 0
}

# 对一组后端执行残留清理并校验无实际锁定效果。$@=后端列表
_tsm_unlock_residual_cleanup() {
  local backend plan active_rc
  for backend in "$@"; do
    # foreign 保护（审计 M8）：快照显示锁前已有他人同名 nft 表时，
    # 残留清理不许整表删除绕过恢复路径的 foreign 拒绝。
    if [[ $backend == nftables ]] && _tsm_guard_snapshot_foreign; then
      printf '错误：快照显示锁前已存在 table inet tsm/tsmhold（他人同名表），拒绝残留清理整表删除。请经救援控制台手动核查。\n' >&2
      return 1
    fi
    # 整表删除明说确认最后一道（第八轮 1 + 第九轮 3）：确认须
    # 已在锁外取得，持锁时未确认直接拒绝不删、不提示。
    if [[ $backend == nftables ]] && ! _tsm_unlock_ensure_nft_consent; then
      printf '已取消 nft 整表删除，未清理 nft 残留。\n' >&2
      return 1
    fi
    plan=$(tsm_fw_residual_cleanup_plan "$backend") || return 1
    tsm_fw_exec_plan "$plan" || return 1
    if [[ -z ${TSM_FW_EXEC:-} ]]; then
      active_rc=0
      tsm_fw_residual_active "$backend" || active_rc=$?
      if ((active_rc != 1)); then
        printf '错误：%s 残留清理后仍有锁定效果（或无法判定），未报解锁成功。\n' "$backend" >&2
        return 1
      fi
    fi
  done
  return 0
}

# unlock 扫描（第九轮 3）：读状态/候选/残留并分类模式，结果写
# 入调用方 local（bash 动态作用域）：status class candidates
# backend known_backend residual_backends policy_only
# unknown_backend missing_other mode。模式：snapshot（按快照
# 恢复）、residual（残留清理）、noop（未锁无残留）、
# refuse-unknown-backend（未锁无残留但另一后端无法判定）、
# refuse-confirmed-like、refuse-unknown。
_tsm_unlock_scan() {
  status=$(tsm_guard_status)
  class=$(tsm_guard_status_class "$status")
  candidates=()
  local cand
  while IFS= read -r cand; do
    [[ -n $cand ]] && candidates+=("$cand")
  done <<<"$(_tsm_unlock_candidates)"
  if ((${#candidates[@]} == 0)); then
    printf '错误：未检测到 iptables 或 nft，无法判定/清理锁定规则。请经救援控制台核查。\n' >&2
    return 1
  fi
  backend=${candidates[0]}
  known_backend=$(tsm_guard_effective_backend || true)
  tsm_guard_backend_valid "$known_backend" || known_backend=""
  residual_backends=()
  policy_only=1
  unknown_backend=0
  missing_other=$(_tsm_unlock_missing_other "$known_backend")
  [[ -n $missing_other ]] && unknown_backend=1
  local residual_rc
  for cand in "${candidates[@]}"; do
    residual_rc=0
    tsm_fw_residual_present "$cand" || residual_rc=$?
    case $residual_rc in
      0) residual_backends+=("$cand"); policy_only=0 ;;
      3) residual_backends+=("$cand") ;;
      2) unknown_backend=1 ;;
    esac
  done
  case $class in
    none|unlocked|rolled-back)
      if ((${#residual_backends[@]} == 0)); then
        if ((unknown_backend)); then
          mode=refuse-unknown-backend
        else
          mode=noop
        fi
      else
        mode=residual
      fi
      ;;
    pending|pending-like|confirmed|rollback-failed) mode=snapshot ;;
    confirmed-like) mode=refuse-confirmed-like ;;
    *) mode=refuse-unknown ;;
  esac
  return 0
}

# 扫描签名：确认所针对的模式/状态/后端/残留集合。拿锁后签名
# 变化（提示期间模式切换、nft 残留新出现、后端变化等）必须
# 释放锁重新提示，不能用旧确认绕过新模式的确认（第九轮 3）。
_tsm_unlock_signature() {
  printf '%s|%s|%s|%s|%s|%s|%s|%s' \
    "$mode" "$status" "$backend" "$known_backend" \
    "${candidates[*]}" "${residual_backends[*]}" \
    "$policy_only" "$missing_other"
}

# 本次 unlock 是否可能整表删除 nft 表：own-backend nft 快照
# 恢复、另一后端 nft 残留、残留/fallback 清理含 nft，一律须
# 锁外单独明说确认（第九轮低危，与 README 字面一致）。
_tsm_unlock_nft_delete_possible() {
  local cand
  [[ $backend == nftables ]] && return 0
  for cand in "${residual_backends[@]}"; do
    [[ $cand == nftables ]] && return 0
  done
  return 1
}

# unlock 全部交互确认（第九轮 3）：只在未持单实例锁时调用。
# snapshot 模式预先确认 fallback 转残留清理（快照可用时为
# 条件确认），拿锁后恢复失败不再交互提示。确认结果写入调用
# 方 local fallback_preconsent / nft_delete_consented。
_tsm_unlock_prompt() {
  fallback_preconsent=0
  nft_delete_consented=0
  if [[ -n $missing_other ]]; then
    printf '警告：另一防火墙后端（%s）工具缺失，本次只能清理已知后端，不会报完全成功；请安装 %s 包后重跑 tvm unlock 核查另一后端。\n' \
      "$missing_other" "$missing_other" >&2
    printf '已知后端清理后将停回滚计时并卸载开机 unit 进入不重锁中间态：重启不会经 tsm boot unit 重应用已知后端锁定，但状态保留待核查另一后端。\n' >&2
  fi
  if [[ $mode == residual ]]; then
    if _tsm_unlock_nft_delete_possible; then
      _tsm_unlock_ensure_nft_consent || {
        printf '已取消。\n'
        return 1
      }
    fi
    if ((policy_only)); then
      printf '未发现 TSM 链/跳转残留，但 INPUT 策略为 DROP（后端=%s）。\n' "${residual_backends[*]}"
      tsm_confirm_yes "这可能是锁定残留，也可能是管理员自有策略。确认将 INPUT 策略恢复为 ACCEPT？" || {
        printf '已取消。\n'
        return 1
      }
    else
      printf '检测到残留锁定规则（后端=%s），但 guard 状态为 %s（状态文件可能被删/损坏）。\n' \
        "${residual_backends[*]}" "$status"
      if [[ -f $TSM_FW_SNAPSHOT ]]; then
        tsm_confirm_yes "确认清理残留锁定规则？公网入站将恢复到锁网前状态。" || {
          printf '已取消。\n'
          return 1
        }
      else
        tsm_confirm_yes "无快照：确认删除本项目残留链/跳转并将 INPUT 策略恢复为 ACCEPT？原策略无从考证。" || {
          printf '已取消。\n'
          return 1
        }
      fi
    fi
    return 0
  fi
  # snapshot 模式
  tsm_confirm_yes "确认解锁并撤销锁定改动？公网入站将恢复到锁网前状态。" || {
    printf '已取消。\n'
    return 1
  }
  if _tsm_unlock_nft_delete_possible; then
    _tsm_unlock_ensure_nft_consent || {
      printf '已取消。\n'
      return 1
    }
  fi
  if [[ ! -f $TSM_FW_SNAPSHOT ]] ||
     ! tsm_fw_snapshot_validate "$backend" 2>/dev/null; then
    printf '快照不可用（无/坏），将转残留清理：删除本项目链/跳转并将 INPUT 策略恢复为 ACCEPT（原策略/位置无从考证）。\n' >&2
    tsm_confirm_yes "确认转残留清理解锁？" || {
      printf '已取消。\n'
      return 1
    }
  else
    tsm_confirm_yes "若快照恢复失败，确认转残留清理解锁？残留清理将删除本项目链/跳转并将 INPUT 策略恢复为 ACCEPT（原策略/位置无从考证）。" || {
      printf '已取消。\n'
      return 1
    }
  fi
  fallback_preconsent=1
  return 0
}

# 不重锁中间态（第九轮 2）：已知后端规则已撤销但 unlock 不能
# 报完全成功（另一后端无法判定/状态写失败）时，停回滚计时并
# 卸载开机 unit，状态保留原样待重试——重启不会经 boot unit
# 按 confirmed/pending 重应用已知后端锁定。卸载失败时明确
# 警告重锁陷阱与出路。返回卸载结果。
_tsm_unlock_no_relock_guard() {
  local timer_kind timer_pid
  timer_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  timer_pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
  tsm_guard_stop_timer "$timer_kind" "$timer_pid"
  if tsm_guard_uninstall_boot_units; then
    printf '已停回滚计时并卸载开机 unit，进入不重锁中间态：重启不会经 tsm boot unit 重应用已知后端锁定。状态仍为 %s（未写 unlocked），请按上文指引核查后重跑 tvm unlock 完成解锁；在此之前不要运行 _guard-bootcheck。\n' \
      "$status" >&2
    return 0
  fi
  printf '警告：开机 unit 卸载失败，重启时 bootcheck 可能按状态 %s 重应用锁定（重锁陷阱）。重启前请先按上文指引重跑 tvm unlock，或经救援控制台手动执行 systemctl disable --now tsm-guard-rollback.timer tsm-guard-rollback.service 并核查防火墙。\n' \
    "$status" >&2
  return 1
}

# unlock 执行（持单实例锁，绝不交互提示）：模式/残留已由锁外
# 确认签名锁定，拿锁后复检一致才进此函数。
_tsm_unlock_execute() {
  local cand
  if [[ $mode == noop ]]; then
    # noop 但开机 unit 残留（第十轮低危）：卸载残留再报成功，
    # 卸载失败不报成功，不留 unit 每开机空转判定。
    if _tsm_guard_boot_units_residual_present; then
      if ! tsm_guard_uninstall_boot_units; then
        printf '错误：当前未锁定且无残留规则，但开机 unit 残留卸载失败，未报解锁成功。请核查 systemd unit/drop-in/遮蔽文件后重跑 tvm unlock。\n' >&2
        return 1
      fi
      printf '当前未处于锁定状态（guard status=%s）且无残留锁定规则，残留开机 unit 已卸载。\n' "$status"
      return 0
    fi
    printf '当前未处于锁定状态（guard status=%s）且无残留锁定规则，无需解锁。\n' "$status"
    _tsm_guard_cleanup_residual_files || {
      printf '错误：残留文件清理未完全成功（见上），未报完全成功。请人工核查后重跑 tvm unlock/uninstall。\n' >&2
      return 1
    }
    return 0
  fi
  # own-backend nft 恢复计划整表删除最后一道：未经锁外明说
  # 确认不执行任何规则（第九轮低危/3）。
  if [[ $mode == snapshot && $backend == nftables ]] &&
     ! _tsm_unlock_ensure_nft_consent; then
    printf '已取消，未做任何变更。确认整表删除后重跑 tvm unlock。\n'
    return 1
  fi
  local restore_ok=0
  if [[ $mode == residual ]]; then
    # 有快照且快照后端在残留列表中时优先按快照恢复（策略/位置
    # 更准）；快照不可用则残留清理。另一后端残留一并清理。
    # 快照恢复含 nft 整表删除时同样须已明说确认。
    local snap_backend=""
    snap_backend=$(tsm_fw_snapshot_backend 2>/dev/null || true)
    local -a cleanup_backends=()
    for cand in "${residual_backends[@]}"; do
      if [[ $cand == "$snap_backend" && -f $TSM_FW_SNAPSHOT ]] &&
         tsm_fw_snapshot_validate "$cand" 2>/dev/null; then
        if [[ $cand == nftables ]] && ! _tsm_unlock_ensure_nft_consent; then
          cleanup_backends+=("$cand")
        elif tsm_fw_restore "$cand"; then
          restore_ok=1
        else
          cleanup_backends+=("$cand")
        fi
      else
        cleanup_backends+=("$cand")
      fi
    done
    if ((${#cleanup_backends[@]} > 0)); then
      if _tsm_unlock_residual_cleanup "${cleanup_backends[@]}"; then
        restore_ok=1
      else
        restore_ok=0
      fi
    fi
  elif tsm_fw_restore "$backend"; then
    restore_ok=1
    # 快照后端之外另一后端若有残留，一并清理
    local -a extra_backends=()
    for cand in "${residual_backends[@]}"; do
      [[ $cand == "$backend" ]] || extra_backends+=("$cand")
    done
    if ((${#extra_backends[@]} > 0)) &&
       ! _tsm_unlock_residual_cleanup "${extra_backends[@]}"; then
      restore_ok=0
    fi
  else
    # 快照无/坏或恢复失败：转残留清理给出路（审计 M7），不把
    # rollback-failed 变成只能救援控制台手工清理的死路。
    # fallback 已在锁外预先确认（第九轮 3），持锁不提示；
    # 未预确认（不应发生）直接失败不提示。
    printf '快照恢复不可用或失败。残留清理将删除本项目链/跳转并将 INPUT 策略恢复为 ACCEPT（原策略/跳转位置无从考证；他人引用自有链时保留空链）。\n' >&2
    if ((fallback_preconsent == 0)); then
      printf '错误：fallback 残留清理未经锁外确认，拒绝在持锁状态下交互提示。未转残留清理，请重跑 tvm unlock。\n' >&2
    else
      local -a fb_backends=("${residual_backends[@]}")
      ((${#fb_backends[@]} > 0)) || fb_backends=("$backend")
      if _tsm_unlock_residual_cleanup "${fb_backends[@]}"; then
        restore_ok=1
      fi
    fi
  fi
  if ((restore_ok == 1 && unknown_backend)); then
    # 已知后端已清理但另一后端无法判定（审计 M6 + 第八轮 4 +
    # 第九轮 2）：不写 unlocked 不报完全成功，状态保留可重试，
    # 并推进到不重锁中间态（停计时/卸 unit），重启不重锁。
    if [[ -n $missing_other ]]; then
      printf '错误：已知后端锁定改动已撤销，但另一后端（%s）工具缺失、残留无法判定，拒绝报解锁成功。状态仍为 %s，请安装 %s 包后重跑 tvm unlock。\n' \
        "$missing_other" "$status" "$missing_other" >&2
    else
      printf '错误：已知后端锁定改动已撤销，但另一后端残留无法判定，拒绝报解锁成功。状态仍为 %s，请核查另一后端后重跑 tvm unlock。\n' "$status" >&2
    fi
    _tsm_unlock_no_relock_guard || true
    return 1
  fi
  if ((restore_ok == 1)); then
    # 先捕获计时器、写 unlocked 成功再停计时/卸 unit（审计 M1）：
    # 写失败明确报错不假成功，并进不重锁中间态防重启重锁
    # （第九轮 2），状态保留原样可重试（恢复幂等）。
    local timer_kind timer_pid
    timer_kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
    timer_pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
    if ! tsm_guard_write_state "$backend" 0 0 unlocked ""; then
      printf '错误：锁定改动已撤销，但 unlocked 状态写入失败。状态仍为 %s，请排查状态目录后重跑 tvm unlock。\n' "$status" >&2
      _tsm_unlock_no_relock_guard || true
      return 1
    fi
    tsm_guard_stop_timer "$timer_kind" "$timer_pid"
    if ! tsm_guard_uninstall_boot_units; then
      # 卸载失败不报完全成功（第十一轮低危）：状态已 unlocked，
      # 重跑 unlock 走 noop 路径重试卸载残留 unit。
      printf '错误：锁定改动已撤销且状态已写 unlocked，但开机 unit 卸载失败，未报完全成功。请核查 systemd unit/drop-in/遮蔽文件后重跑 tvm unlock 重试卸载。\n' >&2
      return 1
    fi
    if ! _tsm_guard_cleanup_residual_files; then
      printf '错误：锁定改动已撤销且状态已写 unlocked，但残留文件清理未完全成功（见上），未报完全成功。请人工核查后重跑 tvm unlock/uninstall。\n' >&2
      return 1
    fi
    log_ok "已解锁，锁定改动已撤销。"
    printf '已解锁。\n'
    return 0
  fi
  if tsm_guard_write_state "$backend" 0 0 rollback-failed ""; then
    printf '解锁失败（状态 rollback-failed），请经救援控制台手动检查，或重跑 tvm unlock 转残留清理。\n' >&2
  else
    printf '解锁失败且状态写入失败，请经救援控制台手动检查。\n' >&2
  fi
  return 1
}

_tsm_unlock_impl() {
  local dry_run=0 arg
  for arg in "$@"; do
    case $arg in
      --dry-run) dry_run=1 ;;
      *)
        printf '错误：unlock 未知参数：%s\n' "$arg" >&2
        return 64
        ;;
    esac
  done
  local status="" class="" backend="" known_backend="" mode=""
  local -a candidates=() residual_backends=()
  local policy_only=1 unknown_backend=0 missing_other=""
  local fallback_preconsent=0 nft_delete_consented=0
  _tsm_unlock_scan || return 1
  local cand
  if ((dry_run)); then
    # dry-run 口径对齐正式 unlock（第二十八轮中危）：
    # 正式会拒绝/不报完全成功的情形（非 root、另一
    # 后端无法判定、refuse 模式、foreign 快照）dry-run
    # 退出码同样非零并明说，不再恒 0 误导自动化。
    local dry_rc=0
    printf '== 解锁 dry-run（候选后端=%s，guard status=%s，不执行）==\n' \
      "${candidates[*]}" "$status"
    if ! tsm_test_mode && [[ ${EUID:-$(id -u)} -ne 0 ]]; then
      printf '预检未过：当前非 root，正式 unlock 须 sudo 运行（dry-run 计划仅供预览）。\n' >&2
      dry_rc=1
    fi
    if [[ -n $missing_other ]]; then
      printf '警告：另一后端（%s）工具缺失，无法判定其残留；正式 unlock 不会报完全成功，请先安装 %s 包。已知后端清理后将停计时并卸载开机 unit 进入不重锁中间态。\n' \
        "$missing_other" "$missing_other"
      dry_rc=1
    elif ((unknown_backend)); then
      printf '警告：另一后端残留无法判定，正式 unlock 不会报完全成功。\n'
      dry_rc=1
    fi
    if _tsm_unlock_nft_delete_possible; then
      printf '注意：nft 解锁/残留清理将整表删除 table inet tsm 与 table inet tsmhold，正式 unlock 时须单独明说确认（own-backend 与另一后端残留一律）。\n'
    fi
    case $mode in
      refuse-confirmed-like)
        printf 'guard 状态形似 confirmed 但损坏（status=%s）。正式 unlock 将拒绝；核查后修正 status 再 unlock。\n' \
          "$(tsm_strip_ctrl "$status")" >&2
        return 1
        ;;
      refuse-unknown)
        printf 'guard 状态未知或损坏（status=%s），正式 unlock 将拒绝。\n' \
          "$(tsm_strip_ctrl "$status")" >&2
        return 1
        ;;
      refuse-unknown-backend)
        printf '另一后端残留无法判定，正式 unlock 将拒绝报解锁成功（见上）。\n' >&2
        return 1
        ;;
    esac
    case $class in
      none|unlocked|rolled-back)
        if ((${#residual_backends[@]} > 0)); then
          if _tsm_guard_snapshot_contaminated nftables; then
            printf '警告：快照含 foreign 同名表，正式 unlock 残留清理将拒绝整表删除，须经救援控制台手动核查。\n' >&2
            dry_rc=1
          fi
          printf '状态未锁但存在残留锁定规则，unlock 将按残留清理计划执行：\n'
          for cand in "${residual_backends[@]}"; do
            tsm_fw_residual_cleanup_plan "$cand"
          done
        elif ((unknown_backend)); then
          printf '无法判定残留锁定规则（后端/二进制缺失或无权限）。若存在残留，unlock 将按残留清理计划执行：\n'
          for cand in "${candidates[@]}"; do
            tsm_fw_residual_cleanup_plan "$cand" || true
          done
        else
          printf '未锁定且无残留锁定规则，无需解锁。\n'
          if _tsm_guard_boot_units_residual_present; then
            printf '注意：开机 unit 残留，正式 unlock 将先卸载残留 unit，卸载失败不报成功。\n'
          fi
        fi
        ;;
      pending|pending-like|confirmed|rollback-failed)
        printf '将按快照撤销本项目锁定改动：%s\n' "$TSM_FW_SNAPSHOT"
        tsm_fw_unlock_plan "$backend"
        if [[ ! -f $TSM_FW_SNAPSHOT ]] ||
           ! tsm_fw_snapshot_validate "$backend" 2>/dev/null; then
          printf '注意：快照当前不可用（无/坏/不信任），正式 unlock 将在拿锁前预先确认并转残留清理（删本项目链/跳转、INPUT 策略恢复 ACCEPT）。\n'
          if _tsm_guard_snapshot_contaminated "$backend"; then
            printf '警告：快照含 foreign/污染痕迹，残留清理整表删除将被拒绝，须经救援控制台手动核查。\n' >&2
            dry_rc=1
          fi
        else
          printf '快照可用；恢复失败时 unlock 将在拿锁前预先确认并转残留清理（删本项目链/跳转、INPUT 策略恢复 ACCEPT）。\n'
        fi
        ;;
    esac
    if ((dry_rc == 0)); then
      printf 'dry-run 预检通过（未验证：交互确认、真实规则恢复与 unit 卸载结果）。\n'
    else
      printf 'dry-run 预检未完全通过：正式 unlock 将被拒绝或不报完全成功（见上）。\n' >&2
    fi
    return $dry_rc
  fi
  tsm_require_root || return 1
  # 状态分类统一出路（审计 H2/M6/M7/M10）+ 提示持锁修复
  # （第九轮 3）：全部交互确认在拿单实例锁前完成；拿锁后复检
  # 扫描签名，提示期间状态/模式/残留变化则释放锁重新确认，
  # 模式切换不能绕过确认；执行阶段绝不交互提示，终端遗弃在
  # 提示处不阻塞自动回滚计时与 confirm。
  local consented_sig="" round=0 sig
  while ((round < 5)); do
    case $mode in
      refuse-confirmed-like)
        printf '错误：guard 状态形似 confirmed 但损坏（status=%s），拒绝 unlock 且不覆盖状态。先 tvm audit 核查；确认规则确已锁定后，将状态文件 status 修正为 confirmed 再 tvm unlock，或经救援控制台手动恢复。\n' \
          "$(tsm_strip_ctrl "$status")" >&2
        return 1
        ;;
      refuse-unknown)
        printf '错误：guard 状态未知或损坏（status=%s），拒绝 unlock 且不覆盖状态。先 tvm audit 核查，必要时经救援控制台手动恢复。\n' \
          "$(tsm_strip_ctrl "$status")" >&2
        return 1
        ;;
      refuse-unknown-backend)
        # 另一后端无法判定不报成功（审计 M6 + 第八轮 4），
        # 已知后端干净不代表另一后端无锁定残留。
        if [[ -n $missing_other ]]; then
          printf '错误：另一防火墙后端（%s）工具缺失，无法判定其残留锁定规则，拒绝报解锁成功。请安装 %s 包后重跑 tvm unlock。\n' \
            "$missing_other" "$missing_other" >&2
        else
          printf '错误：无法判定残留锁定规则（另一后端命令失败），拒绝报解锁成功。请经救援控制台核查防火墙。\n' >&2
        fi
        return 1
        ;;
    esac
    sig=$(_tsm_unlock_signature)
    if [[ $sig != "$consented_sig" ]]; then
      if [[ $mode != noop ]]; then
        _tsm_unlock_prompt || return 1
      else
        fallback_preconsent=0
        nft_delete_consented=0
      fi
      consented_sig=$sig
    fi
    tsm_lock_acquire || return $?
    if ! _tsm_unlock_scan; then
      return 1
    fi
    if [[ $(_tsm_unlock_signature) == "$consented_sig" ]]; then
      local exec_rc=0
      _tsm_unlock_execute || exec_rc=$?
      return $exec_rc
    fi
    # 签名变化：释放锁，按新模式重新确认（未动任何规则）。
    tsm_lock_release
    round=$((round + 1))
    printf '提示：guard 状态/残留模式在确认期间已变化，未做任何变更，按最新状态重新确认。\n' >&2
  done
  printf '错误：guard 状态/残留模式持续变化，未做任何变更。请核查并发操作后重跑 tvm unlock。\n' >&2
  return 1
}

# list-timers 一行 NEXT 列解析（第二十七轮中危 3）：
# NEXT 形态为「星期 日期 时间 时区」四 token，n/a/-
# 表示无下次触发。输出 epoch 秒；解析失败返回 1。
_tsm_guard_timer_next_epoch() { # list-timers 行
  local -a fields=()
  read -ra fields <<<"$1"
  ((${#fields[@]} >= 4)) || return 1
  [[ ${fields[1]} =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] ||
    return 1
  [[ ${fields[2]} =~ ^[0-9]{2}:[0-9]{2}:[0-9]{2}$ ]] ||
    return 1
  local epoch
  epoch=$(date -d "${fields[1]} ${fields[2]} ${fields[3]}" \
    +%s 2>/dev/null) || return 1
  [[ $epoch =~ ^[0-9]+$ ]] || return 1
  printf '%s' "$epoch"
}

# 计时器存活判定（第十四轮低危，audit 用）：pending 未
# 到期时回滚计时必须真实存在——nohup 查 pid 存活、非
# 僵尸且 cmdline 属本工具 worker；systemd 查 window
# timer 是否仍在 list-timers 中且其 NEXT 触发时刻与
# 当前 deadline 比对（第二十七轮中危 3：任意旧 window
# timer 在场不算存活，过期/不匹配的旧 timer 到期只会
# 触发与本窗口无关的判定；容差 300s 吸收武装耗时与
# timer 精度）；kind 缺失/未知/查不到一律按不存活计，
# audit 报红不假绿。test kind 只查 pid 存活（假计时器
# cmdline 形态由测试定义）。
_tsm_guard_timer_alive() {
  local kind pid cmdline state units
  kind=$(tsm_guard_read timer_kind 2>/dev/null || true)
  pid=$(tsm_guard_read timer_pid 2>/dev/null || true)
  case $kind in
    nohup|test)
      [[ $pid =~ ^[0-9]+$ ]] && ((10#$pid > 0)) || return 1
      state=$(_tsm_guard_pid_state "$pid") || return 1
      [[ $state != Z && -r /proc/$pid/cmdline ]] || return 1
      [[ $kind == test ]] && return 0
      cmdline=$({ tr '\0' ' ' <"/proc/$pid/cmdline"; } 2>/dev/null) || return 1
      case $cmdline in
        *tvm-manager.sh*_guard-rollback*|*tsm-manager.sh*_guard-rollback*) return 0 ;;
        *) return 1 ;;
      esac
      ;;
    systemd)
      tsm_systemd_available || return 1
      local deadline now line next_epoch
      deadline=$(tsm_guard_read deadline_epoch 2>/dev/null ||
        true)
      now=$(date +%s)
      tsm_guard_deadline_check "$deadline" "$now" ||
        return 1
      units=$(TZ=UTC tsm_timeout 10 tsm_cmd systemctl list-timers \
        'tsm-guard-rollback-window*.timer' --no-legend \
        --no-pager 2>/dev/null) || return 1
      # 只认自有武装形态 timer（第二十二轮 6）：异名
      # window timer 在场不算回滚计时存活，不误报。
      # 且 NEXT 须与 deadline 比对（第二十七轮中危 3）。
      while IFS= read -r line; do
        [[ $line =~ (^|[^A-Za-z0-9_.-])tsm-guard-rollback-window-[0-9]+-[0-9]+(-retry)?\.timer([^A-Za-z0-9_.-]|$) ]] ||
          continue
        next_epoch=$(_tsm_guard_timer_next_epoch "$line") ||
          continue
        if ((next_epoch >= 10#$deadline - 300 &&
             next_epoch <= 10#$deadline + 300)); then
          return 0
        fi
      done <<<"$units"
      return 1
      ;;
    *) return 1 ;;
  esac
}

# 审计用 guard 状态一致性检查：$1=规则集审计退出码（0=锁定完整）。
# 未知 status/backend、rollback-failed、状态与规则脱节一律报红（M3）。
tsm_guard_audit_check() {
  local fw_rc=${1:-0} rc=0 status backend deadline now
  status=$(tsm_guard_status)
  backend=$(tsm_guard_read backend 2>/dev/null || true)
  backend=${backend,,}
  if ! tsm_guard_status_valid "$status"; then
    case $(tsm_guard_status_class "$status") in
      pending-like)
        printf '[不一致] guard 状态形似 pending 但损坏（status=%s）。运行 tvm unlock 回滚，或等开机/计时判定自动回滚。\n' \
          "$(tsm_strip_ctrl "$status")" ;;
      confirmed-like)
        printf '[不一致] guard 状态形似 confirmed 但损坏（status=%s）。核查规则后将 status 修正为 confirmed 再 tvm unlock，或经救援控制台手动恢复。\n' \
          "$(tsm_strip_ctrl "$status")" ;;
      *)
        printf '[不一致] guard 状态未知或损坏（status=%s）。先核查状态文件，必要时经救援控制台手动恢复。\n' \
          "$(tsm_strip_ctrl "$status")" ;;
    esac
    return 2
  fi
  case $status in
    pending|confirmed|rollback-failed)
      if ! tsm_guard_backend_valid "$backend"; then
        printf '[不一致] guard 状态为 %s 但后端未知或损坏（backend=%s）。\n' \
          "$status" "$(tsm_strip_ctrl "${backend:-空}")"
        rc=2
      elif [[ $status == rollback-failed ]]; then
        local _shape_rc=0
        _tsm_guard_evidence_shape_check "$status" \
          2>/dev/null || _shape_rc=$?
        if ((_shape_rc == 1)); then
          printf '[不一致] guard 状态证据字段缺失或畸形（state_format 标记/代次/哈希被剥离或改动），confirm/repair 将拒绝。经救援控制台核查后 tvm unlock/重新 lock。\n'
          rc=2
        fi
      else
        # 内容级证据校验（第三十一轮 A3）：快照缺失/
        # 代次/哈希不符/字段全剥（含 legacy 无证据）
        # 一律 rc=2 有输出，证据不足不报干净。
        local _ev_out=""
        if ! _ev_out=$(_tsm_guard_evidence_content_check \
              "$backend" "$status" 2>&1); then
          printf '[不一致] guard %s 证据校验未过：%s\n' \
            "$status" "$_ev_out"
          rc=2
        fi
      fi
      ;;
  esac
  # boot unit 存在与内容（低危）：confirmed/pending 但开机兜底
  # 缺失或内容损坏，重启即裸奔/不回滚，audit 必须报红。
  if [[ $status == confirmed || $status == pending ]]; then
    if ! tsm_systemd_available; then
      # 无 systemd 时锁定不跨重启（低危）：audit 不许全绿掩盖
      printf '[注意] guard 状态为 %s，但%s，锁定不跨重启，重启后规则丢失且无开机兜底。\n' \
        "$status" "$(_tsm_systemd_unavailable_reason)"
      ((rc < 1)) && rc=1
    elif ! tsm_guard_boot_units_ok; then
      printf '[不一致] guard 状态为 %s，但开机兜底 unit 缺失或内容损坏，重启后锁定/回滚无兜底。运行 tvm repair 补装或经救援控制台核查。\n' "$status"
      rc=2
    fi
  fi
  case $status in
    confirmed)
      if ((fw_rc != 0)); then
        printf '[不一致] guard 状态为 confirmed，但规则集锁定不完整（可能重启后规则丢失）。请重新 tvm lock（先 unlock）或检查开机重应用。\n'
        rc=2
      fi
      ;;
    pending)
      deadline=$(tsm_guard_read deadline_epoch 2>/dev/null || true)
      now=$(date +%s)
      if ! tsm_guard_deadline_check "$deadline" "$now"; then
        printf '[不一致] guard pending 已过期或 deadline 损坏（deadline=%s）但未回滚（计时器可能未武装或已消失）。运行 tvm lock/unlock 将触发回滚，或经救援控制台核查。\n' "${deadline:-未知}"
        rc=2
      elif ! _tsm_guard_timer_alive; then
        printf '[不一致] guard pending 未到期，但回滚计时器不存活或无法确认（timer_kind=%s timer_pid=%s），到期无人自动回滚。运行 tvm unlock 回滚，或经救援控制台核查。\n' \
          "$(tsm_strip_ctrl "$(tsm_guard_read timer_kind 2>/dev/null || true)")" \
          "$(tsm_strip_ctrl "$(tsm_guard_read timer_pid 2>/dev/null || true)")"
        rc=2
      else
        printf '[注意] guard 处于 pending 确认窗口，回滚计时器存活，未确认将自动回滚。\n'
        ((rc < 1)) && rc=1
      fi
      ;;
    rollback-failed)
      printf '[不一致] guard 处于 rollback-failed，防火墙状态不明，请经救援控制台核查。\n'
      rc=2
      ;;
    none|unlocked|rolled-back)
      if ((fw_rc == 0)); then
        printf '[不一致] 规则集已完整锁定，但 guard 状态为 %s（状态文件可能被删/损坏）。运行 tvm unlock 清理残留锁定规则。\n' "$status"
        rc=2
      fi
      ;;
  esac
  return $rc
}
