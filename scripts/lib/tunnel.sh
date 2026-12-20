# shellcheck shell=bash
# Cloudflare Tunnel 助手：cloudflared 检测、ingress 配置解析与校验、
# Vaultwarden 暴露警告、面板端口×ingress 交叉核对（第十五轮中危 9）。不自动创建隧道（需维护者账号操作），给引导步骤。
# 安全边界：Cloudflare 终止 TLS、能看到明文；Vaultwarden 默认只走 tailnet。
# 由 tvm-common.sh 加载。

# 白名单文法解析（OT 拍板取代逐形态枚举修复）：
# tunnel/ingress YAML 只接受 tvm 生成形态 +
# Cloudflare 官方文档标准形态，识别不了的一律
# fail-closed 拒绝并指出行号与改法，不再逐形态
# 枚举 exotic YAML。最终文法：
# - 纯文本 UTF-8、LF、无 tab/控制字符/BOM；
#   空行与注释行（任意空格缩进）/行尾注释允许。
# - 顶层键列 0、一行一个、无重复、大小写精确，
#   只允许 tunnel/credentials-file（平标量或
#   同行简单引号值）、ingress、originRequest、
#   warp-routing（后三者空值起块）。未知顶层键
#   （含 logfile/url/token 等 cloudflared 合法
#   键）拒绝：只限 tvm 自动改/审计口径，
#   cloudflared 本身不受影响，保留时手动改。
# - warp-routing 子块恰 enabled: true/false
#   （2 空格缩进）；originRequest 子块（顶层
#   2 空格、条目内 6 空格）只允许官方平标量
#   子键 connectTimeout/tlsTimeout/tcpKeepAlive/
#   noHappyEyeballs/keepAliveConnections/
#   keepAliveTimeout/httpHostHeader/
#   originServerName/matchSNItoHost/caPool/
#   noTLSVerify/disableChunkedEncoding/
#   bastionMode/proxyAddress/proxyPort/
#   proxyType/http2Origin（17 键：官方 Origin
#   parameters 平标量 16 键 + bastionMode），
#   无重复；access/ipRules 等嵌套子块不在白名单。
# - ingress 条目 2 空格 `- hostname: <值>` 起项，
#   字段 4 空格 service（必填）/path（可选）/
#   originRequest（可选子块），无重复字段；
#   末项恰为 catch-all `- service:
#   http_status:404` 且其后无条目/字段；同
#   hostname+path 重复条目拒绝（同 hostname
#   不同 path 允许，改写无损保留）。
# - 值只许无空格平标量（字符集受限）或同行
#   闭合简单单/双引号（无反斜杠转义、无单
#   引号双写）；冒号后恰一个空格，行尾无空格，
#   引号/值后只许行尾注释。布尔/时长/整数
#   子键只许平标量标准写法。
# - flow {}/[]、锚点/别名/标签、合并键 <<、
#   显式键 ?、block scalar |/>、引号键/转义
#   键值、重复键、tab、未知键、多行标量、缩进
#   不一致、文档标记/多文档、尾随垃圾等一切
#   白名单外形态一律拒绝（行号+改法）。
# 既有 exotic 形态检测保留作纵深（管理路由
# 提取/模式键判定），但白名单在入口统一拒绝，
# 不得有白名单外形态被任一门放行：分类器
# （tsm_tunnel_yaml_unparsable）、no_public、
# 危险门、unsupported、面板交叉、add/remove、
# 状态审计同口径。面板（1Panel）配置扫描不
# 在本次范围，保持既有口径。
# $1=problem|entries $2=配置文件；problem 模式
# 打印首个问题「第 N 行：…请改成…」，entries
# 模式在白名单内打印条目 TSV（改写/解析用）；
# 白名单内返回 0，白名单外返回 1。
_tsm_tunnel_whitelist_scan() {
  local mode=$1 conf=$2
  if [[ ! -e $conf && ! -L $conf ]]; then
    return 1
  fi
  if [[ ! -f $conf || ! -r $conf ]]; then
    if [[ $mode == problem ]]; then
      printf '第 1 行：隧道配置不可读或不是普通文件，请人工核查该路径后改成标准形态文件\n'
    fi
    return 1
  fi
  if _tsm_tunnel_conf_has_nul "$conf"; then
    if [[ $mode == problem ]]; then
      local chunk="" tmp n=1
      IFS= read -r -d '' chunk <"$conf" || true
      tmp=$chunk
      while [[ $tmp == *$'\n'* ]]; do
        n=$((n + 1)); tmp=${tmp#*$'\n'}
      done
      printf '第 %d 行：含 NUL 字节，白名单只接受纯文本标准形态，请删去二进制内容并改成一行一项的标准写法\n' "$n"
    fi
    return 1
  fi
  LC_ALL=C awk -v mode="$mode" '
    function fail(line, msg) {
      if (problem == "") problem = "第 " line " 行：" msg
      return 1
    }
    function byteval(c) { return index(BYTES, c) }
    function validate_text(line,   i, b, b2, need, cp, j) {
      if (NR == 1 && substr(line, 1, 3) == BOM)
        return fail(NR, "含 BOM，白名单只接受无 BOM 纯文本，请删去 BOM 后改成标准形态")
      for (i = 1; i <= length(line); i++) {
        b = byteval(substr(line, i, 1))
        if (b == 9)
          return fail(NR, "含 tab，白名单只接受空格缩进，请把 tab 全部改成空格（顶层列 0、条目 2 空格、字段 4 空格）")
        if (b == 13)
          return fail(NR, "含 CR（CRLF 换行），白名单只接受 LF，请把换行改成 LF")
        if (b < 32 || b == 127)
          return fail(NR, "含控制字符，白名单只接受纯文本标准形态，请删去控制字符")
        if (b < 128) continue
        if (b >= 194 && b <= 223) { need = 1; cp = b - 192 }
        else if (b >= 224 && b <= 239) { need = 2; cp = b - 224 }
        else if (b >= 240 && b <= 244) { need = 3; cp = b - 240 }
        else return fail(NR, "含无效 UTF-8 字节，白名单只接受 UTF-8 纯文本，请转成 UTF-8 后改成标准形态")
        for (j = 1; j <= need; j++) {
          b2 = byteval(substr(line, i + j, 1))
          if (b2 < 128 || b2 > 191)
            return fail(NR, "含无效 UTF-8 字节，白名单只接受 UTF-8 纯文本，请转成 UTF-8 后改成标准形态")
          cp = cp * 64 + (b2 - 128)
        }
        if ((need == 1 && cp < 128) || (need == 2 && cp < 2048) ||
            (need == 3 && cp < 65536) || cp > 1114111 ||
            (cp >= 55296 && cp <= 57343) ||
            (cp >= 128 && cp <= 159) || cp == 65279 ||
            cp == 65534 || cp == 65535 ||
            cp == 8232 || cp == 8233)
          return fail(NR, "含不可见/非法 Unicode 字符，白名单只接受可见纯文本，请删去该字符")
        i += need
      }
      return 0
    }
    function origin_kind(k) {
      if (k == "connectTimeout" || k == "tlsTimeout" ||
          k == "tcpKeepAlive" || k == "keepAliveTimeout")
        return "duration"
      if (k == "noHappyEyeballs" || k == "noTLSVerify" ||
          k == "matchSNItoHost" ||
          k == "disableChunkedEncoding" || k == "bastionMode" ||
          k == "http2Origin")
        return "bool"
      if (k == "keepAliveConnections") return "int"
      if (k == "proxyPort") return "port"
      if (k == "httpHostHeader" || k == "originServerName" ||
          k == "proxyAddress")
        return "hostheader"
      if (k == "caPool") return "pathfile"
      if (k == "proxyType") return "proxytype"
      return ""
    }
    function scalar_hint(kind) {
      if (kind == "hostname") return "如 hostname: app.example.com"
      if (kind == "service") return "如 service: http://localhost:3000"
      if (kind == "path") return "如 path: /api/"
      if (kind == "bool") return "只写 true 或 false"
      if (kind == "duration") return "如 30s"
      if (kind == "int" || kind == "port") return "只写十进制整数"
      return "写无空格平标量或同行简单引号"
    }
    function parse_scalar(rest, kind, label,   s, q, i, tail, token, first) {
      RAW = ""; DEC = ""; QUOTED = 0
      if (rest == "" || rest ~ /^ +#/)
        return fail(NR, label " 值为空/续行，白名单要求值与键同一行，请改成 `" label ": <值>` 一行写完（" scalar_hint(kind) "）")
      if (rest !~ /^ [^ ]/)
        return fail(NR, label " 格式不在白名单，请改成冒号后恰一个空格再写值（`" label ": <值>`）")
      s = substr(rest, 2)
      q = substr(s, 1, 1)
      if (q == "\"" || q == SQ) {
        QUOTED = 1
        for (i = 2; i <= length(s); i++)
          if (substr(s, i, 1) == q) break
        if (i > length(s))
          return fail(NR, label " 引号未同行闭合/多行标量，白名单只接受同行闭合简单引号，请改成一行写完（" scalar_hint(kind) "）")
        DEC = substr(s, 2, i - 2)
        RAW = substr(s, 1, i)
        tail = substr(s, i + 1)
        if (index(DEC, "\\"))
          return fail(NR, label " 引号值含反斜杠转义，白名单拒绝转义拼写，请改成无转义的平标量或简单引号原文")
        if (q == SQ && substr(tail, 1, 1) == SQ)
          return fail(NR, label " 单引号双写转义不在白名单，请改成无转义的平标量或双引号原文")
        if (tail != "" && tail !~ /^ +#.*$/)
          return fail(NR, label " 引号后有尾随垃圾，白名单只允许行尾注释，请删去引号后的多余内容")
      } else {
        token = s
        if (match(s, / +#/)) token = substr(s, 1, RSTART - 1)
        RAW = token; DEC = token
        first = substr(token, 1, 1)
        if (first == "{" || first == "[")
          return fail(NR, label " 不支持 flow 写法，白名单只接受一行一项，请改成 `" label ": <平标量>`")
        if (first == "&")
          return fail(NR, label " 锚点写法不在白名单，请删去锚点、把值直接写在同一行")
        if (first == "*")
          return fail(NR, label " 别名写法不在白名单，请把别名展开成实际值直接写在同一行")
        if (first == "!")
          return fail(NR, label " 标签写法不在白名单，请删去标签、把值直接写在同一行")
        if (first == "|" || first == ">")
          return fail(NR, label " block scalar 写法不在白名单，请把值改成同一行平标量")
        if (first == "#" || first == "%" || first == "@" ||
            first == "`" || first == "," || first == "]" ||
            first == "}" || first == "-" || first == "?" ||
            first == ":")
          return fail(NR, label " 值首字符不在白名单，请改成平标量或同行简单引号（" scalar_hint(kind) "）")
        if (token ~ / /)
          return fail(NR, label " 平标量含空格/尾随垃圾，白名单只接受无空格平标量或同行简单引号，请改成一行一项（" scalar_hint(kind) "）")
        if (token ~ /[{},"\\#]/ || index(token, SQ))
          return fail(NR, label " 平标量含 flow/引号/转义字符，白名单只接受受限字符集平标量或同行简单引号，请改写该值")
        if (token ~ /:$/)
          return fail(NR, label " 值以冒号结尾不在白名单，请改成完整平标量或同行简单引号")
      }
      if (!QUOTED && (DEC == "null" || DEC == "Null" ||
          DEC == "NULL" || DEC == "~"))
        return fail(NR, label " 裸 null 不在白名单，请删去该键/写实际值，字面 null 请加引号")
      if (DEC ~ /^ / || DEC ~ / $/)
        return fail(NR, label " 值首尾含空格不在白名单，请删去值首尾空格")
      if ((kind == "bool" || kind == "duration" ||
           kind == "int" || kind == "port") && QUOTED)
        return fail(NR, label " 只接受平标量标准写法，请去掉引号（" scalar_hint(kind) "）")
      if (DEC == "") {
        if (kind == "hostheader" || kind == "pathfile" ||
            kind == "proxytype")
          return 0
        return fail(NR, label " 值为空，白名单要求非空值，请改成 `" label ": <值>`（" scalar_hint(kind) "）")
      }
      if (kind == "bool" && DEC != "true" && DEC != "false")
        return fail(NR, label " 只接受 true/false，请改成平标量 true 或 false")
      if (kind == "duration" &&
          DEC !~ /^[0-9]+$/ &&
          DEC !~ /^([0-9]+(\.[0-9]+)?(ns|us|ms|s|m|h))+$/)
        return fail(NR, label " 时长写法不在白名单，请改成如 30s/1m30s 的平标量")
      if (kind == "int" && DEC !~ /^[0-9]+$/)
        return fail(NR, label " 只接受十进制整数，请改成平标量整数")
      if (kind == "port" &&
          (DEC !~ /^[0-9]+$/ || DEC + 0 < 1 || DEC + 0 > 65535))
        return fail(NR, label " 只接受 1-65535 端口整数，请改成平标量端口")
      if (kind == "hostname" &&
          DEC !~ /^(\*\.)?[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$/)
        return fail(NR, label " 域名形态不在白名单，请改成如 app.example.com 或 *.example.com")
      if (kind == "service" &&
          DEC !~ /^[A-Za-z0-9_.\/~:*@%+=;?#&\[\]-]+$/)
        return fail(NR, label " service 形态不在白名单，请改成如 http://localhost:3000 的无空格平标量")
      if (kind == "path" &&
          DEC !~ /^\^?\/[A-Za-z0-9_.\/~%*+?^$()|@:=;,\[\]{}#&-]*$/)
        return fail(NR, label " path 形态不在白名单，请改成以 / 开头的无空格平标量（如 path: /api/）")
      if (kind == "tunnel" &&
          DEC !~ /^[A-Za-z0-9][A-Za-z0-9._-]*$/)
        return fail(NR, label " 隧道名/UUID 形态不在白名单，请改成无空格平标量")
      if ((kind == "credpath" || kind == "pathfile") && !QUOTED &&
          DEC !~ /^[A-Za-z0-9_.\/~:@%+=;-]+$/)
        return fail(NR, label " 路径形态不在白名单，请改成无空格平标量路径或同行简单引号")
      if (kind == "hostheader" &&
          DEC !~ /^[A-Za-z0-9._:\[\]-]+$/)
        return fail(NR, label " 主机形态不在白名单，请改成无空格平标量主机名")
      if (kind == "proxytype" && DEC !~ /^[A-Za-z0-9_-]+$/)
        return fail(NR, label " proxyType 形态不在白名单，请改成平标量（如 proxyType: socks）或空引号")
      return 0
    }
    function parse_block(rest, label,   s, first) {
      if (rest == "" || rest ~ /^ +#.*$/) return 0
      s = rest
      sub(/^ +/, "", s)
      first = substr(s, 1, 1)
      if (first == "{" || first == "[")
        return fail(NR, label " 不支持 flow 写法，白名单只接受一行一项，请改成 `" label ":` 独占一行、子项逐行缩进")
      if (first == "&" || first == "!" || first == "*")
        return fail(NR, label " 锚点/标签/别名写法不在白名单，请改成 `" label ":` 独占一行、子项逐行缩进")
      if (first == "|" || first == ">")
        return fail(NR, label " block scalar 写法不在白名单，请改成 `" label ":` 独占一行、子项逐行缩进")
      return fail(NR, label " 只能空值起块，白名单只接受 `" label ":` 独占一行、子项逐行缩进，请把同行值改成子行")
    }
    function parse_key(content,   colon) {
      KEY = ""; REST = ""
      if (content ~ /^[A-Za-z][A-Za-z0-9_-]*:/) {
        colon = index(content, ":")
        KEY = substr(content, 1, colon - 1)
        REST = substr(content, colon + 1)
        return 0
      }
      if (substr(content, 1, 1) == "\"" ||
          substr(content, 1, 1) == SQ)
        return fail(NR, "引号键不在白名单，请改成裸键一行一项（如 hostname: app.example.com）")
      if (content ~ /^\?<<[[:space:]]*:/ || content ~ /^<<[[:space:]]*:/)
        return fail(NR, "合并键 << 不在白名单，请把合并内容展开成一行一项的标准键")
      if (content ~ /^\?($| )/)
        return fail(NR, "显式键 ? 不在白名单，请改成裸键一行一项（如 hostname: app.example.com）")
      if (substr(content, 1, 1) == "&")
        return fail(NR, "锚点键不在白名单，请删去锚点、改成裸键一行一项")
      if (substr(content, 1, 1) == "!")
        return fail(NR, "标签键不在白名单，请删去标签、改成裸键一行一项")
      if (substr(content, 1, 1) == "*")
        return fail(NR, "别名键不在白名单，请把别名展开成裸键一行一项")
      if (substr(content, 1, 1) == "{" ||
          substr(content, 1, 1) == "[")
        return fail(NR, "不支持 flow 写法，白名单只接受一行一项，请改成 `- hostname: <域名>` / `    service: <服务>` 形式")
      if (substr(content, 1, 1) == "|" ||
          substr(content, 1, 1) == ">")
        return fail(NR, "block scalar 写法不在白名单，请改成一行一项的平标量")
      if (substr(content, 1, 1) == "-")
        return fail(NR, "序列形态不在白名单，请改成 ingress 条目 `  - hostname: <域名>` 形式")
      if (content ~ /^[A-Za-z][A-Za-z0-9_-]*[[:space:]]+:/)
        return fail(NR, "键与冒号之间含空格不在白名单，请改成键紧贴冒号（如 hostname: app.example.com）")
      return fail(NR, "无法识别的行/多行标量不在白名单，请改成一行一项的标准形态（顶层键列 0、ingress 条目 `  - hostname: <域名>`、字段 4 空格）")
    }
    function close_entry(   hp, out) {
      if (!entry_active) return 0
      if (entry_kind == "named" && e_svc_dec == "")
        return fail(entry_line, "ingress 条目缺 service，请在 hostname 下一行加 `    service: http://localhost:<端口>`")
      if (entry_kind == "named") {
        hp = tolower(e_host_dec)
        sub(/\.$/, "", hp)
        hp = hp "\n" e_path_dec
        if (hp in seen_hostpath)
          return fail(entry_line, "同 hostname+path 条目重复，白名单只接受每组一条，请删去重复条目或改 path")
        seen_hostpath[hp] = 1
        out = "entry\t" e_host_raw "\t" e_host_dec "\t" \
          e_svc_raw "\t" e_svc_dec "\t" e_path_raw "\t" e_path_dec
        if (e_origin_out != "") out = out "\n" e_origin_out
      } else {
        out = "catchall\t" e_svc_raw "\t" e_svc_dec
      }
      entries_out[++entries_n] = out
      entry_active = 0
      return 0
    }
    function close_ingress() {
      if (close_entry()) return 1
      if (ingress_entries == 0)
        return fail(ingress_line, "ingress 为空块，白名单要求至少末项 catch-all，请加 `  - service: http_status:404` 或删去 ingress 键")
      if (!last_catchall)
        return fail(last_ingress_line, "ingress 缺末项 catch-all，请在 ingress 末尾加 `  - service: http_status:404`")
      return 0
    }
    function close_block() {
      if (ctx == "warp" && !warp_enabled_seen)
        return fail(block_line, "warp-routing 缺 enabled 子键，请加 `  enabled: true` 或 `  enabled: false`，或删去 warp-routing 键")
      if ((ctx == "origin_top" || ctx == "entry_origin") &&
          block_children == 0)
        return fail(block_line, "originRequest 为空块，请加标准子键（如 connectTimeout: 30s）或删去 originRequest 键")
      return 0
    }
    function origin_child(indent,   kind) {
      if (parse_key(content)) return 1
      kind = origin_kind(KEY)
      if (kind == "") {
        if (KEY == "access" || KEY == "ipRules")
          return fail(NR, "originRequest 子键 " KEY " 是嵌套子块，不在白名单（只接受平标量子键），请保留时手动改 ingress、不要用 tvm 自动改")
        return fail(NR, "originRequest 未知子键 " KEY " 不在白名单，只允许 connectTimeout/tlsTimeout/tcpKeepAlive/noHappyEyeballs/keepAliveConnections/keepAliveTimeout/httpHostHeader/originServerName/matchSNItoHost/caPool/noTLSVerify/disableChunkedEncoding/bastionMode/proxyAddress/proxyPort/proxyType/http2Origin，请删去或改成标准子键")
      }
      if (KEY in origin_seen)
        return fail(NR, "originRequest 子键 " KEY " 重复，白名单只接受每键一行，请删去重复行")
      origin_seen[KEY] = 1
      if (parse_scalar(REST, kind, KEY)) return 1
      block_children++
      if (ctx == "entry_origin") {
        e_origin_out = e_origin_out (e_origin_out == "" ? "" : "\n") \
          "origin\t" KEY "\t" RAW "\t" DEC
        last_ingress_line = NR
      }
      return 0
    }
    BEGIN {
      SQ = sprintf("%c", 39)
      BOM = sprintf("%c%c%c", 239, 187, 191)
      BYTES = ""
      for (bi = 1; bi <= 255; bi++) BYTES = BYTES sprintf("%c", bi)
      ctx = "top"; problem = ""; top_count = 0
      entries_n = 0; entry_active = 0
    }
    {
      if (problem != "") next
      line = $0
      if (validate_text(line)) next
      indent = 0
      while (substr(line, indent + 1, 1) == " ") indent++
      content = substr(line, indent + 1)
      if (content == "") next
      if (substr(content, 1, 1) == "#") next
      if (line ~ / $/) {
        fail(NR, "行尾含空格不在白名单，请删去行尾空格")
        next
      }
      if (content == "---" || content ~ /^--- / ||
          content == "..." || content ~ /^\.\.\. / ||
          substr(content, 1, 1) == "%") {
        fail(NR, "文档标记/指令/多文档不在白名单，请删去 ---/.../% 行、只保留单文档标准形态")
        next
      }
      # 上下文收尾：dedent 先关块再分发
      if (ctx == "entry_origin" && indent < 6) {
        if (close_block()) next
        ctx = "ingress"
      }
      if ((ctx == "warp" || ctx == "origin_top") && indent == 0) {
        if (close_block()) next
        ctx = "top"
      }
      if (ctx == "ingress" && indent == 0 &&
          substr(content, 1, 1) == "-") {
        fail(NR, "ingress 条目无缩进不在白名单，请改成 2 空格缩进 `  - hostname: <域名>`、字段 4 空格")
        next
      }
      if (ctx == "ingress" && indent == 0) {
        if (close_ingress()) next
        ctx = "top"
      }
      if (ctx == "top") {
        if (indent != 0) {
          fail(NR, "顶层缩进不在白名单/多行标量，顶层键须列 0 一行一个，请把该行改成列 0 标准键或删去续行")
          next
        }
        if (parse_key(content)) next
        if (KEY != "tunnel" && KEY != "credentials-file" &&
            KEY != "ingress" && KEY != "originRequest" &&
            KEY != "warp-routing") {
          if (tolower(KEY) == "tunnel" ||
              tolower(KEY) == "credentials-file" ||
              tolower(KEY) == "ingress" ||
              tolower(KEY) == "originrequest" ||
              tolower(KEY) == "warp-routing")
            fail(NR, "顶层键 " KEY " 大小写不在白名单，请改成标准拼写 tunnel/credentials-file/ingress/originRequest/warp-routing")
          else
            fail(NR, "未知顶层键 " KEY " 不在白名单（只允许 tunnel/credentials-file/ingress/originRequest/warp-routing），请删去该键或改成标准键；保留该键时请手动改 ingress、不要用 tvm 自动改（cloudflared 本身可读该键）")
          next
        }
        if (KEY in top_seen) {
          fail(NR, "顶层键 " KEY " 重复，白名单只接受每键一行，请删去重复行")
          next
        }
        top_seen[KEY] = 1; top_count++
        if (KEY == "tunnel") {
          parse_scalar(REST, "tunnel", KEY)
        } else if (KEY == "credentials-file") {
          parse_scalar(REST, "credpath", KEY)
        } else if (KEY == "ingress") {
          if (parse_block(REST, KEY)) next
          ctx = "ingress"; ingress_line = NR
          ingress_entries = 0; catchall_seen = 0
          last_catchall = 0; last_ingress_line = NR
          entry_active = 0
          split("", seen_hostpath)
        } else if (KEY == "originRequest") {
          if (parse_block(REST, KEY)) next
          ctx = "origin_top"; block_line = NR; block_children = 0
          split("", origin_seen)
        } else if (KEY == "warp-routing") {
          if (parse_block(REST, KEY)) next
          ctx = "warp"; block_line = NR; block_children = 0
          warp_enabled_seen = 0
        }
        next
      }
      if (ctx == "warp") {
        if (indent != 2) {
          fail(NR, "warp-routing 子键缩进不在白名单，请改成 2 空格缩进 `  enabled: true/false`")
          next
        }
        if (parse_key(content)) next
        if (KEY != "enabled") {
          fail(NR, "warp-routing 未知子键 " KEY " 不在白名单，只允许 enabled，请删去或改成 `  enabled: true/false`")
          next
        }
        if (warp_enabled_seen) {
          fail(NR, "warp-routing enabled 重复，白名单只接受一行，请删去重复行")
          next
        }
        if (parse_scalar(REST, "bool", KEY)) next
        warp_enabled_seen = 1; block_children++
        next
      }
      if (ctx == "origin_top") {
        if (indent != 2) {
          fail(NR, "originRequest 子键缩进不在白名单，请改成 2 空格缩进一行一子键（如 `  connectTimeout: 30s`）")
          next
        }
        origin_child(indent)
        next
      }
      if (ctx == "entry_origin") {
        if (indent != 6) {
          fail(NR, "条目 originRequest 子键缩进不在白名单，请改成 6 空格缩进一行一子键（如 `      connectTimeout: 30s`）")
          next
        }
        origin_child(indent)
        next
      }
      # ctx == ingress
      if (indent == 2) {
        if (content !~ /^- [^ ]/) {
          fail(NR, "ingress 条目形态不在白名单，请改成 `  - hostname: <域名>` 起项（dash 后恰一个空格），末项 `  - service: http_status:404`")
          next
        }
        if (catchall_seen) {
          fail(NR, "catch-all 后还有条目，白名单要求 catch-all 为末项，请把 `  - service: http_status:404` 移到 ingress 末尾")
          next
        }
        if (close_entry()) next
        content = substr(content, 3)
        if (parse_key(content)) next
        entry_active = 1; entry_line = NR
        ingress_entries++; last_ingress_line = NR
        last_catchall = 0
        e_host_raw = ""; e_host_dec = ""
        e_svc_raw = ""; e_svc_dec = ""
        e_path_raw = ""; e_path_dec = ""
        e_origin_out = ""
        split("", field_seen)
        if (KEY == "hostname") {
          entry_kind = "named"; field_seen[KEY] = 1
          if (parse_scalar(REST, "hostname", KEY)) next
          e_host_raw = RAW; e_host_dec = DEC
        } else if (KEY == "service") {
          if (parse_scalar(REST, "service", KEY)) next
          if (DEC != "http_status:404") {
            fail(NR, "无 hostname 条目不在白名单（只允许末项 catch-all），请给该条目加 hostname 起项，或把末项改成 `  - service: http_status:404`")
            next
          }
          entry_kind = "catchall"; field_seen[KEY] = 1
          e_svc_raw = RAW; e_svc_dec = DEC
          catchall_seen = 1; last_catchall = 1
        } else {
          fail(NR, "ingress 条目首字段 " KEY " 不在白名单，条目须以 hostname 起项（末项以 service: http_status:404 起项），请改成 `  - hostname: <域名>`")
        }
        next
      }
      if (indent == 4) {
        if (!entry_active) {
          fail(NR, "ingress 字段无所属条目，白名单要求先 `  - hostname: <域名>` 起项、字段 4 空格缩进，请补条目起行")
          next
        }
        if (entry_kind == "catchall") {
          fail(NR, "catch-all 条目不许有额外字段且须为末项，请删去该字段行、只保留 `  - service: http_status:404`")
          next
        }
        if (parse_key(content)) next
        last_ingress_line = NR
        if (KEY == "hostname") {
          fail(NR, "hostname 只能在条目首行，白名单要求 `  - hostname: <域名>` 起项，请把 hostname 移到条目首行或删去重复行")
          next
        }
        if (KEY != "service" && KEY != "path" &&
            KEY != "originRequest") {
          fail(NR, "ingress 条目未知字段 " KEY " 不在白名单，只允许 hostname/service/path/originRequest，请删去或改成标准字段")
          next
        }
        if (KEY in field_seen) {
          fail(NR, "ingress 条目字段 " KEY " 重复，白名单只接受每字段一行，请删去重复行")
          next
        }
        field_seen[KEY] = 1
        if (KEY == "service") {
          if (parse_scalar(REST, "service", KEY)) next
          e_svc_raw = RAW; e_svc_dec = DEC
        } else if (KEY == "path") {
          if (parse_scalar(REST, "path", KEY)) next
          e_path_raw = RAW; e_path_dec = DEC
        } else {
          if (parse_block(REST, KEY)) next
          ctx = "entry_origin"; block_line = NR; block_children = 0
          split("", origin_seen)
        }
        next
      }
      fail(NR, "ingress 缩进不在白名单，请改成条目 2 空格 `  - hostname: <域名>`、字段 4 空格、originRequest 子键 6 空格")
    }
    END {
      if (problem == "") {
        if (ctx == "entry_origin") {
          if (!close_block()) ctx = "ingress"
        }
        if (problem == "" && ctx == "ingress") close_ingress()
        if (problem == "" &&
            (ctx == "warp" || ctx == "origin_top")) close_block()
        if (problem == "" && top_count == 0)
          fail(1, "配置为空/只有注释，白名单要求标准形态（如 tunnel/credentials-file/ingress 逐行），请用 tvm tunnel create 生成或手工写成标准形态")
      }
      if (problem != "") {
        if (mode == "problem") print problem
        exit 1
      }
      if (mode == "entries")
        for (ei = 1; ei <= entries_n; ei++) print entries_out[ei]
      exit 0
    }
  ' "$conf"
}

# 白名单问题（首个）：有问题打印「第 N 行：…」
# 返回 0，白名单内/文件不存在返回 1（缺失由
# 调用方按既有口径处理）。
_tsm_tunnel_whitelist_problem() { # $1=配置文件
  local out
  out=$(_tsm_tunnel_whitelist_scan problem "$1" 2>/dev/null) ||
    true
  [[ -n $out ]] || return 1
  printf '%s\n' "$out"
  return 0
}

# 白名单条目 TSV：白名单内打印条目返回 0，
# 白名单外不打印返回 1。
_tsm_tunnel_whitelist_entries() { # $1=配置文件
  _tsm_tunnel_whitelist_scan entries "$1" 2>/dev/null
}

# ingress 段感知扫描（第四十八轮 M-B′）：只认
# 真实 ingress 段条目——顶层 ingress 键（块式/
# 同行 flow/统一缩进/锚点标签键/显式键）或 flow
# 根的 ingress 段，其序列条目直属字段
# hostname/service/path。他段嵌套、他键 flow/
# block scalar/引号字符串内的 hostname/service
# 是惰性文本，不得解析为路由（此前段盲解析会
# 把惰性条目提升为真路由：no_public 误判、
# 判重误挡、改写时写进 ingress 段成真公开
# 路由）。条目内 originRequest 等嵌套字段更深
# 缩进/flow 嵌套同样不提升。分类器
# （tsm_tunnel_yaml_unparsable）与 hostname
# 计数经 body 模式取同一段集，同口径不误报
# 惰性形态、也不漏检真条目形态。块式跨行
# flow 条目不解析且经 body 标记进分类器无
# 法判定集（第五十轮 M-2：item_skip_depth
# 跳过段此前不打标记，四门假干净、add 静默
# 丢条目；条目字段 flow 值跨行含
# originRequest 跨行同口径），fail-closed
# 不假干净。条目形态整类
# （第四十九轮 M-B）：别名/锚点/标签/标量/
# 嵌套序列条目、段键大小写变体与重复段键在
# 块式/flow/flow 根三处一律经 body 标记进分
# 类器无法判定集，no_public/危险门/
# unsupported 同口径拒绝，add 不静默丢条目。
# flow 平标量中途撇号（don't）不进引号状态：
# 引号只在标量起始位置打开，他段撇号不误拒。
# 第五十一轮 M-2′：字段 flow 值锚点+标签双
# 属性（两序）与 verbatim 标签 !<...>（含逗
# 号 URI）循环剥离后判深度，残余前缀后含
# {/[（粘连/未知标签形）一律 fail-closed 标
# 记，bastionMode/proxyType 跨行检出；顶层
# originRequest（注释称与条目内均可写）子
# 树同进 origin 扫描，模式键四门同口径。
# 第五十二轮 M：originRequest 间接形态
# （值别名/锚点+别名、子树 <<: 合并键）
# 经 body 标记进分类器无法判定集，块/
# flow/flow 根/顶层/条目五处同口径；
# proxyType 值空/前缀单独跨行/别名按模式
# 存在检出（见 proxy 检测），四门同拒绝。
# 第五十三轮：flow 条目显式键（? 后空白
# 可选）剥前缀后分类，值含 ? 不误剥；
# origin 子树显式键分行/转义引号键整段
# 无法判定；非法锚点名（go-yaml 只许
# [A-Za-z0-9_-]）origin 相关形态与 flow
# 闭合尾随垃圾打标记，四门同口径。
# 第五十四轮 M-1′：合并键显式键粘连
# ?<<:（? 后空白可选）在 origin flow 子
# 树/flow 根同认，值内 ?<< 字面不误伤。
# $1=routes|orphans|body|origin $2=配置文件
_tsm_tunnel_ingress_scan() {
  local mode=$1 conf=$2
  [[ -f $conf ]] || return 1
  awk -v mode="$mode" '
function trim(v) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); return v }
function is_null(v) {
  v = trim(v)
  return (v == "null" || v == "Null" || v == "NULL" || v == "~")
}
function clean_value(v,   q) {
  v = trim(v)
  if (v ~ /^"/) {
    # double-quoted: take up to closing quote (escapes kept raw;
    # classifier flags escape forms separately)
    if (match(v, /^"([^"\\]|\\.)*"/)) return substr(v, 2, RLENGTH - 2)
    return v
  }
  if (v ~ /^\x27/) {
    if (match(v, /^\x27[^\x27]*\x27/)) return substr(v, 2, RLENGTH - 2)
    return v
  }
  sub(/[[:space:]]#.*$/, "", v)
  return trim(v)
}
# 引号感知逐行注释剥离（第五十五轮 M-1′′/
# M-2′′）：跨行 flow 缓冲先剥注释再跑合并/
# 显式分行/转义键三检测，token 间注释
# （?/修饰/键/<< 与冒号之间）不再遮断正则，
# 注释后整段也不再被多行 sub 删掉。引号只
# 在标量起始位置打开（锚点/标签前缀后同），
# 引号内 " # "、平标量 URL fragment（/#）、
# 平标量撇号不剥；注释起始须在行首或
# 空白/flow 指示符/闭引号之后，x#c、b:#c
# 平标量字面保留。注释内容（引号/括号/冒号
# 字样）整行删除、换行保留，分行形态仍可判。
function strip_comments(s,   out, i, c, nxt, prev, prev_sig, in_s, in_d, esc, scalar_start, prefix, prefix_angle, depth) {
  out = ""; in_s = 0; in_d = 0; esc = 0; depth = 0
  scalar_start = 1; prefix = 0; prefix_angle = 0
  prev = ""; prev_sig = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    nxt = substr(s, i + 1, 1)
    if (in_d) {
      out = out c
      if (esc) esc = 0
      else if (c == "\\") esc = 1
      else if (c == "\"") { in_d = 0; scalar_start = 0 }
      prev = c
      if (c != " " && c != "\t" && c != "\n" && c != "\r")
        prev_sig = c
      continue
    }
    if (in_s) {
      out = out c
      if (c == "\x27") {
        if (nxt == "\x27") {
          out = out "\x27"; i++; prev = "\x27"; prev_sig = "\x27"
        } else { in_s = 0; scalar_start = 0; prev = c; prev_sig = c }
      } else { prev = c; if (c != " " && c != "\t" && c != "\n") prev_sig = c }
      continue
    }
    if (c == "#" &&
        (i == 1 || prev ~ /[ \t\r\n{}\[\],?"\x27]/)) {
      while (i <= length(s) && substr(s, i, 1) != "\n") i++
      if (i <= length(s)) {
        out = out "\n"; prev = "\n"
      }
      prefix = 0
      continue
    }
    out = out c
    if (prefix) {
      if (prefix_angle) {
        if (c == ">") prefix_angle = 0
        prev = c; prev_sig = c
        continue
      }
      if (c == " " || c == "\t" || c == "\n") {
        prefix = 0; scalar_start = 1
        prev = c
        continue
      }
      if (c != "{" && c != "[" && c != "," &&
          c != "}" && c != "]") {
        prev = c; prev_sig = c
        continue
      }
      prefix = 0; scalar_start = 1
    }
    if ((c == "\"" || c == "\x27") && scalar_start) {
      if (c == "\"") in_d = 1; else in_s = 1
      scalar_start = 0
    } else if ((c == "&" || c == "!") && scalar_start) {
      prefix = 1; scalar_start = 0
      prefix_angle = (c == "!" && nxt == "<")
    } else if (c == "{" || c == "[") {
      if (scalar_start || depth > 0) {
        depth++; scalar_start = 1
      } else scalar_start = 0
    } else if (c == "}" || c == "]") {
      if (depth > 0) depth--
      scalar_start = 0
    } else if (c == ",") {
      scalar_start = (depth > 0)
    } else if (c == ":") {
      if (nxt == "" || nxt == " " || nxt == "\t" ||
          nxt == "\n" || nxt == "\r" ||
          (depth > 0 && (nxt == "," || nxt == "}" || nxt == "]")) ||
          prev_sig == "\"" || prev_sig == "\x27" ||
          prev_sig == "}" || prev_sig == "]")
        scalar_start = 1
      else scalar_start = 0
    } else if (c == "?" || c == "-") {
      if (scalar_start &&
          (nxt == "" || nxt == " " || nxt == "\t" ||
           nxt == "\n" || nxt == "\r" ||
           (depth > 0 && c == "?")))
        scalar_start = 1
      else scalar_start = 0
    } else if (c != " " && c != "\t" && c != "\n" && c != "\r")
      scalar_start = 0
    prev = c
    if (c != " " && c != "\t" && c != "\n" && c != "\r")
      prev_sig = c
  }
  return out
}
# split by top-level commas (quote/nesting aware); arr 1..n
function split_top(s, arr,   i, c, nxt, depth, in_s, in_d, esc, seg, n, scalar_start, prefix, prefix_angle, prev_sig) {
  s = strip_comments(s)
  n = 0; seg = ""; depth = 0; in_s = 0; in_d = 0; esc = 0
  scalar_start = 1; prefix = 0; prefix_angle = 0
  prev_sig = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    nxt = substr(s, i + 1, 1)
    if (in_d) {
      seg = seg c
      if (esc) esc = 0
      else if (c == "\\") esc = 1
      else if (c == "\"") { in_d = 0; scalar_start = 0 }
      if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (in_s) {
      seg = seg c
      if (c == "\x27") {
        if (nxt == "\x27") { seg = seg nxt; i++; prev_sig = c }
        else { in_s = 0; scalar_start = 0; prev_sig = c }
      } else if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (prefix && !prefix_angle &&
        (c == "{" || c == "[" || c == "," ||
         c == "}" || c == "]")) {
      prefix = 0; scalar_start = 1
    } else if (prefix) {
      seg = seg c
      if (prefix_angle) {
        if (c == ">") prefix_angle = 0
        prev_sig = c
      } else if (c == " " || c == "\t" || c == "\n") {
        prefix = 0; scalar_start = 1
      } else prev_sig = c
      continue
    }
    if ((c == "\"" || c == "\x27") && scalar_start) {
      if (c == "\"") in_d = 1; else in_s = 1
      scalar_start = 0; seg = seg c; prev_sig = c; continue
    }
    if ((c == "&" || c == "!") && scalar_start) {
      prefix = 1; scalar_start = 0
      prefix_angle = (c == "!" && nxt == "<"); seg = seg c; prev_sig = c
      continue
    }
    if (c == "{" || c == "[") { depth++; scalar_start = 1 }
    else if (c == "}" || c == "]") { depth--; scalar_start = 0 }
    else if (c == ",") scalar_start = 1
    else if (c == ":") {
      if (nxt == "" || nxt == " " || nxt == "\t" ||
          nxt == "\n" || nxt == "," || nxt == "}" ||
          nxt == "]" || prev_sig == "\"" ||
          prev_sig == "\x27" || prev_sig == "}" ||
          prev_sig == "]")
        scalar_start = 1
      else scalar_start = 0
    } else if (c == "?" || c == "-") {
      if (scalar_start &&
          (nxt == "" || nxt == " " || nxt == "\t" ||
           nxt == "\n" || c == "?"))
        scalar_start = 1
      else scalar_start = 0
    } else if (c != " " && c != "\t" && c != "\n")
      scalar_start = 0
    if (c == "," && depth == 0) {
      arr[++n] = seg; seg = ""; prev_sig = c; continue
    }
    seg = seg c
    if (c != " " && c != "\t" && c != "\n") prev_sig = c
  }
  arr[++n] = seg
  return n
}
# net bracket depth (quote aware); sets B_QUOTE if quote unclosed
function balance(s,   i, c, nxt, depth, in_s, in_d, esc, scalar_start, prefix, prefix_angle, prev_sig) {
  # 注释先引号感知剥离（第五十五轮）：多行
  # 缓冲首个注释不再截断整段深度判定，注释
  # 内括号/引号不计数；单行同口径。
  s = strip_comments(s)
  depth = 0; in_s = 0; in_d = 0; esc = 0; scalar_start = 1
  prefix = 0; prefix_angle = 0; prev_sig = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    nxt = substr(s, i + 1, 1)
    if (in_d) {
      if (esc) esc = 0
      else if (c == "\\") esc = 1
      else if (c == "\"") { in_d = 0; scalar_start = 0 }
      if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (in_s) {
      if (c == "\x27") {
        if (nxt == "\x27") { i++; prev_sig = c }
        else { in_s = 0; scalar_start = 0; prev_sig = c }
      } else if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (prefix) {
      if (prefix_angle) {
        if (c == ">") prefix_angle = 0
        prev_sig = c
        continue
      }
      if (c == " " || c == "\t" || c == "\n") {
        prefix = 0; scalar_start = 1
        continue
      }
      if (c != "{" && c != "[" && c != "," &&
          c != "}" && c != "]") {
        prev_sig = c
        continue
      }
      prefix = 0; scalar_start = 1
    }
    if ((c == "\"" || c == "\x27") && scalar_start) {
      if (c == "\"") in_d = 1; else in_s = 1
      scalar_start = 0
    } else if ((c == "&" || c == "!") && scalar_start) {
      prefix = 1; scalar_start = 0
      prefix_angle = (c == "!" && nxt == "<")
    } else if (c == "{" || c == "[") {
      if (scalar_start || depth > 0) {
        depth++; scalar_start = 1
      } else scalar_start = 0
    } else if (c == "}" || c == "]") {
      if (depth > 0) depth--
      scalar_start = 0
    } else if (c == ",") {
      scalar_start = (depth > 0)
    } else if (c == ":") {
      if (nxt == "" || nxt == " " || nxt == "\t" ||
          nxt == "\n" || nxt == "\r" ||
          (depth > 0 && (nxt == "," || nxt == "}" || nxt == "]")) ||
          prev_sig == "\"" || prev_sig == "\x27" ||
          prev_sig == "}" || prev_sig == "]")
        scalar_start = 1
      else scalar_start = 0
    } else if (c == "?" || c == "-") {
      if (scalar_start &&
          (nxt == "" || nxt == " " || nxt == "\t" ||
           nxt == "\n" || nxt == "\r" ||
           (depth > 0 && c == "?")))
        scalar_start = 1
      else scalar_start = 0
    } else if (c != " " && c != "\t" && c != "\n" && c != "\r")
      scalar_start = 0
    if (c != " " && c != "\t" && c != "\n" && c != "\r")
      prev_sig = c
  }
  B_QUOTE = (in_s || in_d)
  return depth
}
# 无法判定标记（第四十九轮 M-B）：body 模式
# 输出标记行，分类器/unsupported 同口径消费；
# routes/orphans 不输出，解析结果不捏造。
function mark(reason) {
  if (mode == "body") print "__tvm_unparsable__: " reason
}
# 条目形态分类：别名/锚点/标签/嵌套序列/标
# 量条目返回形态名，映射条目（flow {..} 或
# 块式 key:）返回空。锚点/标签后接映射同样
# 是条目形态（展开语义解析器不采信）。
function entry_form(s,   t) {
  t = trim(s)
  if (t == "") return ""
  if (t ~ /^\*/) return "entry-alias"
  if (t ~ /^&[A-Za-z0-9_-]+([[:space:]]|$)/) return "entry-anchor"
  if (t ~ /^![^[:space:]]*([[:space:]]|$)/) return "entry-tag"
  if (t ~ /^\[/) return "entry-nested-seq"
  if (t ~ /^-([[:space:]]|$)/) return "entry-nested-seq"
  if (t ~ /^\{/) return ""
  if (key_of(t)) {
    if (K_PREFIX) return "entry-anchor-tag-key"
    return ""
  }
  return "entry-scalar"
}
# 条目字段 flow 值未闭合深度：值以 {/[ 起头
# （锚点/标签前缀后）才算 flow，service URL
# 路径里的括号不误判；非 flow 返回 0。
# 第五十一轮 M-2′：前缀循环剥离——锚点+标签
# 双属性两序、verbatim 标签 !<...>（URI 含
# 逗号旧正则在逗号处断裂）同认；剥后仍以
# &/! 起头且含 {/[（粘连前缀/未知标签形）
# 一律 fail-closed：返回 balance 深度供跳过
# 续行，闭合形返回 -1 只标记不跳过。双前缀
# 后引号/平标量含 { 不误判（剥后不以 &/! 起）。
function flow_value_depth(v,   t, d) {
  t = trim(v)
  while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t)) {}
  if (t ~ /^[{[]/) return balance(t)
  if (t ~ /^[&!]/ && t ~ /[{[]/) {
    d = balance(t)
    return (d > 0 ? d : -1)
  }
  B_QUOTE = 0
  return 0
}
# 值是否仅由锚点/标签前缀组成（双属性/verbatim
# 同认，第五十一轮 M-2′）：真值在续行块映射
# 时 origin 子树缩进据此开启。
function prefix_alone(s,   t) {
  t = trim(s)
  while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t)) {}
  return (t ~ /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)$/)
}
function strip_value_prefixes(t) {
  t = trim(t)
  while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t)) {}
  return t
}
# 非法锚点名（第五十三轮 L-2）：go-yaml
# 锚点名只许 [A-Za-z0-9_-]，含 ./\*/非
# ASCII 的 &token 在键/值前缀位置整文件
# 本不可解析，origin 相关形态打标记不假
# 干净。合法锚点/标签/显式键前缀先剥，
# 剥后仍以 & 起头且非合法名+终止符
# （空白/,/}/]/行尾）即非法；&x{ 粘连
# 同计。引号值不进此判定（调用方先行）。
function bad_anchor_prefix(t,   u) {
  u = trim(t)
  while (sub(/^(\?[[:space:]]*|!<[^>]*>[[:space:]]+|![^[:space:],{}\[\]]*[[:space:]]+|&[A-Za-z0-9_-]+[[:space:]]+)/, "", u)) {}
  if (u !~ /^&/) return 0
  return (u !~ /^&[A-Za-z0-9_-]+([[:space:],}\]]|$)/)
}
# flow 内转义引号键（第五十三轮 M-2）：
# "proxy\u0054ype": 等键含反斜杠转义，
# 展开后可能是模式键，行式检测认不出，
# 整段无法判定。键前显式/锚点/标签修饰
# 同认；普通引号值（冒号不在闭引号后）
# 不命中。
function flow_escaped_key(s) {
  # 第五十五轮 M-2′′：?/修饰/键与冒号之间
  # 注释先剥（引号内 # 不剥），转义键注释形
  # 与无注释形同判。
  s = strip_comments(s)
  return (s ~ /(^|[{,])[[:space:]]*((\?|&[^[:space:],}]+|!<[^>]*>|![^[:space:],}]+)[[:space:]]*)*"[^"]*\\[^"]*"[[:space:]]*:/)
}
# flow 内显式键分行（第五十三轮 M-2）：
# ? proxyType 换行 : socks，冒号不在键
# 同段，模式检测跨行认不出，整段无法
# 判定；同行 ? proxyType: socks 由模式
# 检测承接不在此列。第五十四轮 M-2′：
# ? 与键之间锚点/标签修饰任意组合顺序
# （? &b / ? !tag / ? &b !tag / ? !tag
# &b，verbatim 标签同）与键后注释同认，
# 修饰循环与 flow_escaped_key 同口径；
# 无 ? 的分行键（{"proxyType" 换行 : /
# {proxyType 换行 : / {&b proxyType 换
# 行 :，YAML 本不可解析）顺手同挡。同行
# 冒号的正常键值（显式/锚点键同行、跨
# 行 flow 冒号同行值续行）不命中。
function flow_explicit_split(s) {
  # 第五十五轮 M-2′′：?/修饰与键之间、键与
  # 冒号之间注释先剥，{? # c 换行 proxyType
  # 换行 : socks} 与无注释分行形同判。
  s = strip_comments(s)
  return (s ~ /(^|[{,])[[:space:]]*(\?[[:space:]]*|(&[^[:space:],}]+|!<[^>]*>|![^[:space:],}]+)[[:space:]]+)*["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*(#[^\n]*)?(\n[[:space:]]*:|$)/)
}
# 去掉标量起始位置的引号串（引号内 <<: 是
# 字面文本不算合并键）；平标量撇号不进状态。
function strip_quoted(s,   out, i, c, nxt, in_s, in_d, esc, scalar_start, prefix, prefix_angle, depth, prev_sig) {
  out = ""; in_s = 0; in_d = 0; esc = 0; scalar_start = 1
  prefix = 0; prefix_angle = 0; depth = 0; prev_sig = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    nxt = substr(s, i + 1, 1)
    if (in_d) {
      if (esc) esc = 0
      else if (c == "\\") esc = 1
      else if (c == "\"") { in_d = 0; scalar_start = 0 }
      if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (in_s) {
      if (c == "\x27") {
        if (nxt == "\x27") { i++; prev_sig = c }
        else { in_s = 0; scalar_start = 0; prev_sig = c }
      } else if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if ((c == "\"" || c == "\x27") && scalar_start) {
      if (c == "\"") in_d = 1; else in_s = 1
      scalar_start = 0
      out = out "\"\""
      prev_sig = c
      continue
    }
    out = out c
    if (prefix && prefix_angle) {
      if (c == ">") prefix_angle = 0
    } else if (prefix &&
        c != " " && c != "\t" && c != "\n" &&
        c != "{" && c != "[" && c != "," &&
        c != "}" && c != "]") {
      # 前缀 token 内部
    } else if (prefix) {
      prefix = 0; scalar_start = 1
      if (c == "{" || c == "[") {
        depth++; scalar_start = 1
      } else if (c == "}" || c == "]") {
        if (depth > 0) depth--
        scalar_start = 0
      } else if (c == ",") {
        scalar_start = (depth > 0)
      }
    } else if ((c == "&" || c == "!") && scalar_start) {
      prefix = 1; scalar_start = 0
      prefix_angle = (c == "!" && nxt == "<")
    } else if (c == "{" || c == "[") {
      if (scalar_start || depth > 0) {
        depth++; scalar_start = 1
      } else scalar_start = 0
    } else if (c == "}" || c == "]") {
      if (depth > 0) depth--
      scalar_start = 0
    } else if (c == ",") {
      scalar_start = (depth > 0)
    } else if (c == ":") {
      if (nxt == "" || nxt == " " || nxt == "\t" ||
          nxt == "\n" || nxt == "\r" ||
          (depth > 0 && (nxt == "," || nxt == "}" || nxt == "]")) ||
          prev_sig == "\"" || prev_sig == "\x27" ||
          prev_sig == "}" || prev_sig == "]")
        scalar_start = 1
      else scalar_start = 0
    } else if (c == "?" || c == "-") {
      if (scalar_start &&
          (nxt == "" || nxt == " " || nxt == "\t" ||
           nxt == "\n" || nxt == "\r" ||
           (depth > 0 && c == "?")))
        scalar_start = 1
      else scalar_start = 0
    } else if (c != " " && c != "\t" && c != "\n" && c != "\r")
      scalar_start = 0
    if (c != " " && c != "\t" && c != "\n" && c != "\r")
      prev_sig = c
  }
  return out
}
# flow 文本任意嵌套层含 <<: 合并键（键前
# 锚点/标签/显式键修饰同认，引号/注释内
# 字面不算）。第五十四轮 M-1′：显式键 ?
# 与 << 粘连（?<<: / ?<< : / ?<< 分行冒
# 号、?&b <<:、&b ?<<:）同认——? 后空白
# 可选，锚点/标签后仍须空白分隔（&b<<
# 是锚点名粘连不冒充合并键）；strip_quoted
# 先剥引号值，hostname/service/note 值内
# ?<< 字面不误伤。
function has_merge_key(s,   t) {
  # 第五十五轮 M-1′′：旧 sub 注释剥离作用于
  # 多行缓冲会删首个注释后整段（{?<< # c
  # 换行 : *a} 假干净）；改引号感知逐行剥
  # 注释后再剥引号值，注释/引号内 << 字面
  # 仍不算合并键。
  t = strip_quoted(strip_comments(s))
  return (t ~ /(^|[{,[])[[:space:]]*(\?[[:space:]]*|(&[^[:space:],{}\[\]]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+)*<<[[:space:]]*:/)
}
# flow 值闭合后尾随垃圾（第五十二轮低危）：
# {..}garbage / {..} {..} / {..}, 粘连形态
# 面板自身不可解析或第二节点语义不可知；
# 尾随空格/注释合法。未闭合返回 0 另行标记。
function flow_trailing_garbage(v,   t, i, c, nxt, depth, in_s, in_d, esc, scalar_start, prefix, prefix_angle, prev_sig, rest) {
  # 第五十五轮同根：注释先剥，闭合后注释行
  # 之后的垃圾仍判尾随，注释内括号不计数，
  # 引号内 # 不截断。
  t = strip_value_prefixes(strip_comments(v))
  if (t !~ /^[{[]/) return 0
  depth = 0; in_s = 0; in_d = 0; esc = 0; scalar_start = 1
  prefix = 0; prefix_angle = 0; prev_sig = ""
  for (i = 1; i <= length(t); i++) {
    c = substr(t, i, 1)
    nxt = substr(t, i + 1, 1)
    if (in_d) {
      if (esc) esc = 0
      else if (c == "\\") esc = 1
      else if (c == "\"") { in_d = 0; scalar_start = 0 }
      if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (in_s) {
      if (c == "\x27") {
        if (nxt == "\x27") { i++; prev_sig = c }
        else { in_s = 0; scalar_start = 0; prev_sig = c }
      } else if (c != " " && c != "\t" && c != "\n") prev_sig = c
      continue
    }
    if (prefix) {
      if (prefix_angle) {
        if (c == ">") prefix_angle = 0
        prev_sig = c
        continue
      }
      if (c == " " || c == "\t" || c == "\n") {
        prefix = 0; scalar_start = 1
        continue
      }
      if (c != "{" && c != "[" && c != "," &&
          c != "}" && c != "]") {
        prev_sig = c
        continue
      }
      prefix = 0; scalar_start = 1
    }
    if ((c == "\"" || c == "\x27") && scalar_start) {
      if (c == "\"") in_d = 1; else in_s = 1
      scalar_start = 0; prev_sig = c; continue
    }
    if ((c == "&" || c == "!") && scalar_start) {
      prefix = 1; scalar_start = 0
      prefix_angle = (c == "!" && nxt == "<"); prev_sig = c; continue
    }
    if (c == "{" || c == "[") { depth++; scalar_start = 1 }
    else if (c == "}" || c == "]") {
      depth--; scalar_start = 0
      if (depth == 0) {
        rest = trim(substr(t, i + 1))
        return (rest != "" && rest !~ /^#/)
      }
    }
    else if (c == ",") scalar_start = 1
    else if (c == ":") {
      if (nxt == "" || nxt == " " || nxt == "\t" ||
          nxt == "\n" || nxt == "," || nxt == "}" ||
          nxt == "]" || prev_sig == "\"" ||
          prev_sig == "\x27" || prev_sig == "}" ||
          prev_sig == "]")
        scalar_start = 1
      else scalar_start = 0
    } else if (c == "?" || c == "-") {
      if (scalar_start &&
          (nxt == "" || nxt == " " || nxt == "\t" ||
           nxt == "\n" || c == "?"))
        scalar_start = 1
      else scalar_start = 0
    } else if (c != " " && c != "\t" && c != "\n")
      scalar_start = 0
    if (c != " " && c != "\t" && c != "\n") prev_sig = c
  }
  return 0
}
# 值是同段闭合的 flow 节点（第五十六轮低
# 危）：闭合+注释后缩进 garbage 是非法尾
# 随，调用方据此设尾随判定状态；未闭合/
# 尾随垃圾/平标量不算。
function flow_closed_value(v,   u) {
  u = strip_value_prefixes(strip_comments(v))
  if (u !~ /^[{[]/) return 0
  if (balance(u) != 0 || B_QUOTE) return 0
  return !flow_trailing_garbage(u)
}
# originRequest 值间接形态（第五十二轮 M）：
# 别名/锚点+别名/标签+别名（展开目标在
# 别处，模式键不可知）与 flow 子树合并键
# 一律无法判定；锚点定义可见子树、引号
# 字面、空值/前缀单独（子树续行另查）不算。
function origin_value_indirect(v,   u) {
  u = strip_value_prefixes(v)
  if (u ~ /^["\x27]/) return 0
  # 非法锚点名（第五十三轮 L-2）：&b.x *a、
  # &b.x 单独占值后接可见子树同计
  if (bad_anchor_prefix(v)) return 1
  if (u ~ /^\*/) return 1
  if (u ~ /^[&!][^[:space:]]*\*/) return 1
  # 前缀粘连 flow（&x{..}/!tag{..}，低危）
  if (u ~ /^[&!]/ && u ~ /[{[]/) return 1
  if (u ~ /^[{[]/ &&
      (has_merge_key(u) || flow_trailing_garbage(u) ||
       flow_escaped_key(u) || flow_explicit_split(u)))
    return 1
  return 0
}
# originRequest 键冒号粘连 flow（低危）：
# originRequest:{..} 块式下冒号无空格后
# 接 flow 不是映射键形态，打标记不假干净。
function origin_key_glued(content) {
  return (tolower(trim(content)) ~ /^(&[^[:space:]]+[[:space:]]+|!<[^>]*>[[:space:]]+|![^[:space:]]+[[:space:]]+)*["\x27]?originrequest["\x27]?:[{[]/)
}
# block scalar 头识别（第五十九/六十轮）：
# 三份 bk_parse 同文法同上下文状态机——
# 裸头父列取 prev-key 且同列合法（ind>=
# prev 武装，内容自动缩进>父列/显式数字
# 定列，真兄弟键仍可见）；其余头形（键头
# 各键形/seqkey/dash 头/双 dash/冒号头）
# 武装加上下文守卫：非空标量/flow 闭合/
# 引号/序列非空项/裸标量节点之后更深缩
# 进头形不武装，dedent 到非祖先中间列
# 头形同不武装（祖先帧栈，第六十轮
# M-1），内容保持可见 fail-closed
# （整文件剥离另打 block-context 标记进
# 分类器）；兄弟同列键头、空值键下嵌套、
# 序列兄弟 dash 头、plain/引号多行续行后
# 兄弟头、flow 闭合后兄弟头不误杀。伪空
# 值键（非空标量续行位置的空值键形，A15）
# 不置 prev，同列裸头不武装。双锚点/双标
# 签属性（&a &b 独占/前缀/值）非法，prev
# 收紧且上下文毒化后续头形不武装。头为
# |/> + chomping/显式缩进数字（两序），
# 锚点/标签（含 verbatim）各至多一枚，
# 调用方先剥行尾注释；假头不认。父缩进
# =键列（序列项键列含 dash 前缀，-头取
# 末 dash 列，裸头取 prev-key 列）。
function bk_trim(v) { gsub(/^[ \r\n]+|[ \r\n]+$/, "", v); return v }
function bk_strip_prefixes(t,   seen_a, seen_t, tok) {
  while (match(t, /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^ \t{}\[\],]*)[ ]+/)) {
    tok = substr(t, 1, 1)
    if (tok == "&") { if (seen_a) BK_DUPPROP = 1; seen_a = 1 }
    else { if (seen_t) BK_DUPPROP = 1; seen_t = 1 }
    t = substr(t, RLENGTH + 1)
  }
  return t
}
function bk_prefix_alone(t,   u, seen_a, seen_t, tok) {
  u = bk_trim(t)
  if (u == "") return 0
  while (u != "") {
    if (!match(u, /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^ \t{}\[\],]*)([ ]+|$)/))
      return 0
    tok = substr(u, 1, 1)
    if (tok == "&") {
      if (seen_a) { BK_DUPPROP = 1; return 0 }
      seen_a = 1
    } else {
      if (seen_t) { BK_DUPPROP = 1; return 0 }
      seen_t = 1
    }
    u = substr(u, RLENGTH + 1)
  }
  return 1
}
function bk_head_digit(t,   u) {
  u = bk_trim(bk_strip_prefixes(bk_trim(t)))
  if (u !~ /^[>|]([+-][1-9]?|[1-9][+-]?)?$/) return -1
  if (substr(u, 2, 1) ~ /[1-9]/) return substr(u, 2, 1) + 0
  if (substr(u, 3, 1) ~ /[1-9]/) return substr(u, 3, 1) + 0
  return 0
}
# 上下文守卫（第六十轮 M-1）：BK_STACK 为
# 祖先帧栈（kind,col,open 以 ; 连接；kind
# 1=键 2=序列 dash 4=裸节点，seqkey 占
# dash+键两帧，嵌套 dash 逐帧），合法位置
# 只有三类：与某祖先帧同类同列的兄弟/
# dedent、空值帧（open）的子节点（列更深，
# 序列子节点可与父键同列 indentless）、
# 裸标量同列续行。非空节点后 dedent 到非
# 祖先中间列、或与祖先列同列但形态不合
# （dash 列键头/键列 dash 头）一律续行位
# 置：头形不武装、伪空值不置 prev、节点不
# 替换栈，整文件剥离打 block-context 标记。
# 更深于叶节点的行同为续行位置（plain 续
# 行/伪空值/伪节点）不替换栈。form 1=键
# 2=seqkey 3=dash 4=裸头 5=冒号头 6=裸
# 标量行；a=行首列（dash/键/显式键列）。
function bk_stack_n(   frames) {
  if (BK_STACK == "") return 0
  return split(BK_STACK, frames, ";")
}
function bk_stack_deepest(field,   n, frames, f) {
  if (BK_STACK == "") return -1
  n = split(BK_STACK, frames, ";")
  split(frames[n], f, ",")
  return f[field] + 0
}
function bk_stack_match(form, a,   n, i, frames, f, idx) {
  idx = -1
  if (BK_STACK == "") return -1
  n = split(BK_STACK, frames, ";")
  for (i = 1; i <= n; i++) {
    split(frames[i], f, ",")
    if (f[2] + 0 != a) continue
    if (form == 1 && f[1] == 1) idx = i
    else if ((form == 2 || form == 3) && f[1] == 2) idx = i
    else if (form == 5 && (f[1] == 1 || f[1] == 2)) idx = i
    else if (form == 6 && f[1] == 4) idx = i
  }
  return idx
}
function bk_stack_child(form, a,   kind, col) {
  kind = bk_stack_deepest(1); col = bk_stack_deepest(2)
  if (kind < 0 || !bk_stack_deepest(3)) return 0
  if (form == 2 || form == 3)
    return (a > col || (kind == 1 && a == col))
  return (a > col)
}
function bk_ctx_blocks(form, a, k) {
  if (form == 4 || BK_STACK == "") return 0
  if (bk_stack_match(form, a) >= 0) return 0
  if (bk_stack_child(form, a)) return 0
  return 1
}
function bk_stack_push(kind, col, open) {
  BK_STACK = BK_STACK (BK_STACK == "" ? "" : ";") \
    kind "," col "," open
}
function bk_stack_truncate(idx,   n, i, frames, out) {
  out = ""
  if (idx > 1) {
    n = split(BK_STACK, frames, ";")
    for (i = 1; i < idx && i <= n; i++)
      out = out (out == "" ? "" : ";") frames[i]
  }
  BK_STACK = out
}
function bk_push_frames(open,   n, i, chain) {
  if (BK_FORM == 2) {
    n = split(BK_DASH_CHAIN, chain, ",")
    for (i = 1; i <= n; i++) bk_stack_push(2, chain[i] + 0, 0)
    bk_stack_push(1, (BK_EXPLICIT_COL >= 0 ?
      BK_EXPLICIT_COL : BK_NODE_COL), open)
  } else if (BK_FORM == 3) {
    n = split(BK_DASH_CHAIN, chain, ",")
    for (i = 1; i <= n; i++)
      bk_stack_push(2, chain[i] + 0,
        (open && i == n && BK_KEYCOL == chain[i] + 0) ? 1 : 0)
    if (open && BK_KEYCOL > chain[n] + 0)
      bk_stack_push(2, BK_KEYCOL, 1)
  } else if (BK_FORM == 1) {
    bk_stack_push(1, (BK_EXPLICIT_COL >= 0 ?
      BK_EXPLICIT_COL : BK_NODE_COL), open)
  } else if (BK_FORM == 5) {
    bk_stack_push(BK_NODE_KIND, BK_NODE_COL, open)
  } else if (BK_FORM == 6) {
    bk_stack_push(4, BK_IND, 0)
  }
}
function bk_parse(line,   ind, rest, col, dash_parent, t, d, i, c, key) {
  BK_PARENT = -1; BK_DIGIT = -1; BK_KEYCOL = -1; BK_EMPTY = 0
  BK_FORM = 0; BK_NODE_KIND = 0; BK_NODE_COL = -1
  BK_NODE_DASH = -1; BK_KEEP = 0; BK_CLEAR = 0
  BK_BLOCKED = 0; BK_BLOCK_CTX = 0
  BK_HEAD_ARMED = 0; BK_DUPPROP = 0
  BK_PREV_NEW_KIND = 0; BK_PREV_NEW_DASH = -1
  BK_IND = -1; BK_DASH_CHAIN = ""; BK_EXPLICIT_COL = -1
  sub(/\r$/, "", line)
  ind = 0
  while (substr(line, ind + 1, 1) == " ") ind++
  BK_IND = ind
  rest = substr(line, ind + 1)
  if (rest == "" || substr(rest, 1, 1) == "#") {
    BK_KEEP = 1; return 0
  }
  if (substr(rest, 1, 1) == "\t") return 0
  t = bk_trim(rest)
  if (t == "---" || t == "...") { BK_CLEAR = 1; return 0 }
  if (bk_prefix_alone(rest)) { BK_KEEP = 1; return 0 }
  if (rest == "-") {
    BK_DASH_CHAIN = ind
    BK_EMPTY = 1; BK_FORM = 3; BK_KEYCOL = ind
    BK_NODE_COL = ind; BK_NODE_DASH = ind
    BK_PREV_NEW_KIND = 2; BK_PREV_NEW_DASH = ind
    return 0
  }
  col = ind; dash_parent = -1
  while (rest ~ /^-[ ]+/) {
    BK_DASH_CHAIN = BK_DASH_CHAIN \
      (BK_DASH_CHAIN == "" ? "" : ",") col
    dash_parent = col
    match(rest, /^-[ ]+/)
    col += RLENGTH; rest = substr(rest, RLENGTH + 1)
  }
  if (dash_parent >= 0) {
    d = bk_head_digit(rest)
    if (d >= 0) {
      BK_FORM = 3; BK_NODE_KIND = 2
      BK_NODE_COL = dash_parent; BK_NODE_DASH = dash_parent
      if (BK_DUPPROP || bk_ctx_blocks(3, ind, col)) {
        BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
      }
      BK_PARENT = dash_parent; BK_DIGIT = d
      BK_HEAD_ARMED = 1; return 1
    }
    if (rest == "" || rest == "-" || bk_prefix_alone(rest)) {
      BK_EMPTY = 1; BK_FORM = 3
      BK_KEYCOL = (rest == "-" ? col : dash_parent)
      BK_NODE_COL = ind; BK_NODE_DASH = dash_parent
      BK_PREV_NEW_KIND = 2; BK_PREV_NEW_DASH = BK_KEYCOL
      return 0
    }
  }
  if (rest ~ /^\?[ ]+/) {
    BK_EXPLICIT_COL = col
    match(rest, /^\?[ ]+/)
    col += RLENGTH; rest = substr(rest, RLENGTH + 1)
  }
  if (rest ~ /^:[ ]+/ || rest == ":") {
    t = rest; sub(/^:[ ]*/, "", t)
    BK_FORM = 5
    BK_NODE_KIND = (dash_parent >= 0 ? 2 : 1)
    BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
    BK_NODE_DASH = dash_parent
    d = bk_head_digit(t)
    if (d >= 0) {
      if (BK_DUPPROP || bk_ctx_blocks(5, ind, col)) {
        BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
      }
      BK_PARENT = ind; BK_DIGIT = d
      BK_HEAD_ARMED = 1; return 1
    }
    if (t == "" || bk_prefix_alone(t)) {
      BK_EMPTY = 1; BK_KEYCOL = ind
      BK_PREV_NEW_KIND = BK_NODE_KIND
      BK_PREV_NEW_DASH = dash_parent
    }
    return 0
  }
  d = bk_head_digit(rest)
  if (d >= 0) {
    BK_FORM = 4
    if (BK_DUPPROP) {
      BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
    }
    if (BK_PREV_KEY < 0 || ind < BK_PREV_KEY) {
      BK_BLOCKED = 1
      if (BK_CTX_KIND > 0) BK_BLOCK_CTX = 1
      return 0
    }
    BK_PARENT = BK_PREV_KEY; BK_DIGIT = d
    BK_HEAD_ARMED = 1
    BK_NODE_KIND = (BK_PREV_KIND > 0 ? BK_PREV_KIND : 1)
    BK_NODE_COL = BK_PREV_KEY; BK_NODE_DASH = BK_PREV_DASH
    return 1
  }
  t = bk_strip_prefixes(rest)
  if (t ~ /^"/) {
    if (!match(t, /^"([^"\\]|\\.)*"/)) {
      BK_FORM = (dash_parent >= 0 ? 3 : 6)
      BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
      BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
      BK_NODE_DASH = dash_parent; return 0
    }
    t = substr(t, RLENGTH + 1)
  } else if (t ~ /^\x27/) {
    if (!match(t, /^\x27([^\x27]|\x27\x27)*\x27/)) {
      BK_FORM = (dash_parent >= 0 ? 3 : 6)
      BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
      BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
      BK_NODE_DASH = dash_parent; return 0
    }
    t = substr(t, RLENGTH + 1)
  } else {
    d = 0
    for (i = 1; i <= length(t); i++) {
      c = substr(t, i, 1)
      if (c == "\t") break
      if (c == ":" &&
          (i == length(t) || substr(t, i + 1, 1) == " ")) {
        d = i; break
      }
    }
    if (d > 0) {
      key = bk_trim(substr(t, 1, d - 1))
      if (key == "" || key ~ /#/ ||
          substr(key, 1, 1) ~ /[{}[\],&*!|>\x27"%@`]/)
        d = 0
    }
    if (d == 0) {
      BK_FORM = (dash_parent >= 0 ? 3 : 6)
      BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
      BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
      BK_NODE_DASH = dash_parent; return 0
    }
    t = substr(t, d)
  }
  sub(/^[ ]+/, "", t)
  if (substr(t, 1, 1) != ":") {
    BK_FORM = (dash_parent >= 0 ? 3 : 6)
    BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
    BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
    BK_NODE_DASH = dash_parent; return 0
  }
  t = substr(t, 2)
  BK_FORM = (dash_parent >= 0 ? 2 : 1)
  BK_KEYCOL = col
  BK_NODE_KIND = (dash_parent >= 0 ? 3 : 1)
  BK_NODE_COL = col; BK_NODE_DASH = dash_parent
  if (t != "" && t !~ /^[ ]/) {
    BK_FORM = (dash_parent >= 0 ? 3 : 6)
    BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
    BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
    BK_NODE_DASH = dash_parent; BK_KEYCOL = -1
    return 0
  }
  t = bk_trim(t)
  if (t == "" || bk_prefix_alone(t)) {
    BK_EMPTY = 1
    BK_PREV_NEW_KIND = BK_NODE_KIND
    BK_PREV_NEW_DASH = dash_parent
    return 0
  }
  d = bk_head_digit(t)
  if (d >= 0) {
    if (BK_DUPPROP ||
        bk_ctx_blocks(BK_FORM, ind, col)) {
      BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
    }
    BK_PARENT = col; BK_DIGIT = d
    BK_HEAD_ARMED = 1; return 1
  }
  return 0
}
# 上下文状态转移（第五十九/六十轮）：合法
# 位置（兄弟/dedent 帧匹配或空值帧子节点）
# 截栈到匹配帧并压入本行帧，空值帧 open
# 供子节点、非空/武装头叶帧；续行位置
# （更深伪行/中间列/同列异形）保持祖先栈
# 不置 prev，中间列与同列异形打
# block-context；注释/空行/单属性独占行
# 保持；文档标记清栈；双属性毒化整栈。
# 裸头替换最深空值帧为叶帧。
function bk_next_state(   idx) {
  if (BK_DUPPROP) {
    BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
    BK_CTX_KIND = 4; BK_CTX_COL = -1; BK_CTX_DASH = -1
    BK_STACK = "4,-1,0"
    return
  }
  if (BK_KEEP) return
  if (BK_CLEAR) {
    BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
    BK_CTX_KIND = 0; BK_CTX_COL = -1; BK_CTX_DASH = -1
    BK_STACK = ""
    return
  }
  if (BK_BLOCKED || BK_FORM == 0) { BK_PREV_KEY = -1; return }
  if (bk_ctx_blocks(BK_FORM, BK_IND, BK_NODE_COL)) {
    BK_PREV_KEY = -1
    if (BK_IND <= bk_stack_deepest(2)) BK_BLOCK_CTX = 1
    return
  }
  if (BK_FORM == 4) {
    idx = bk_stack_n()
    if (idx > 0) bk_stack_truncate(idx)
    bk_stack_push(BK_NODE_KIND == 3 ? 1 : BK_NODE_KIND,
      BK_NODE_COL, 0)
  } else {
    idx = bk_stack_match(BK_FORM, BK_IND)
    if (idx >= 0) bk_stack_truncate(idx)
    bk_push_frames(BK_EMPTY ? 1 : 0)
  }
  BK_CTX_KIND = BK_NODE_KIND; BK_CTX_COL = BK_NODE_COL
  BK_CTX_DASH = BK_NODE_DASH
  if (BK_EMPTY) {
    BK_PREV_KEY = BK_KEYCOL
    BK_PREV_KIND = BK_PREV_NEW_KIND
    BK_PREV_DASH = BK_PREV_NEW_DASH
  } else {
    BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
  }
}
# origin 子树块式行间接形态：合并键（直属/
# 嵌套/序列项/显式键）、子键 flow 值合并、
# 子树根别名/flow 节点。block scalar 内容
# 由调用方先行跳过不进此判定。
function origin_subtree_indirect(content, indent, child_indent,   t, u) {
  t = trim(content)
  # 显式键行（第五十三轮 M-2/L-2）：子树内
  # ? proxyType 分行、- ? << 分行等，键与
  # 冒号/值跨行模式检测认不出，整段无法
  # 判定；正常子树不用显式键不误杀。裸
  # 模式键行/冒号行同为分行键残段。
  u = t
  sub(/^-[[:space:]]+/, "", u)
  # ? 粘连键（第五十四轮 M-1′）：块式子树
  # ?<<:/?proxyType: 是显式键还是字面键
  # 口径不一，fail-closed 整段无法判定
  if (u ~ /^\?/) return 1
  if (tolower(u) ~ /^(proxytype|bastionmode)$/) return 1
  if (u ~ /^:([[:space:]]|$)/) return 1
  # 转义引号键（第五十三轮 M-2）：块式子树
  # 行不进分类器段集，"proxy\u0054ype":
  # 与转义键单独占行分行同计；键前锚点/
  # 标签修饰先剥。
  u = t
  sub(/^-[[:space:]]+/, "", u)
  while (sub(/^(&[^[:space:],}]+|!<[^>]*>|![^[:space:],}]+)[[:space:]]+/, "", u)) {}
  # 修饰+? 非法形（第五十五轮低危）：块式
  # 子树 &b ? <<:/!tag ? <<: 此前假干净，
  # YAML 本不可解析，fail-closed 整段判定
  if (u ~ /^\?/) return 1
  if (u ~ /^"[^"]*\\[^"]*"[[:space:]]*(:|$)/) return 1
  # 非法锚点名（第五十三轮 L-2）：&b.x <<:/
  # &b.x proxyType: 任意层级同计
  if (bad_anchor_prefix(u)) return 1
  if (t ~ /^-[[:space:]]+<<[[:space:]]*:/) return 1
  if (t ~ /^-[[:space:]]+[{[]/ &&
      (has_merge_key(t) || flow_escaped_key(t) ||
       flow_explicit_split(t))) return 1
  if (key_of(content)) {
    if (K_KEY == "<<") return 1
    u = strip_value_prefixes(K_REST)
    if (bad_anchor_prefix(K_REST)) return 1
    if (u ~ /^[{[]/ &&
        (has_merge_key(u) || flow_trailing_garbage(u) ||
         flow_escaped_key(u) || flow_explicit_split(u)))
      return 1
    return 0
  }
  # 裸 flow/别名节点任意层级（第五十五轮
  # 同根）：tls: # c 换行 {?<< # c ...} 等
  # 值前注释后 flow 节点在更深缩进，此前
  # 只查直属层假干净；正常 flow 节点无合并/
  # 转义/分行不误杀，模式键由 origin 扫描检
  u = strip_value_prefixes(t)
  if ((u ~ /^[{[]/ || u ~ /^\*/) &&
      origin_value_indirect(t)) return 1
  if (indent == child_indent && origin_value_indirect(t))
    return 1
  return 0
}
function emit_entry() {
  if (!entry_active) return
  if (entry_dup) {
    host = ""; svc = ""; path = ""; host_null = 0; svc_null = 0
    host_set = 0; svc_set = 0; path_set = 0; entry_dup = 0
    entry_active = 0
    return
  }
  if (mode == "routes") {
    if (host != "" && svc != "") printf "%s\t%s\n", host, svc
  } else if (mode == "orphans") {
    if (host == "" && svc != "") printf "%s\t%s\n", svc, path
    else if (host_null || svc_null || (host == "" && path != ""))
      printf "%s\t%s\n", "-", path
  }
  host = ""; svc = ""; path = ""; host_null = 0; svc_null = 0
  host_set = 0; svc_set = 0; path_set = 0; entry_dup = 0
  entry_active = 0
}
function set_field(k, v) {
  # 重复键整条不采信（与分类器重复键无法判定
  # 配套）：首/末任一值都不冒充生效路由，结论
  # 走无法判定。
  v = trim(v)
  if (k == "hostname") {
    if (host_set) { entry_dup = 1; return }
    host_set = 1
    if (is_null(v)) { host = ""; host_null = 1 }
    else host = clean_value(v)
  } else if (k == "service") {
    if (svc_set) { entry_dup = 1; return }
    svc_set = 1
    if (is_null(v)) { svc = ""; svc_null = 1 }
    else svc = clean_value(v)
  } else if (k == "path") {
    if (path_set) { entry_dup = 1; return }
    path_set = 1
    path = clean_value(v)
  }
}
# flow entry segment: {hostname: x, service: y, originRequest: {...}}
# only top-level keys of the entry map count
function flow_entry(seg,   inner, n, i, part, k, v) {
  seg = trim(strip_comments(seg))
  if (seg ~ /^\{/) {
    inner = seg
    sub(/^\{/, "", inner)
    sub(/\}[[:space:]]*(#.*)?$/, "", inner)
  } else inner = seg
  emit_entry()
  entry_active = 1
  n = split_top(inner, parts)
  for (i = 1; i <= n; i++) {
    part = trim(parts[i])
    # 显式键前缀（第五十三轮 M-1）：? 后空白
    # 可选，剥后与普通键同分类（originRequest
    # 别名/合并键打标记、hostname/service 正
    # 常解析）；只剥段首，值内 ?（URL query/
    # 引号）不在段首不误剥。锚点/标签/别名
    # 键与非法锚点名（L-2）打标记后剥离继
    # 续分类，修饰可任意组合（? &b / &b ?）。
    if (bad_anchor_prefix(part)) mark("bad-anchor")
    while (1) {
      if (sub(/^\?[[:space:]]*/, "", part)) continue
      if (part ~ /^\*[^[:space:],{}\[\]]+[[:space:]]/) {
        mark("entry-anchor-tag-key")
        break
      }
      if (part ~ /^(&[^[:space:],{}\[\]]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]/) {
        if (bad_anchor_prefix(part)) mark("bad-anchor")
        else mark("entry-anchor-tag-key")
        sub(/^(&[^[:space:],{}\[\]]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", part)
        continue
      }
      break
    }
    if (part ~ /^<<[[:space:]]*:/) mark("origin-indirect")
    if (part ~ /^["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*:/) {
      k = part
      sub(/^["\x27]?/, "", k)
      sub(/["\x27]?[[:space:]]*:.*$/, "", k)
      v = part
      sub(/^["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*:[[:space:]]*/, "", v)
      v = trim(v)
      if (tolower(k) == "originrequest") {
        if (origin_value_indirect(v)) mark("origin-indirect")
        continue
      }
      if (k != "hostname" && k != "service" && k != "path")
        continue
      if (v ~ /^[{[]/) continue
      set_field(k, v)
    }
  }
  emit_entry()
}
function flow_array(s,   inner, n, i, seg, form, t) {
  s = trim(strip_comments(s))
  sub(/^[^\[]*\[/, "", s)
  sub(/\][[:space:]]*(#.*)?$/, "", s)
  inner = s
  n = split_top(inner, segs)
  for (i = 1; i <= n; i++) {
    seg = trim(segs[i])
    if (seg == "") continue
    form = entry_form(seg)
    if (form != "") mark(form)
    if (bad_anchor_prefix(seg)) mark("bad-anchor")
    t = seg
    while (sub(/^(&[^[:space:],{}\[\]]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t)) {}
    if (t ~ /^\{/) {
      # 条目 flow 闭合尾随垃圾（第五十三轮 L-2）
      if (flow_trailing_garbage(t)) mark("flow-trailing")
      flow_entry(t)
    }
    else if (form == "" && key_of(t)) {
      # flow 序列内裸映射段（[hostname: x]）非条目映射
      mark("entry-scalar")
    }
  }
}
# flow root map: only the ingress segment entries count;
# body mode prints ingress segment + other top keys bare
function flow_root(s,   inner, n, i, seg, k, v, t, prefix) {
  s = trim(strip_comments(s))
  sub(/^[^{]*\{/, "", s)
  sub(/\}[[:space:]]*(#.*)?$/, "", s)
  inner = s
  n = split_top(inner, segs)
  for (i = 1; i <= n; i++) {
    seg = trim(segs[i])
    if (seg == "") continue
    # 锚点/标签/显式键前缀段先剥前缀再归类：
    # {&a warp-routing: false} 是他段键不误标，
    # {&a ingress: [...]} 段键形态进分类器。
    t = seg; prefix = 0
    # 非法锚点名（第五十三轮 L-2）：&b.x
    # originRequest: 剥前缀前先打标记
    if (bad_anchor_prefix(seg)) mark("bad-anchor")
    while (sub(/^(\?[[:space:]]*|&[^[:space:],}]+[[:space:]]+|!<[^>]*>[[:space:]]+|![^[:space:],{}\[\]]*[[:space:]]+)/, "", t))
      prefix = 1
    if (t ~ /^["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*:/) {
      k = t
      sub(/^["\x27]?/, "", k)
      sub(/["\x27]?[[:space:]]*:.*$/, "", k)
      v = t
      sub(/^["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*:[[:space:]]*/, "", v)
      if (tolower(k) == "ingress" && k != "ingress") {
        mark("section-case")
        if (mode == "body") print "#top " k ":"
      } else if (k == "ingress") {
        ingress_seen++
        if (ingress_seen > 1) mark("section-duplicate")
        if (prefix) mark("section-value")
        if (mode == "body" || mode == "origin") print seg
        v = trim(v)
        if (v ~ /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)([[:space:]]|$)/)
          mark("section-value")
        while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", v)) {}
        if (v ~ /^\[/) {
          if (flow_trailing_garbage(v)) mark("flow-trailing")
          flow_array(v)
        }
        else if (v != "" && v !~ /^\*/) mark("section-value")
      } else {
        if (mode == "body") print "#top " k ":"
        # 顶层 originRequest 子树（第五十一轮
        # 附带）：flow 根段含模式键同进 origin；
        # 第五十二轮 M 间接形态同标记
        if (tolower(k) == "originrequest") {
          if (origin_value_indirect(v)) mark("origin-indirect")
          if (mode == "origin") print seg
        }
      }
    } else {
      if (trim(seg) ~ /^\?[[:space:]]*<<[[:space:]]*:/)
        mark("origin-indirect")
      else mark("entry-scalar")
      if (mode == "body") print seg
    }
  }
}
# parse a mapping key line content; sets K_KEY/K_REST, returns 1 if key form
function key_of(content,   t) {
  t = content
  K_PREFIX = 0
  while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t))
    K_PREFIX = 1
  if (t ~ /^["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*:/) {
    K_KEY = t
    sub(/^["\x27]?/, "", K_KEY)
    sub(/["\x27]?[[:space:]]*:.*$/, "", K_KEY)
    K_REST = t
    sub(/^["\x27]?[A-Za-z0-9_-]+["\x27]?[[:space:]]*:/, "", K_REST)
    return 1
  }
  if (t ~ /^<<[[:space:]]*:/) {
    K_KEY = "<<"
    K_REST = t
    sub(/^<<[[:space:]]*:/, "", K_REST)
    return 1
  }
  return 0
}
BEGIN {
  root_indent = -1; in_ingress = 0; seq_indent = -1; field_indent = -1
  entry_active = 0; host = ""; svc = ""; path = ""
  host_null = 0; svc_null = 0
  host_set = 0; svc_set = 0; path_set = 0; entry_dup = 0
  skip_depth = 0; skip_quote = 0; skip_buf = ""
  top_origin_flow_closed = -1; origin_flow_closed = -1
  subtree_flow_closed = -1
  flow_buf = ""; flow_buf_kind = ""
  item_skip_depth = 0; item_flow_buf = ""
  ingress_flow_buf = ""
  pending_explicit = ""
  started = 0; ingress_seen = 0; origin_indent = -1
  origin_child_indent = -1; origin_block_indent = -1
  origin_block_content = -1; top_origin_block_content = -1
  origin_prev_key = -1; top_origin_prev_key = -1
  origin_prev_kind = 0; origin_prev_dash = -1
  top_origin_prev_kind = 0; top_origin_prev_dash = -1
  origin_ctx_kind = 0; origin_ctx_col = -1
  origin_ctx_dash = -1; top_origin_ctx_kind = 0
  top_origin_ctx_col = -1; top_origin_ctx_dash = -1
  top_origin_indent = -1; top_origin_skip_depth = 0
  top_origin_child_indent = -1
  top_origin_block_indent = -1; top_origin_flow_buf = ""
  origin_stack = ""; top_origin_stack = ""
  origin_bk_buf = ""; top_origin_bk_buf = ""
}
{
  line = $0
  sub(/^\xef\xbb\xbf/, "", line)
  sub(/\r$/, "", line)
  # continuation of an unclosed flow root: accumulate then parse whole
  if (flow_buf_kind == "root") {
    flow_buf = flow_buf "\n" line
    if (balance(flow_buf) <= 0 && !B_QUOTE) {
      # flow 根闭合尾随垃圾（第五十三轮 L-2）
      if (flow_trailing_garbage(flow_buf))
        mark("flow-trailing")
      flow_root(flow_buf)
      flow_buf = ""; flow_buf_kind = ""
    }
    next
  }
  # continuation lines of other-section unclosed flow/quote: inert
  if (skip_depth > 0 || skip_quote) {
    skip_buf = skip_buf "\n" line
    skip_depth = balance(skip_buf)
    if (skip_depth <= 0 && !B_QUOTE) {
      skip_depth = 0; skip_quote = 0; skip_buf = ""
    } else skip_quote = B_QUOTE
    next
  }
  # continuation of unclosed flow entry item inside ingress:
  # not parsed (partial), classifier/counts flag it
  if (item_skip_depth > 0) {
    if (mode == "body" || mode == "origin") print line
    item_flow_buf = item_flow_buf "\n" line
    item_skip_depth = balance(item_flow_buf)
    if (item_skip_depth <= 0 && !B_QUOTE) {
      item_skip_depth = 0
      # 跨行 flow 闭合尾随垃圾整段查（第五
      # 十四轮低危）：条目/字段 flow 闭合后
      # 粘连垃圾与同行形态同口径打标记
      if (flow_trailing_garbage(item_flow_buf))
        mark("flow-trailing")
      item_flow_buf = ""
    }
    next
  }
  # continuation of top-level originRequest cross-line
  # flow value: origin mode only, body scope unchanged
  if (top_origin_skip_depth > 0) {
    if (mode == "origin") print line
    top_origin_flow_buf = top_origin_flow_buf "\n" line
    top_origin_skip_depth = balance(top_origin_flow_buf)
    if (top_origin_skip_depth <= 0 && !B_QUOTE) {
      top_origin_skip_depth = 0
      # 跨行 flow 闭合后整段查合并键（续行
      # <<: 此前只进 origin 不进分类器）与
      # 闭合后尾随粘连（第五十二轮低危）；
      # 显式键分行/转义键（第五十三轮 M-2）
      # 同整段查，续行只进 origin 不进分类器
      if (has_merge_key(top_origin_flow_buf) ||
          flow_trailing_garbage(top_origin_flow_buf) ||
          flow_escaped_key(top_origin_flow_buf) ||
          flow_explicit_split(top_origin_flow_buf))
        mark("origin-indirect")
      top_origin_flow_buf = ""
    }
    next
  }
  lead = line
  sub(/[^ ].*$/, "", lead)
  indent = length(lead)
  content = substr(line, indent + 1)
  if (content == "") next
  if (content ~ /^#/) {
    # dedent 注释行结束 block scalar（第五
    # 十七轮 M-1′）：其后缩进行是真行/非法
    # 行，不再当内容跳过藏匿模式键；空行不
    # 结束，内容内 # 行缩进足够仍是内容。
    if (origin_block_indent >= 0) {
      if (indent <= origin_block_indent ||
          (origin_block_content >= 0 &&
           indent < origin_block_content)) {
        origin_block_indent = -1; origin_block_content = -1
      } else if (origin_block_content < 0) {
        origin_block_content = indent
      }
    }
    if (top_origin_block_indent >= 0) {
      if (indent <= top_origin_block_indent ||
          (top_origin_block_content >= 0 &&
           indent < top_origin_block_content)) {
        top_origin_block_indent = -1
        top_origin_block_content = -1
      } else if (top_origin_block_content < 0) {
        top_origin_block_content = indent
      }
    }
    next
  }
  if (content == "---" || content ~ /^---[[:space:]]+#/) next
  if (!started) {
    # anchor/tag alone before root node
    if (prefix_alone(content)) next
    started = 1
    root_indent = indent
    t = content
    while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t)) {}
    if (t ~ /^\{/) {
      if (balance(content) > 0 || B_QUOTE) {
        flow_buf = content; flow_buf_kind = "root"
      } else {
        # flow 根闭合尾随垃圾（第五十三轮
        # L-2）：{ingress: [...]}garbage 面板/
        # 危险门此前假干净，打标记四门同拒
        if (flow_trailing_garbage(content))
          mark("flow-trailing")
        flow_root(content)
      }
      next
    }
    # 根 flow 前缀粘连（&x{..}，第五十二轮
    # 低危）：不落顶层键处理假干净，打标记
    if (trim(content) ~ /^[&!]/ && content ~ /\{/)
      mark("origin-indirect")
    if (content ~ /^-([[:space:]]|$)/) {
      # root sequence: no ingress section
      root_indent = indent
      next
    }
    # fall through to top-key handling
  }
  # explicit key at root: ? ingress / :
  if (indent == root_indent && content ~ /^\?[[:space:]]+/) {
    pending_explicit = content
    sub(/^\?[[:space:]]+/, "", pending_explicit)
    pending_explicit = trim(pending_explicit)
    if (mode == "body") print line
    next
  }
  if (pending_explicit != "" && indent == root_indent &&
      content ~ /^:([[:space:]]|$)/) {
    K_KEY = pending_explicit
    sub(/^["\x27]/, "", K_KEY); sub(/["\x27]$/, "", K_KEY)
    K_REST = content
    sub(/^:/, "", K_REST)
    pending_explicit = ""
    # fall through with K_KEY/K_REST set: emulate top key below
    is_top = 1
  } else {
    pending_explicit = ""
    is_top = (indent == root_indent && content !~ /^-([[:space:]]|$)/ &&
              key_of(content))
  }
  if (is_top) {
    emit_entry()
    seq_indent = -1; field_indent = -1; origin_indent = -1
    origin_child_indent = -1; origin_block_indent = -1
    origin_block_content = -1; origin_prev_key = -1
    origin_prev_kind = 0; origin_prev_dash = -1
    origin_ctx_kind = 0; origin_ctx_col = -1
    origin_ctx_dash = -1; origin_stack = ""
    origin_bk_buf = ""
    top_origin_indent = -1; top_origin_child_indent = -1
    top_origin_prev_key = -1; top_origin_prev_kind = 0
    top_origin_prev_dash = -1; top_origin_ctx_kind = 0
    top_origin_ctx_col = -1; top_origin_ctx_dash = -1
    top_origin_stack = ""; top_origin_bk_buf = ""
    top_origin_block_indent = -1; top_origin_block_content = -1
    top_origin_flow_closed = -1; origin_flow_closed = -1
    subtree_flow_closed = -1
    value = trim(K_REST)
    if (tolower(K_KEY) == "ingress" && K_KEY != "ingress") {
      mark("section-case")
      in_ingress = 0
      in_ingress_flow = 0
      if (mode == "body") print "#top " K_KEY ":"
      if (value != "") {
        d = balance(value)
        if (d > 0) { skip_depth = d; skip_buf = value }
        else if (B_QUOTE) { skip_quote = 1; skip_buf = value }
      }
      next
    }
    if (K_KEY == "ingress") {
      ingress_seen++
      if (ingress_seen > 1) mark("section-duplicate")
      if (K_PREFIX) mark("section-value")
      in_ingress = 1
      if (mode == "body") print line
      if (mode == "origin" && tolower(value) ~ /originrequest/) print line
      # 注释-only 段值按空（第五十六轮 M-2）：
      # ingress: # routes 与 originRequest: # c
      # 同口径开启块序列，不判段值形态；引号
      # 内 # 不剥，锚点+注释仍判段值形态。
      v = trim(strip_comments(value))
      if (v ~ /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)([[:space:]]|$)/)
        mark("section-value")
      while (sub(/^(&[A-Za-z0-9_-]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", v)) {}
      if (v ~ /^\[/) {
        if (balance(v) > 0) {
          # cross-line flow array: parse complete entries per line
          in_ingress_flow = 1
          ingress_flow_buf = v
          flow_array_partial(v)
        } else {
          if (flow_trailing_garbage(v)) mark("flow-trailing")
          flow_array(v)
        }
      } else if (v ~ /^\*/) {
        # alias value: entries defined elsewhere, classifier flags
        in_ingress = 0
      } else if (v != "") {
        mark("section-value")
        in_ingress = 0
      }
      next
    }
    in_ingress = 0
    in_ingress_flow = 0
    if (mode == "body") {
      if (K_KEY == "<<") print line
      else print "#top " K_KEY ":"
    }
    # 顶层 originRequest（第五十一轮附带）：
    # proxyType 注释明说顶层与条目内均可写，
    # bastionMode 同 struct 顶层默认同口径，
    # 子树进 origin 扫描供模式键检测；他段
    # 嵌套 originRequest 不在此列仍惰性。
    if (tolower(K_KEY) == "originrequest") {
      if (mode == "origin") print line
      if (origin_value_indirect(value) ||
          origin_key_glued(content))
        mark("origin-indirect")
      d = flow_value_depth(value)
      # 值前注释（第五十五轮）：originRequest:
      # # c 值在续行，注释-only 值按空值开启
      # 子树；引号内 # 不剥不误判空值（条目
      # 两处 value_nc 同口径）
      value_nc = trim(strip_comments(value))
      if (d > 0) {
        top_origin_skip_depth = d
        top_origin_flow_buf = value
        top_origin_flow_closed = root_indent
      } else if (value_nc == "" || prefix_alone(value_nc)) {
        top_origin_indent = root_indent
        top_origin_child_indent = -1
        top_origin_block_indent = -1
        top_origin_block_content = -1
        top_origin_prev_key = root_indent
        top_origin_prev_kind = 1; top_origin_prev_dash = -1
        top_origin_ctx_kind = 0; top_origin_ctx_col = -1
        top_origin_ctx_dash = -1
        top_origin_stack = "1," root_indent ",1"
        top_origin_bk_buf = ""
      } else if (flow_closed_value(value)) {
        top_origin_flow_closed = root_indent
      }
      next
    }
    # other top value unclosed flow/quote: following lines inert
    if (value != "") {
      d = balance(value)
      if (d > 0) { skip_depth = d; skip_buf = value }
      else if (B_QUOTE) { skip_quote = 1; skip_buf = value }
    }
    next
  }
  if (!in_ingress) {
    # originRequest flow 闭合后缩进 garbage
    # 尾随（第五十六轮低危）：闭合+注释后更
    # 深缩进行是非法尾随，fail-closed 标记
    if (top_origin_flow_closed >= 0 &&
        indent > top_origin_flow_closed &&
        top_origin_indent < 0) {
      mark("flow-trailing")
      next
    }
    # 顶层 originRequest 块式子树（第五十一轮
    # 附带）：子行进 origin 扫描，子键 flow 值
    # 跨行续行同进（skip 深度拦截任意缩进）
    if (top_origin_indent >= 0 &&
        (indent > top_origin_indent ||
         (indent == top_origin_indent &&
          bk_head_digit(strip_comments(content)) >= 0))) {
      # block scalar 内容惰性：不进 origin、
      # 合并字样不标记（第五十二轮 M 正向）；
      # 内容缩进精确判定（第五十七轮 M-1′）：
      # 显式数字定内容缩进，自动由首内容行
      # 定，介于父与内容缩进之间的行不跳过，
      # 真模式键/非法行进 origin 判定不藏匿。
      if (top_origin_block_indent >= 0) {
        if (top_origin_block_content >= 0 &&
            indent >= top_origin_block_content) next
        if (top_origin_block_content < 0 &&
            indent > top_origin_block_indent) {
          top_origin_block_content = indent; next
        }
        top_origin_block_indent = -1
        top_origin_block_content = -1
      }
      # 引号/flow 续行与独立闭合行惰性（第
      # 六十轮 M-2）：与整文件剥离 was_clean
      # 同口径不喂 bk_parse，闭合行不替换开
      # 启行节点祖先栈，兄弟头正常武装；闭
      # 合时整段查合并/转义/分行键不藏匿。
      if (top_origin_bk_buf != "") {
        if (mode == "origin") print line
        top_origin_bk_buf = top_origin_bk_buf "\n" line
        subtree_flow_closed = -1
        if (balance(top_origin_bk_buf) <= 0 && !B_QUOTE) {
          if (has_merge_key(top_origin_bk_buf) ||
              flow_escaped_key(top_origin_bk_buf) ||
              flow_explicit_split(top_origin_bk_buf))
            mark("origin-indirect")
          top_origin_bk_buf = ""
        }
        next
      }
      if (subtree_flow_closed >= 0 &&
          indent > subtree_flow_closed) {
        mark("flow-trailing")
        next
      }
      subtree_flow_closed = -1
      if (top_origin_child_indent < 0)
        top_origin_child_indent = indent
      if (origin_subtree_indirect(content, indent,
            top_origin_child_indent))
        mark("origin-indirect")
      if (mode == "origin") print line
      # block 武装与 bk_parse 同文法（第五十八
      # 轮 M-1）：裸头父列取 prev-key、序列项
      # 键/-头/双 dash/引号点空格冒号键同认，
      # 内容模式字样不泄漏进 origin 段集。
      BK_PREV_KEY = top_origin_prev_key
      BK_PREV_KIND = top_origin_prev_kind
      BK_PREV_DASH = top_origin_prev_dash
      BK_CTX_KIND = top_origin_ctx_kind
      BK_CTX_COL = top_origin_ctx_col
      BK_CTX_DASH = top_origin_ctx_dash
      BK_STACK = top_origin_stack
      bk_line = strip_comments(line)
      bk_armed = bk_parse(bk_line)
      bk_next_state()
      if (BK_BLOCK_CTX) mark("block-context")
      top_origin_prev_key = BK_PREV_KEY
      top_origin_prev_kind = BK_PREV_KIND
      top_origin_prev_dash = BK_PREV_DASH
      top_origin_ctx_kind = BK_CTX_KIND
      top_origin_ctx_col = BK_CTX_COL
      top_origin_ctx_dash = BK_CTX_DASH
      top_origin_stack = BK_STACK
      bk_unclosed = (!bk_armed &&
        (balance(line) > 0 || B_QUOTE))
      if (bk_armed) {
        top_origin_block_indent = BK_PARENT
        top_origin_block_content = (BK_DIGIT > 0 ?
          BK_PARENT + BK_DIGIT : -1)
      } else {
        if (key_of(content)) {
          d = flow_value_depth(K_REST)
          if (d > 0) {
            top_origin_skip_depth = d
            top_origin_flow_buf = K_REST
            subtree_flow_closed = indent
          } else if (flow_closed_value(K_REST))
            subtree_flow_closed = indent
        } else {
          d = flow_value_depth(content)
          if (d > 0) {
            top_origin_skip_depth = d
            top_origin_flow_buf = content
            subtree_flow_closed = indent
          } else if (flow_closed_value(content))
            subtree_flow_closed = indent
        }
        # 未被 skip 深度接管的引号/flow 开启
        # 行（键引号值/seqkey/dash 形态）置
        # 惰性 buf，续行/闭合行不喂 bk_parse
        if (bk_unclosed && top_origin_skip_depth == 0)
          top_origin_bk_buf = line
      }
      next
    }
    # 顶层不可归类行（锚点/标签+转义键等）入段集
    # 供分类器，他段缩进惰性内容不入集；非法
    # 锚点名键前缀（第五十三轮 L-2：&b.x
    # originRequest:）打标记不假干净
    if (indent == root_indent && bad_anchor_prefix(content))
      mark("bad-anchor")
    # 顶层修饰+? 非法形（第五十五轮低危）：
    # &b ? originRequest:/!tag ? <<: 此前假
    # 干净，YAML 本不可解析，fail-closed 标记
    if (indent == root_indent &&
        content ~ /^(&[^[:space:]]+|!<[^>]*>|![^[:space:]]+)[[:space:]]+\?([[:space:]]|$)/)
      mark("origin-indirect")
    if (mode == "body" && indent == root_indent) print line
    next
  }
  if (in_ingress_flow) {
    if (mode == "body" || mode == "origin") print line
    ingress_flow_buf = ingress_flow_buf "\n" line
    t = trim(content)
    if (t !~ /^[\[{]/ && t !~ /^\]/ && t != "") {
      form = entry_form(t)
      mark(form != "" ? form : "entry-scalar")
    }
    if (content ~ /\{/) flow_array_partial(content)
    if (balance(ingress_flow_buf) <= 0 && !B_QUOTE) {
      # 跨行 ingress flow 闭合尾随垃圾（第
      # 五十四轮低危）：…}]garbage 此前只
      # 逐行解析条目、危险/面板假干净，闭
      # 合时整段查尾随（注释合法不误杀）
      if (flow_trailing_garbage(ingress_flow_buf))
        mark("flow-trailing")
      in_ingress_flow = 0
      ingress_flow_buf = ""
    }
    next
  }
  # sequence item at seq indent (first item fixes it)
  if (content ~ /^-([[:space:]]|$)/ &&
      (seq_indent < 0 || indent == seq_indent) &&
      indent >= root_indent) {
    if (seq_indent < 0) seq_indent = indent
    emit_entry()
    entry_active = 1
    field_indent = -1; origin_indent = -1
    origin_child_indent = -1; origin_block_indent = -1
    origin_block_content = -1; origin_prev_key = -1
    origin_prev_kind = 0; origin_prev_dash = -1
    origin_ctx_kind = 0; origin_ctx_col = -1
    origin_ctx_dash = -1; origin_stack = ""
    origin_bk_buf = ""
    origin_flow_closed = -1; subtree_flow_closed = -1
    if (mode == "body") print line
    item = content
    sub(/^-/, "", item)
    # key column = indent + 1 + spaces after dash
    spaces = item
    sub(/[^ ].*$/, "", spaces)
    item_content = trim(item)
    # 条目注释-only 按空（第五十六轮 M-2）：
    # - # route 换行字段与裸 - 同口径，字段
    # 在续行正常解析；引号标量条目不误判空
    if (trim(strip_comments(item_content)) == "") next
    form = entry_form(item_content)
    if (form != "") mark(form)
    if (bad_anchor_prefix(item_content)) mark("bad-anchor")
    t = item_content
    while (sub(/^(&[^[:space:],{}\[\]]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", t)) {}
    if (t ~ /^\{/) {
      if (mode == "origin" && tolower(t) ~ /originrequest/) print line
      d = balance(t)
      if (d > 0) {
        # 跨行 flow 条目无法判定（第五十轮 M-2）
        mark("entry-crossline-flow")
        item_skip_depth = d
        item_flow_buf = t
        entry_active = 0
      } else if (d < 0 || B_QUOTE) {
        mark("entry-crossline-flow")
        entry_active = 0
      } else {
        if (flow_trailing_garbage(t)) mark("flow-trailing")
        flow_entry(t)
      }
      next
    }
    if (key_of(item_content)) {
      field_indent = indent + 1 + length(spaces)
      if (tolower(K_KEY) == "originrequest") {
        if (mode == "origin") print line
        if (origin_value_indirect(K_REST) ||
            origin_key_glued(item_content))
          mark("origin-indirect")
        value_nc = trim(strip_comments(K_REST))
        if (value_nc == "" || prefix_alone(value_nc)) {
          origin_indent = field_indent
          origin_child_indent = -1
          origin_block_indent = -1; origin_block_content = -1
          origin_prev_key = field_indent
          origin_prev_kind = 1; origin_prev_dash = -1
          origin_ctx_kind = 0; origin_ctx_col = -1
          origin_ctx_dash = -1
          origin_stack = "1," field_indent ",1"
          origin_bk_buf = ""
        } else if (flow_closed_value(K_REST)) {
          origin_flow_closed = field_indent
        }
      }
      d = flow_value_depth(K_REST)
      if (d != 0 || B_QUOTE) mark("entry-crossline-flow")
      if (d > 0) { item_skip_depth = d; item_flow_buf = K_REST }
      if (!K_PREFIX && d == 0 && !B_QUOTE &&
          (K_KEY == "hostname" || K_KEY == "service" || K_KEY == "path"))
        set_field(K_KEY, K_REST)
    }
    next
  }
  # entry field line at field indent
  if (entry_active && indent > seq_indent) {
    if (field_indent < 0) field_indent = indent
    if (indent == field_indent &&
        !(origin_indent == field_indent &&
          bk_head_digit(strip_comments(content)) >= 0)) {
      # 字段层不可归类行（转义键等）入段集供分类器
      if (mode == "body") print line
      origin_indent = -1
      origin_child_indent = -1; origin_block_indent = -1
      origin_block_content = -1; origin_prev_key = -1
      origin_prev_kind = 0; origin_prev_dash = -1
      origin_ctx_kind = 0; origin_ctx_col = -1
      origin_ctx_dash = -1; origin_stack = ""
      origin_bk_buf = ""
      origin_flow_closed = -1; subtree_flow_closed = -1
      if (key_of(content)) {
        if (tolower(K_KEY) == "originrequest") {
          if (mode == "origin") print line
          if (origin_value_indirect(K_REST) ||
              origin_key_glued(content))
            mark("origin-indirect")
          value_nc = trim(strip_comments(K_REST))
          if (value_nc == "" || prefix_alone(value_nc)) {
            origin_indent = field_indent
            origin_child_indent = -1
            origin_block_indent = -1
            origin_prev_key = field_indent
          origin_prev_kind = 1; origin_prev_dash = -1
          origin_ctx_kind = 0; origin_ctx_col = -1
          origin_ctx_dash = -1
          origin_stack = "1," field_indent ",1"
          origin_bk_buf = ""
          } else if (flow_closed_value(K_REST)) {
            origin_flow_closed = field_indent
          }
        }
        d = flow_value_depth(K_REST)
        if (d != 0 || B_QUOTE) mark("entry-crossline-flow")
        if (d > 0) { item_skip_depth = d; item_flow_buf = K_REST }
        if (K_PREFIX) mark("entry-anchor-tag-key")
        else if (d == 0 && !B_QUOTE &&
                 (K_KEY == "hostname" || K_KEY == "service" ||
                  K_KEY == "path"))
          set_field(K_KEY, K_REST)
      } else {
        # 条目字段层裸标量/别名/嵌套序列行：条目
        # 形态无法判定（裸 "-" 条目后标量同口径）
        form = entry_form(content)
        mark(form != "" ? form : "entry-scalar")
      }
      next
    }
    # nested deeper lines: origin mode prints only
    # the entry originRequest subtree (inert mode
    # keys in other sections never reach here);
    # 第五十二轮 M 子树合并键标记、block
    # scalar 内容惰性不进 origin 不标记。
    if (origin_flow_closed >= 0 &&
        indent > origin_flow_closed) {
      mark("flow-trailing")
      next
    }
    if (origin_indent >= 0 && indent >= origin_indent) {
      # 内容缩进精确判定同顶层 origin（第五
      # 十七轮 M-1′），中间缩进行不跳过藏匿。
      if (origin_block_indent >= 0) {
        if (origin_block_content >= 0 &&
            indent >= origin_block_content) next
        if (origin_block_content < 0 &&
            indent > origin_block_indent) {
          origin_block_content = indent; next
        }
        origin_block_indent = -1; origin_block_content = -1
      }
      # 引号/flow 续行惰性同顶层 origin
      # （第六十轮 M-2）
      if (origin_bk_buf != "") {
        if (mode == "origin") print line
        origin_bk_buf = origin_bk_buf "\n" line
        subtree_flow_closed = -1
        if (balance(origin_bk_buf) <= 0 && !B_QUOTE) {
          if (has_merge_key(origin_bk_buf) ||
              flow_escaped_key(origin_bk_buf) ||
              flow_explicit_split(origin_bk_buf))
            mark("origin-indirect")
          origin_bk_buf = ""
        }
        next
      }
      if (subtree_flow_closed >= 0 &&
          indent > subtree_flow_closed) {
        mark("flow-trailing")
        next
      }
      subtree_flow_closed = -1
      if (origin_child_indent < 0)
        origin_child_indent = indent
      if (origin_subtree_indirect(content, indent,
            origin_child_indent))
        mark("origin-indirect")
      if (mode == "origin") print line
      # block 武装同顶层 origin（第五十八轮
      # M-1）：bk_parse 文法 + prev-key 父列。
      BK_PREV_KEY = origin_prev_key
      BK_PREV_KIND = origin_prev_kind
      BK_PREV_DASH = origin_prev_dash
      BK_CTX_KIND = origin_ctx_kind
      BK_CTX_COL = origin_ctx_col
      BK_CTX_DASH = origin_ctx_dash
      BK_STACK = origin_stack
      bk_line = strip_comments(line)
      bk_armed = bk_parse(bk_line)
      bk_next_state()
      if (BK_BLOCK_CTX) mark("block-context")
      origin_prev_key = BK_PREV_KEY
      origin_prev_kind = BK_PREV_KIND
      origin_prev_dash = BK_PREV_DASH
      origin_ctx_kind = BK_CTX_KIND
      origin_ctx_col = BK_CTX_COL
      origin_ctx_dash = BK_CTX_DASH
      origin_stack = BK_STACK
      bk_unclosed = (!bk_armed &&
        (balance(line) > 0 || B_QUOTE))
      if (bk_armed) {
        origin_block_indent = BK_PARENT
        origin_block_content = (BK_DIGIT > 0 ?
          BK_PARENT + BK_DIGIT : -1)
      } else {
        if (key_of(content)) {
          d = flow_value_depth(K_REST)
          if (d > 0) {
            mark("entry-crossline-flow")
            item_skip_depth = d
            item_flow_buf = K_REST
            subtree_flow_closed = indent
          } else if (flow_closed_value(K_REST))
            subtree_flow_closed = indent
        } else {
          d = flow_value_depth(content)
          if (d > 0) {
            mark("entry-crossline-flow")
            item_skip_depth = d
            item_flow_buf = content
            subtree_flow_closed = indent
          } else if (flow_closed_value(content))
            subtree_flow_closed = indent
        }
        if (bk_unclosed && item_skip_depth == 0)
          origin_bk_buf = line
      }
    }
    next
  }
}
# parse complete {...} entries found in a partial flow line
function flow_array_partial(s,   i, c, nxt, depth, start, in_s, in_d, esc, scalar_start, prefix, prefix_angle, prev_sig) {
  depth = 0; start = 0; in_s = 0; in_d = 0; esc = 0
  scalar_start = 1; prefix = 0; prefix_angle = 0
  prev_sig = ""
  for (i = 1; i <= length(s); i++) {
    c = substr(s, i, 1)
    nxt = substr(s, i + 1, 1)
    if (in_d) {
      if (esc) esc = 0
      else if (c == "\\") esc = 1
      else if (c == "\"") { in_d = 0; scalar_start = 0 }
      if (c != " " && c != "\t") prev_sig = c
      continue
    }
    if (in_s) {
      if (c == "\x27") {
        if (nxt == "\x27") { i++; prev_sig = c }
        else { in_s = 0; scalar_start = 0; prev_sig = c }
      } else if (c != " " && c != "\t") prev_sig = c
      continue
    }
    if (prefix) {
      if (prefix_angle) {
        if (c == ">") prefix_angle = 0
        prev_sig = c
        continue
      }
      if (c == " " || c == "\t") {
        prefix = 0; scalar_start = 1
        continue
      }
      if (c != "{" && c != "[" && c != "," &&
          c != "}" && c != "]") {
        prev_sig = c
        continue
      }
      prefix = 0; scalar_start = 1
    }
    if ((c == "\"" || c == "\x27") && scalar_start) {
      if (c == "\"") in_d = 1; else in_s = 1
      scalar_start = 0; prev_sig = c; continue
    }
    if ((c == "&" || c == "!") && scalar_start) {
      prefix = 1; scalar_start = 0
      prefix_angle = (c == "!" && nxt == "<"); prev_sig = c; continue
    }
    if (c == "{") {
      if (depth == 0) start = i
      depth++; scalar_start = 1
    } else if (c == "}") {
      depth--; scalar_start = 0
      if (depth == 0 && start > 0) {
        flow_entry(substr(s, start, i - start + 1))
        start = 0
      }
    } else if (c == "[" || c == ",") scalar_start = 1
    else if (c == "]") scalar_start = 0
    else if (c == ":") {
      if (nxt == "" || nxt == " " || nxt == "\t" ||
          nxt == "," || nxt == "}" || nxt == "]" ||
          prev_sig == "\"" || prev_sig == "\x27" ||
          prev_sig == "}" || prev_sig == "]")
        scalar_start = 1
      else scalar_start = 0
    } else if (c == "?" || c == "-") {
      if (scalar_start &&
          (nxt == "" || nxt == " " || nxt == "\t" ||
           c == "?"))
        scalar_start = 1
      else scalar_start = 0
    } else if (c != " " && c != "\t") scalar_start = 0
    if (c != " " && c != "\t") prev_sig = c
  }
}
END {
  # 顶层 originRequest flow 未闭合 EOF（第
  # 五十二轮低危）：此前续行被吞、分类器
  # 假干净，add 可静默丢被吞 ingress 段
  if (top_origin_skip_depth > 0) mark("origin-indirect")
  if (top_origin_bk_buf != "" || origin_bk_buf != "")
    mark("origin-indirect")
  # 跨行 ingress flow 未闭合 EOF（第五十四
  # 轮低危）：续行被吞不假干净
  if (in_ingress_flow) mark("entry-crossline-flow")
  if (flow_buf_kind == "root" && flow_buf != "") {
    if (balance(flow_buf) > 0 || B_QUOTE)
      mark("origin-indirect")
    flow_root(flow_buf)
  }
  emit_entry()
}
  ' "$conf"
}

# tsm_tunnel_ingress_parse 配置文件 -> TSV：hostname \t service
# 白名单内以白名单解析为准（引号值精确解码）；
# 白名单外回退既有段感知扫描作纵深提取（危险
# 路由/面板命中仍可识别），但分类器已拒绝，
# 提取结果不得当干净结论。
tsm_tunnel_ingress_parse() {
  local entries kind host svc
  if entries=$(_tsm_tunnel_whitelist_entries "$1"); then
    while IFS=$'\t' read -r kind _ host _ svc _ _; do
      [[ $kind == entry ]] || continue
      printf '%s\t%s\n' "$host" "$svc"
    done <<<"$entries"
    return 0
  fi
  _tsm_tunnel_ingress_scan routes "$1"
}

# tsm_tunnel_ingress_orphans 配置文件 -> TSV：service \t path
# 无 hostname 的条目（catch-all/path-only）单独列出。
# 白名单内只有末项 catch-all http_status:404。
tsm_tunnel_ingress_orphans() {
  local entries kind svc
  if entries=$(_tsm_tunnel_whitelist_entries "$1"); then
    while IFS=$'\t' read -r kind _ svc; do
      [[ $kind == catchall ]] || continue
      printf '%s\t%s\n' "$svc" ""
    done <<<"$entries"
    return 0
  fi
  _tsm_tunnel_ingress_scan orphans "$1"
}

# ingress 段集文本（分类器/计数同口径）：顶层键
# 裸行 + ingress 段条目/字段行，惰性他段内容
# 不入集。
_tsm_tunnel_ingress_body() {
  _tsm_tunnel_ingress_scan body "$1"
}

# ingress 条目与顶层 originRequest 子树文本
# （第四十九轮低危惰性模式键、第五十一轮附
# 带顶层）：模式键检测只查真实条目/顶层
# originRequest，他段/block scalar/引号字
# 符串内的 bastionMode/proxyType 是惰性文本，
# 不误报降级。键名大小写不敏感（第五十轮低
# 危：cloudflared YAML 字段匹配不分大小写，
# OriginRequest/ORIGINREQUEST 变体下模式键
# 同样生效，检测同口径认）。
_tsm_tunnel_ingress_origin_body() {
  _tsm_tunnel_ingress_scan origin "$1"
}

# 整段引号感知注释剥离（第五十五轮同根、
# 第五十六轮 M-1/M-3）：分类器段集/hostname
# 计数/模式键检测此前逐行剥注释且每行重置
# 引号状态，跨行引号标量闭合行（空格+# 开
# 头）整行当注释删，闭合行后 proxyType/
# bastionMode/合并键/转义键被吞四门假干净。
# 改对整段输入做引号感知剥离：引号/flow 深
# 度/scalar_start 状态跨行保持，闭合行 # 是
# 引号内容不剥、其后模式键可见；正常跨行
# 引号 note 含 # 与模式字样仍在引号内不误
# 杀。口径与扫描器 strip_comments 一致：
# 引号只在真标量起始位置打开（第五十六轮
# M-3：平标量中段指示符 a- "b、a{ "b、a, "b、
# a? "b、hello - "x、a-"b、a:"b 不置位，
# 中段引号字面、其后 # 是注释；键值分隔冒
# 号/序列显式指示符/锚点标签前缀/flow 分隔
# 后才是起始）、单引号双写、双引号转义、
# 平标量撇号/URL fragment 不剥；注释起始须
# 行首或空白/flow 指示符/闭引号之后，注释
# 内容整行删、换行与剥离前状态保留。
# 第五十七轮 M-1′：block scalar 内容行整
# 行空白化（见 bk_parse），内容内未闭合
# 引号/模式字样不误开引号、不进下游判定；
# block 结束后真键/模式键正常处理。
_tsm_tunnel_strip_comments() { # [block|segment]
  # block=整文件（内容行空白化）；segment=
  # 扫描器段集（body/origin，block 内容已
  # 由扫描器剔除，段内均为真行，不再二次
  # 按缩进空白化，否则内容剔除后的中间缩
  # 进真模式键/下一段 origin 行会被误当首
  # 内容行藏匿，第五十七轮 M-1′）。
  LC_ALL=C awk -v strip_mode="${1:-block}" '
    # block scalar 头识别（第五十七轮 M-1′）：
    # 只认块式上下文行首形态——键: 头 / 序列
    # 项键: 头 / - 头 / 裸头（父键空值续行）/
    # 显式键冒号行头，头为 |/> + chomping/
    # 显式缩进数字（两序），锚点/标签（含
    # verbatim）前缀任意组合，注释尾随已剥。
    # flow 内非法 block 头（{note: |, ...}）
    # 行首非此形态且深度>0 时不武装，后续
    # 模式键不被跳过藏匿；假头（|x/|0/|10/
    # >+-/|#c）不认。父缩进=键列（序列项键
    # 列含 dash 前缀，裸头取父键列），显式
    # 数字定内容缩进=父+数字，自动形态由首
    # 非空内容行定；内容行整行空白化不参与
    # 引号/注释/flow 状态与下游 grep，缩进
    # 不足（<=父或介于父与内容缩进之间）的
    # 行是真键/非法行，结束 block 正常处理。
    # block scalar 头识别（第五十九/六十轮）：
    # 三份 bk_parse 同文法同上下文状态机——
    # 裸头父列取 prev-key 且同列合法（ind>=
    # prev 武装，内容自动缩进>父列/显式数字
    # 定列，真兄弟键仍可见）；其余头形（键头
    # 各键形/seqkey/dash 头/双 dash/冒号头）
    # 武装加上下文守卫：非空标量/flow 闭合/
    # 引号/序列非空项/裸标量节点之后更深缩
    # 进头形不武装，dedent 到非祖先中间列
    # 头形同不武装（祖先帧栈，第六十轮
    # M-1），内容保持可见 fail-closed
    # （整文件剥离另打 block-context 标记进
    # 分类器）；兄弟同列键头、空值键下嵌套、
    # 序列兄弟 dash 头、plain/引号多行续行后
    # 兄弟头、flow 闭合后兄弟头不误杀。伪空
    # 值键（非空标量续行位置的空值键形，A15）
    # 不置 prev，同列裸头不武装。双锚点/双标
    # 签属性（&a &b 独占/前缀/值）非法，prev
    # 收紧且上下文毒化后续头形不武装。头为
    # |/> + chomping/显式缩进数字（两序），
    # 锚点/标签（含 verbatim）各至多一枚，
    # 调用方先剥行尾注释；假头不认。父缩进
    # =键列（序列项键列含 dash 前缀，-头取
    # 末 dash 列，裸头取 prev-key 列）。
    function bk_trim(v) { gsub(/^[ \r\n]+|[ \r\n]+$/, "", v); return v }
    function bk_strip_prefixes(t,   seen_a, seen_t, tok) {
      while (match(t, /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^ \t{}\[\],]*)[ ]+/)) {
        tok = substr(t, 1, 1)
        if (tok == "&") { if (seen_a) BK_DUPPROP = 1; seen_a = 1 }
        else { if (seen_t) BK_DUPPROP = 1; seen_t = 1 }
        t = substr(t, RLENGTH + 1)
      }
      return t
    }
    function bk_prefix_alone(t,   u, seen_a, seen_t, tok) {
      u = bk_trim(t)
      if (u == "") return 0
      while (u != "") {
        if (!match(u, /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^ \t{}\[\],]*)([ ]+|$)/))
          return 0
        tok = substr(u, 1, 1)
        if (tok == "&") {
          if (seen_a) { BK_DUPPROP = 1; return 0 }
          seen_a = 1
        } else {
          if (seen_t) { BK_DUPPROP = 1; return 0 }
          seen_t = 1
        }
        u = substr(u, RLENGTH + 1)
      }
      return 1
    }
    function bk_head_digit(t,   u) {
      u = bk_trim(bk_strip_prefixes(bk_trim(t)))
      if (u !~ /^[>|]([+-][1-9]?|[1-9][+-]?)?$/) return -1
      if (substr(u, 2, 1) ~ /[1-9]/) return substr(u, 2, 1) + 0
      if (substr(u, 3, 1) ~ /[1-9]/) return substr(u, 3, 1) + 0
      return 0
    }
    # 上下文守卫（第六十轮 M-1）：BK_STACK 为
    # 祖先帧栈（kind,col,open 以 ; 连接；kind
    # 1=键 2=序列 dash 4=裸节点，seqkey 占
    # dash+键两帧，嵌套 dash 逐帧），合法位置
    # 只有三类：与某祖先帧同类同列的兄弟/
    # dedent、空值帧（open）的子节点（列更深，
    # 序列子节点可与父键同列 indentless）、
    # 裸标量同列续行。非空节点后 dedent 到非
    # 祖先中间列、或与祖先列同列但形态不合
    # （dash 列键头/键列 dash 头）一律续行位
    # 置：头形不武装、伪空值不置 prev、节点不
    # 替换栈，整文件剥离打 block-context 标记。
    # 更深于叶节点的行同为续行位置（plain 续
    # 行/伪空值/伪节点）不替换栈。form 1=键
    # 2=seqkey 3=dash 4=裸头 5=冒号头 6=裸
    # 标量行；a=行首列（dash/键/显式键列）。
    function bk_stack_n(   frames) {
      if (BK_STACK == "") return 0
      return split(BK_STACK, frames, ";")
    }
    function bk_stack_deepest(field,   n, frames, f) {
      if (BK_STACK == "") return -1
      n = split(BK_STACK, frames, ";")
      split(frames[n], f, ",")
      return f[field] + 0
    }
    function bk_stack_match(form, a,   n, i, frames, f, idx) {
      idx = -1
      if (BK_STACK == "") return -1
      n = split(BK_STACK, frames, ";")
      for (i = 1; i <= n; i++) {
        split(frames[i], f, ",")
        if (f[2] + 0 != a) continue
        if (form == 1 && f[1] == 1) idx = i
        else if ((form == 2 || form == 3) && f[1] == 2) idx = i
        else if (form == 5 && (f[1] == 1 || f[1] == 2)) idx = i
        else if (form == 6 && f[1] == 4) idx = i
      }
      return idx
    }
    function bk_stack_child(form, a,   kind, col) {
      kind = bk_stack_deepest(1); col = bk_stack_deepest(2)
      if (kind < 0 || !bk_stack_deepest(3)) return 0
      if (form == 2 || form == 3)
        return (a > col || (kind == 1 && a == col))
      return (a > col)
    }
    function bk_ctx_blocks(form, a, k) {
      if (form == 4 || BK_STACK == "") return 0
      if (bk_stack_match(form, a) >= 0) return 0
      if (bk_stack_child(form, a)) return 0
      return 1
    }
    function bk_stack_push(kind, col, open) {
      BK_STACK = BK_STACK (BK_STACK == "" ? "" : ";") \
        kind "," col "," open
    }
    function bk_stack_truncate(idx,   n, i, frames, out) {
      out = ""
      if (idx > 1) {
        n = split(BK_STACK, frames, ";")
        for (i = 1; i < idx && i <= n; i++)
          out = out (out == "" ? "" : ";") frames[i]
      }
      BK_STACK = out
    }
    function bk_push_frames(open,   n, i, chain) {
      if (BK_FORM == 2) {
        n = split(BK_DASH_CHAIN, chain, ",")
        for (i = 1; i <= n; i++) bk_stack_push(2, chain[i] + 0, 0)
        bk_stack_push(1, (BK_EXPLICIT_COL >= 0 ?
          BK_EXPLICIT_COL : BK_NODE_COL), open)
      } else if (BK_FORM == 3) {
        n = split(BK_DASH_CHAIN, chain, ",")
        for (i = 1; i <= n; i++)
          bk_stack_push(2, chain[i] + 0,
            (open && i == n && BK_KEYCOL == chain[i] + 0) ? 1 : 0)
        if (open && BK_KEYCOL > chain[n] + 0)
          bk_stack_push(2, BK_KEYCOL, 1)
      } else if (BK_FORM == 1) {
        bk_stack_push(1, (BK_EXPLICIT_COL >= 0 ?
          BK_EXPLICIT_COL : BK_NODE_COL), open)
      } else if (BK_FORM == 5) {
        bk_stack_push(BK_NODE_KIND, BK_NODE_COL, open)
      } else if (BK_FORM == 6) {
        bk_stack_push(4, BK_IND, 0)
      }
    }
    function bk_parse(line,   ind, rest, col, dash_parent, t, d, i, c, key) {
      BK_PARENT = -1; BK_DIGIT = -1; BK_KEYCOL = -1; BK_EMPTY = 0
      BK_FORM = 0; BK_NODE_KIND = 0; BK_NODE_COL = -1
      BK_NODE_DASH = -1; BK_KEEP = 0; BK_CLEAR = 0
      BK_BLOCKED = 0; BK_BLOCK_CTX = 0
      BK_HEAD_ARMED = 0; BK_DUPPROP = 0
      BK_PREV_NEW_KIND = 0; BK_PREV_NEW_DASH = -1
      BK_IND = -1; BK_DASH_CHAIN = ""; BK_EXPLICIT_COL = -1
      sub(/\r$/, "", line)
      ind = 0
      while (substr(line, ind + 1, 1) == " ") ind++
      BK_IND = ind
      rest = substr(line, ind + 1)
      if (rest == "" || substr(rest, 1, 1) == "#") {
        BK_KEEP = 1; return 0
      }
      if (substr(rest, 1, 1) == "\t") return 0
      t = bk_trim(rest)
      if (t == "---" || t == "...") { BK_CLEAR = 1; return 0 }
      if (bk_prefix_alone(rest)) { BK_KEEP = 1; return 0 }
      if (rest == "-") {
        BK_DASH_CHAIN = ind
        BK_EMPTY = 1; BK_FORM = 3; BK_KEYCOL = ind
        BK_NODE_COL = ind; BK_NODE_DASH = ind
        BK_PREV_NEW_KIND = 2; BK_PREV_NEW_DASH = ind
        return 0
      }
      col = ind; dash_parent = -1
      while (rest ~ /^-[ ]+/) {
        BK_DASH_CHAIN = BK_DASH_CHAIN \
          (BK_DASH_CHAIN == "" ? "" : ",") col
        dash_parent = col
        match(rest, /^-[ ]+/)
        col += RLENGTH; rest = substr(rest, RLENGTH + 1)
      }
      if (dash_parent >= 0) {
        d = bk_head_digit(rest)
        if (d >= 0) {
          BK_FORM = 3; BK_NODE_KIND = 2
          BK_NODE_COL = dash_parent; BK_NODE_DASH = dash_parent
          if (BK_DUPPROP || bk_ctx_blocks(3, ind, col)) {
            BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
          }
          BK_PARENT = dash_parent; BK_DIGIT = d
          BK_HEAD_ARMED = 1; return 1
        }
        if (rest == "" || rest == "-" || bk_prefix_alone(rest)) {
          BK_EMPTY = 1; BK_FORM = 3
          BK_KEYCOL = (rest == "-" ? col : dash_parent)
          BK_NODE_COL = ind; BK_NODE_DASH = dash_parent
          BK_PREV_NEW_KIND = 2; BK_PREV_NEW_DASH = BK_KEYCOL
          return 0
        }
      }
      if (rest ~ /^\?[ ]+/) {
        BK_EXPLICIT_COL = col
        match(rest, /^\?[ ]+/)
        col += RLENGTH; rest = substr(rest, RLENGTH + 1)
      }
      if (rest ~ /^:[ ]+/ || rest == ":") {
        t = rest; sub(/^:[ ]*/, "", t)
        BK_FORM = 5
        BK_NODE_KIND = (dash_parent >= 0 ? 2 : 1)
        BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
        BK_NODE_DASH = dash_parent
        d = bk_head_digit(t)
        if (d >= 0) {
          if (BK_DUPPROP || bk_ctx_blocks(5, ind, col)) {
            BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
          }
          BK_PARENT = ind; BK_DIGIT = d
          BK_HEAD_ARMED = 1; return 1
        }
        if (t == "" || bk_prefix_alone(t)) {
          BK_EMPTY = 1; BK_KEYCOL = ind
          BK_PREV_NEW_KIND = BK_NODE_KIND
          BK_PREV_NEW_DASH = dash_parent
        }
        return 0
      }
      d = bk_head_digit(rest)
      if (d >= 0) {
        BK_FORM = 4
        if (BK_DUPPROP) {
          BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
        }
        if (BK_PREV_KEY < 0 || ind < BK_PREV_KEY) {
          BK_BLOCKED = 1
          if (BK_CTX_KIND > 0) BK_BLOCK_CTX = 1
          return 0
        }
        BK_PARENT = BK_PREV_KEY; BK_DIGIT = d
        BK_HEAD_ARMED = 1
        BK_NODE_KIND = (BK_PREV_KIND > 0 ? BK_PREV_KIND : 1)
        BK_NODE_COL = BK_PREV_KEY; BK_NODE_DASH = BK_PREV_DASH
        return 1
      }
      t = bk_strip_prefixes(rest)
      if (t ~ /^"/) {
        if (!match(t, /^"([^"\\]|\\.)*"/)) {
          BK_FORM = (dash_parent >= 0 ? 3 : 6)
          BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
          BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
          BK_NODE_DASH = dash_parent; return 0
        }
        t = substr(t, RLENGTH + 1)
      } else if (t ~ /^\x27/) {
        if (!match(t, /^\x27([^\x27]|\x27\x27)*\x27/)) {
          BK_FORM = (dash_parent >= 0 ? 3 : 6)
          BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
          BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
          BK_NODE_DASH = dash_parent; return 0
        }
        t = substr(t, RLENGTH + 1)
      } else {
        d = 0
        for (i = 1; i <= length(t); i++) {
          c = substr(t, i, 1)
          if (c == "\t") break
          if (c == ":" &&
              (i == length(t) || substr(t, i + 1, 1) == " ")) {
            d = i; break
          }
        }
        if (d > 0) {
          key = bk_trim(substr(t, 1, d - 1))
          if (key == "" || key ~ /#/ ||
              substr(key, 1, 1) ~ /[{}[\],&*!|>\x27"%@`]/)
            d = 0
        }
        if (d == 0) {
          BK_FORM = (dash_parent >= 0 ? 3 : 6)
          BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
          BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
          BK_NODE_DASH = dash_parent; return 0
        }
        t = substr(t, d)
      }
      sub(/^[ ]+/, "", t)
      if (substr(t, 1, 1) != ":") {
        BK_FORM = (dash_parent >= 0 ? 3 : 6)
        BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
        BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
        BK_NODE_DASH = dash_parent; return 0
      }
      t = substr(t, 2)
      BK_FORM = (dash_parent >= 0 ? 2 : 1)
      BK_KEYCOL = col
      BK_NODE_KIND = (dash_parent >= 0 ? 3 : 1)
      BK_NODE_COL = col; BK_NODE_DASH = dash_parent
      if (t != "" && t !~ /^[ ]/) {
        BK_FORM = (dash_parent >= 0 ? 3 : 6)
        BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
        BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
        BK_NODE_DASH = dash_parent; BK_KEYCOL = -1
        return 0
      }
      t = bk_trim(t)
      if (t == "" || bk_prefix_alone(t)) {
        BK_EMPTY = 1
        BK_PREV_NEW_KIND = BK_NODE_KIND
        BK_PREV_NEW_DASH = dash_parent
        return 0
      }
      d = bk_head_digit(t)
      if (d >= 0) {
        if (BK_DUPPROP ||
            bk_ctx_blocks(BK_FORM, ind, col)) {
          BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
        }
        BK_PARENT = col; BK_DIGIT = d
        BK_HEAD_ARMED = 1; return 1
      }
      return 0
    }
    # 上下文状态转移（第五十九/六十轮）：合法
    # 位置（兄弟/dedent 帧匹配或空值帧子节点）
    # 截栈到匹配帧并压入本行帧，空值帧 open
    # 供子节点、非空/武装头叶帧；续行位置
    # （更深伪行/中间列/同列异形）保持祖先栈
    # 不置 prev，中间列与同列异形打
    # block-context；注释/空行/单属性独占行
    # 保持；文档标记清栈；双属性毒化整栈。
    # 裸头替换最深空值帧为叶帧。
    function bk_next_state(   idx) {
      if (BK_DUPPROP) {
        BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
        BK_CTX_KIND = 4; BK_CTX_COL = -1; BK_CTX_DASH = -1
        BK_STACK = "4,-1,0"
        return
      }
      if (BK_KEEP) return
      if (BK_CLEAR) {
        BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
        BK_CTX_KIND = 0; BK_CTX_COL = -1; BK_CTX_DASH = -1
        BK_STACK = ""
        return
      }
      if (BK_BLOCKED || BK_FORM == 0) { BK_PREV_KEY = -1; return }
      if (bk_ctx_blocks(BK_FORM, BK_IND, BK_NODE_COL)) {
        BK_PREV_KEY = -1
        if (BK_IND <= bk_stack_deepest(2)) BK_BLOCK_CTX = 1
        return
      }
      if (BK_FORM == 4) {
        idx = bk_stack_n()
        if (idx > 0) bk_stack_truncate(idx)
        bk_stack_push(BK_NODE_KIND == 3 ? 1 : BK_NODE_KIND,
          BK_NODE_COL, 0)
      } else {
        idx = bk_stack_match(BK_FORM, BK_IND)
        if (idx >= 0) bk_stack_truncate(idx)
        bk_push_frames(BK_EMPTY ? 1 : 0)
      }
      BK_CTX_KIND = BK_NODE_KIND; BK_CTX_COL = BK_NODE_COL
      BK_CTX_DASH = BK_NODE_DASH
      if (BK_EMPTY) {
        BK_PREV_KEY = BK_KEYCOL
        BK_PREV_KIND = BK_PREV_NEW_KIND
        BK_PREV_DASH = BK_PREV_NEW_DASH
      } else {
        BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
      }
    }
    BEGIN {
      in_s = 0; in_d = 0; esc = 0; depth = 0
      scalar_start = 1; prefix = 0; prefix_angle = 0; prev_sig = ""
      BK_ARMED = 0; BK_PARENT = -1; BK_CONTENT = -1
      BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
      BK_CTX_KIND = 0; BK_CTX_COL = -1; BK_CTX_DASH = -1
      BK_STACK = ""
    }
    {
      line = $0
      if (BK_ARMED && strip_mode == "block") {
        if (line ~ /^[ \t\r]*$/) { print ""; next }
        ind = 0
        while (substr(line, ind + 1, 1) == " ") ind++
        if (BK_CONTENT >= 0 && ind >= BK_CONTENT) { print ""; next }
        if (BK_CONTENT < 0 && ind > BK_PARENT) {
          BK_CONTENT = ind; print ""; next
        }
        BK_ARMED = 0; BK_CONTENT = -1
        scalar_start = 1; prefix = 0; prefix_angle = 0
        prev_sig = ""; depth = 0; in_s = 0; in_d = 0; esc = 0
      }
      was_clean = (!in_s && !in_d && depth == 0)
      out = ""; prev = "\n"; comment_broke = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        nxt = substr(line, i + 1, 1)
        if (in_d) {
          out = out c
          if (esc) esc = 0
          else if (c == "\\") esc = 1
          else if (c == "\"") { in_d = 0; scalar_start = 0 }
          prev = c
          if (c != " " && c != "\t" && c != "\r") prev_sig = c
          continue
        }
        if (in_s) {
          out = out c
          if (c == "\x27") {
            if (nxt == "\x27") {
              out = out "\x27"; i++; prev = "\x27"; prev_sig = "\x27"
            } else {
              in_s = 0; scalar_start = 0; prev = c; prev_sig = c
            }
          } else {
            prev = c
            if (c != " " && c != "\t") prev_sig = c
          }
          continue
        }
        if (c == "#" &&
            (i == 1 || prev ~ /[ \t\r{}\[\],?"\x27]/)) {
          comment_broke = 1; prefix = 0
          break
        }
        out = out c
        if (prefix) {
          if (prefix_angle) {
            if (c == ">") prefix_angle = 0
            prev = c; prev_sig = c
            continue
          }
          if (c == " " || c == "\t") {
            prefix = 0; scalar_start = 1
            prev = c
            continue
          }
          if (c != "{" && c != "[" && c != "," &&
              c != "}" && c != "]") {
            prev = c; prev_sig = c
            continue
          }
          prefix = 0; scalar_start = 1
        }
        if ((c == "\"" || c == "\x27") && scalar_start) {
          if (c == "\"") in_d = 1; else in_s = 1
          scalar_start = 0
        } else if ((c == "&" || c == "!") && scalar_start) {
          prefix = 1; scalar_start = 0
          prefix_angle = (c == "!" && nxt == "<")
        } else if (c == "{" || c == "[") {
          if (scalar_start || depth > 0) {
            depth++; scalar_start = 1
          } else scalar_start = 0
        } else if (c == "}" || c == "]") {
          if (depth > 0) depth--
          scalar_start = 0
        } else if (c == ",") {
          scalar_start = (depth > 0)
        } else if (c == ":") {
          if (nxt == "" || nxt == " " || nxt == "\t" ||
              nxt == "\r" ||
              (depth > 0 &&
               (nxt == "," || nxt == "}" || nxt == "]")) ||
              prev_sig == "\"" || prev_sig == "\x27" ||
              prev_sig == "}" || prev_sig == "]")
            scalar_start = 1
          else scalar_start = 0
        } else if (c == "?" || c == "-") {
          if (scalar_start &&
              (nxt == "" || nxt == " " || nxt == "\t" ||
               nxt == "\r" ||
               (depth > 0 && c == "?")))
            scalar_start = 1
          else scalar_start = 0
        } else if (c != " " && c != "\t" && c != "\r")
          scalar_start = 0
        prev = c
        if (c != " " && c != "\t" && c != "\r") prev_sig = c
      }
      if (prefix && !prefix_angle && !comment_broke) {
        prefix = 0; scalar_start = 1
      }
      print out
      if (was_clean && strip_mode == "block") {
        # 上下文状态机整行推进（第五十九轮）：
        # 引号/flow 开启行亦置上下文，闭合后
        # 更深头形不武装；被挡头/双属性打标
        # 记进分类器 fail-closed。
        bk_armed = bk_parse(out)
        bk_next_state()
        if (BK_BLOCK_CTX || BK_DUPPROP)
          print "__tvm_unparsable__: block-context"
        if (bk_armed && !in_s && !in_d && depth == 0) {
          BK_ARMED = 1
          BK_CONTENT = (BK_DIGIT > 0 ? BK_PARENT + BK_DIGIT : -1)
        }
      } else if (bk_trim(out) != "") {
        BK_PREV_KEY = -1
      }
    }
  '
}

# service 主机/端口统一提取（第十四轮 13）：is_vaultwarden 与
# suspect_local_vw 共用同一口径。此前 is_vaultwarden 用
# ${svc##*:} 取端口，路径/查询串带冒号（http://127.0.0.1:8080
# /path:9999）即错位漏检；suspect 只认 localhost/127./[::1]，
# 0.0.0.0、十进制/八进制/十六进制回环、IPv4-mapped 回环、
# host.docker.internal、docker 网关、tailnet 地址全报正常。
# 输出：主机<TAB>端口（主机小写、去方括号与尾点；端口去
# 前导零）。只看 authority 段：路径/查询串/片段里的冒号与
# vaultwarden 字样不参与判定。
# 无显式端口时按 scheme 补默认端口（第十六轮中危 7）：
# http/ws=80、https/wss=443——cloudflared 实际连的就是默认
# 端口，此前 http://127.0.0.1（面板在 80）与 TSM_VW_PORTS
# 含 80/443 的 http://localhost 都漏检假干净。显式端口非法
# （含空端口、超范围、非数字）不补：配置写错与没写是两回事，
# 补了会捏造命中；裸 IPv6 不补（整段是主机，末组是否端口
# 本就不可判）；tcp/ssh 等无默认端口的 scheme 不补。
_tsm_tunnel_service_host_port() { # $1=service
  local svc=${1,,} scheme authority host port=""
  local explicit_port=0 bare_ipv6=0 rest
  case $svc in
    *://*)
      scheme=${svc%%://*}
      authority=${svc#*://}
      ;;
    # http_status:404 / hello_world / unix:/path 等非 URL
    # service 无主机端口，端口清单不得误命中其尾数。
    *) printf '\t\n'; return 0 ;;
  esac
  authority=${authority%%/*}
  authority=${authority%%\?*}
  authority=${authority%%#*}
  authority=${authority##*@}
  case $authority in
    \[*\]*)
      host=${authority#\[}
      host=${host%%\]*}
      rest=${authority##*\]}
      if [[ -n $rest ]]; then
        # ] 后有任何内容都算显式端口段（:8080 合法，
        # :abc / : / 垃圾后缀非法），非法不补默认端口。
        explicit_port=1
        port=${rest#:}
        [[ $rest == :* ]] || port=""
      fi
      ;;
    *:*.*:*|*:*:*)
      # 裸 IPv6（无方括号，URL 形态非法但配置可能如此写）：
      # 整段作主机，无端口可提取，不把末组当端口，也不补
      # 默认端口。
      host=$authority
      bare_ipv6=1
      ;;
    *:*)
      explicit_port=1
      host=${authority%%:*}
      port=${authority##*:}
      ;;
    *)
      host=$authority
      ;;
  esac
  host=${host%.}
  if ((explicit_port)); then
    # 端口规范化：08080 与 8080 同一端口；超长/超范围/非
    # 数字视为无端口，防算术溢出与清单误命中，且不补默认。
    if [[ $port =~ ^[0-9]+$ ]] && ((${#port} <= 10)); then
      port=$((10#$port))
      ((port >= 1 && port <= 65535)) || port=""
    else
      port=""
    fi
  elif ((bare_ipv6 == 0)) && [[ -n $host ]]; then
    case $scheme in
      http|ws) port=80 ;;
      https|wss) port=443 ;;
    esac
  fi
  printf '%s\t%s\n' "$host" "$port"
}

# inet_aton 形态 IPv4 解析（第十四轮 13）：cloudflared/Go
# 解析器与系统 resolver 认十进制单数（2130706433=127.0.0.1）、
# 八进制段（0177.0.0.1）、十六进制段（0x7f000001、0x7f.1）、
# 省略段（127.1、127.0.1）等形态，只认点分十进制会漏检。
# 成功输出 32 位地址整数，失败返回 1（按主机名处理）。
_tsm_tunnel_ipv4_aton() { # $1=主机
  local host=$1 part val
  local -a parts=() vals=()
  IFS=. read -ra parts <<<"$host"
  ((${#parts[@]} >= 1 && ${#parts[@]} <= 4)) || return 1
  for part in "${parts[@]}"; do
    case $part in
      0[xX][0-9a-fA-F]*)
        ((${#part} <= 10)) || return 1
        val=$((16#${part:2})) ;;
      0[0-9]*)
        # 八进制段含 8/9 是非法 inet_aton 形态，不当地址。
        [[ $part =~ ^0[0-7]+$ ]] || return 1
        ((${#part} <= 12)) || return 1
        val=$((8#$part)) ;;
      [0-9]*)
        [[ $part =~ ^[0-9]+$ ]] || return 1
        ((${#part} <= 10)) || return 1
        val=$((10#$part)) ;;
      *) return 1 ;;
    esac
    vals+=("$val")
  done
  # inet_aton 段宽语义：a.b.c.d 各 8 位；a.b.c 的 c 占 16 位；
  # a.b 的 b 占 24 位；单数占 32 位。超宽即非法形态。
  case ${#vals[@]} in
    1) ((vals[0] <= 4294967295)) || return 1
       printf '%s\n' "${vals[0]}" ;;
    2) ((vals[0] <= 255 && vals[1] <= 16777215)) || return 1
       printf '%s\n' $((vals[0] * 16777216 + vals[1])) ;;
    3) ((vals[0] <= 255 && vals[1] <= 255 && vals[2] <= 65535)) || return 1
       printf '%s\n' $((vals[0] * 16777216 + vals[1] * 65536 + vals[2])) ;;
    4) ((vals[0] <= 255 && vals[1] <= 255 && vals[2] <= 255 && vals[3] <= 255)) || return 1
       printf '%s\n' $((vals[0] * 16777216 + vals[1] * 65536 + vals[2] * 256 + vals[3])) ;;
  esac
}

# 32 位 IPv4 整数是否本地/内网可达面：回环 127/8、全零
# （0.0.0.0 本机）、tailnet 100.64/10、私网 10/8、172.16/12
# （含 docker 网关 172.17.0.1 等网桥地址）、192.168/16、
# 链路本地 169.254/16。指向这些地址的 8080 无法排除是
# 本机/内网 Vaultwarden。
_tsm_tunnel_ipv4_localish() { # $1=32 位整数
  local addr=$1 o1 o2
  o1=$((addr / 16777216))
  o2=$(((addr / 65536) % 256))
  if ((addr == 0 || o1 == 127 || o1 == 10 ||
       (o1 == 100 && o2 >= 64 && o2 <= 127) ||
       (o1 == 172 && o2 >= 16 && o2 <= 31) ||
       (o1 == 192 && o2 == 168) ||
       (o1 == 169 && o2 == 254))); then
    return 0
  fi
  return 1
}

# IPv6 主机是否本地/内网面：::1、::、fe80::/10、fc00::/7
# （含 tailnet fd7a:115c:a1e0::/48）、IPv4-mapped
# （::ffff:127.0.0.1、::ffff:7f00:1、展开式）按内嵌 IPv4
# 判定。展开 :: 与内嵌点分段后按 8 组判定，解析不了返回 1。
_tsm_tunnel_ipv6_localish() { # $1=主机（小写、无方括号）
  local host=${1%%\%*} left right group v4
  local -a lgroups=() rgroups=() groups=()
  # 末段内嵌点分 IPv4（mapped 形态）先换成两组十六进制，
  # 再展开 ::，避免补零位置错位。
  if [[ $host == *.* ]]; then
    v4=$(_tsm_tunnel_ipv4_aton "${host##*:}") || return 1
    host="${host%:*}:$(printf '%x:%x' $((v4 / 65536)) $((v4 % 65536)))"
  fi
  case $host in
    *::*)
      left=${host%%::*}
      right=${host#*::}
      [[ -n $left ]] && IFS=: read -ra lgroups <<<"$left"
      [[ -n $right ]] && IFS=: read -ra rgroups <<<"$right"
      ;;
    *)
      IFS=: read -ra lgroups <<<"$host"
      ;;
  esac
  local total=$((${#lgroups[@]} + ${#rgroups[@]}))
  ((total <= 8)) || return 1
  groups=("${lgroups[@]}")
  local i
  for ((i = total; i < 8; i++)); do groups+=("0"); done
  groups+=("${rgroups[@]}")
  ((${#groups[@]} == 8)) || return 1
  local -a vals=()
  for group in "${groups[@]}"; do
    [[ $group =~ ^[0-9a-f]{1,4}$ ]] || return 1
    vals+=($((16#$group)))
  done
  # ::1 回环、:: 未指定（本机）
  if ((vals[0] == 0 && vals[1] == 0 && vals[2] == 0 && vals[3] == 0 &&
       vals[4] == 0 && vals[5] == 0 && vals[6] == 0 &&
       (vals[7] == 0 || vals[7] == 1))); then
    return 0
  fi
  # IPv4-mapped ::ffff:a.b.c.d 按内嵌地址判定
  if ((vals[0] == 0 && vals[1] == 0 && vals[2] == 0 && vals[3] == 0 &&
       vals[4] == 0 && vals[5] == 65535)); then
    _tsm_tunnel_ipv4_localish $((vals[6] * 65536 + vals[7]))
    return $?
  fi
  # fe80::/10 链路本地、fc00::/7 ULA（含 tailnet）
  if ((vals[0] >= 0xfe80 && vals[0] <= 0xfebf)); then return 0; fi
  if ((vals[0] >= 0xfc00 && vals[0] <= 0xfdff)); then return 0; fi
  return 1
}

# service 主机是否本地/内网面（第十四轮 13）：localhost 及其
# 子域、host.docker.internal 等容器宿主名、单标签主机名
# （容器/内网服务名）、.local/.internal/.lan/.home.arpa
# 内网后缀、inet_aton 任意形态的本地/内网 IPv4、本地/内网
# IPv6。公网域名/IP 返回 1。
_tsm_tunnel_host_localish() { # $1=主机（小写）
  local host=$1 addr
  case $host in
    localhost|*.localhost|host.docker.internal|\
    gateway.docker.internal|host.containers.internal|\
    *.local|*.internal|*.lan|*.home.arpa) return 0 ;;
    # MagicDNS（第二十八轮中危）：*.ts.net 是
    # tailnet 内网名，ingress 指向它同指向 tailnet
    # 地址，面板端口/VW 8080 判定按内网面计，
    # 不当公网域名放行。裸 ts.net 不是设备名。
    *.ts.net) return 0 ;;
  esac
  if [[ $host == *:* ]]; then
    _tsm_tunnel_ipv6_localish "$host"
    return $?
  fi
  if addr=$(_tsm_tunnel_ipv4_aton "$host"); then
    _tsm_tunnel_ipv4_localish "$addr"
    return $?
  fi
  # 单标签主机名（无点）：容器名/内网短名，解析在本机或
  # 内网 DNS，不当公网域名放行。
  if [[ $host =~ ^[a-z0-9_-]+$ ]]; then
    return 0
  fi
  return 1
}

# unix socket service 的路径（第二十一轮中危 8）：
# service: unix:/run/1panel.sock 无主机/端口，host/port
# 提取返回空，此前 socket 路径里的身份字样不参与判定，
# 面板/Vaultwarden 经 unix socket 暴露报合规/正常。
# socket 路径本身即服务身份（无主机名段可看），含
# 1panel/vaultwarden/bitwarden 时按容器名同口径警告/
# 降级。输出小写路径，非 unix service 输出空；只认
# unix: 前缀（cloudflared 形态 unix:/path，容忍
# unix://path 与大小写），http 路径里的字样仍不算。
# 第二十二轮低危补分隔符/缩写变体：1-panel.sock
# （1 与 panel 间 [-_.] 分隔）与 vw.sock/bw.sock
# （与主机名/容器名判定已用的 vw/bw 缩写同口径）。
# 变体按 token 判定（路径按 /[-_.] 切分）：1 与
# panel 须相邻 token（21-panel、panel 单独出现不
# 命中），vw/bw 须为完整 token（可带数字后缀，
# preview/dev-web 等含字母序列不命中）。
_tsm_tunnel_unix_socket_path() { # $1=service
  # 前缀大小写不敏感、路径保留原大小写供符号
  # 链接解析（/tmp/tmp.XXX 类路径小写化即失效），
  # 输出前统一小写供名单判定。
  local svc=$1 lower=${1,,} path=""
  case $lower in
    unix://*) path=${svc:7} ;;
    unix+tls://*) path=${svc:11} ;;
    unix+tls:*) path=${svc:9} ;;
    unix:*) path=${svc:5} ;;
    *) printf '\n'; return 0 ;;
  esac
  # 高危 socket 路径解析（第二十八轮中危）：别名/
  # 符号链接/abstract/编码形态不许绕过名单。
  # abstract socket（@/name、%00name）剥前缀按
  # 名字判定；百分号编码逐字节解码（%64ocker、
  # %2frun%2fdocker.sock，大写 hex %2F 同样解码，
  # 第二十九轮中危 4）；. 与 .. 段词法归一；
  # 存在路径经 readlink -m 解析符号链接组件
  # （/run/app.sock -> /run/docker.sock 命中）。
  case $path in
    @*) path=${path#@} ;;
    %00*) path=${path#%00} ;;
  esac
  if [[ $path == *%* ]]; then
    local decoded="" i ch hex
    for ((i = 0; i < ${#path}; i++)); do
      ch=${path:i:1}
      if [[ $ch == % ]] && ((i + 2 < ${#path})); then
        hex=${path:i+1:2}
        if [[ $hex =~ ^[0-9a-fA-F]{2}$ ]]; then
          if [[ $hex == 00 ]]; then
            i=$((i + 2)); continue
          fi
          # shellcheck disable=SC2059
          decoded+=$(printf "\x$hex")
          i=$((i + 2)); continue
        fi
      fi
      decoded+=$ch
    done
    path=$decoded
  fi
  # 词法归一 . / .. / 重复斜杠（不依赖路径存在）
  local -a segs=() out_segs=()
  local seg joined=""
  IFS=/ read -ra segs <<<"$path"
  for seg in "${segs[@]}"; do
    case $seg in
      ''|.) ;;
      ..)
        if ((${#out_segs[@]} > 0)); then
          unset 'out_segs[${#out_segs[@]}-1]'
          out_segs=("${out_segs[@]}")
        fi
        ;;
      *) out_segs+=("$seg") ;;
    esac
  done
  for seg in "${out_segs[@]}"; do joined+="/$seg"; done
  [[ $path == /* ]] && path=${joined:-/}
  [[ $path == /* ]] || path=$joined
  path=${path#/}
  [[ -n $path ]] && path=/$path
  # 符号链接解析：路径或父组件存在时 readlink -m
  # 给出规范路径；解析结果与原路径都参与判定
  # （输出解析后路径，原名含身份字样时解析后
  # 仍含目录段 token 的情形由调用方名单覆盖；
  # 为不丢原身份，解析不同时输出两段拼接）。
  if [[ $path == /* ]] && tsm_have readlink; then
    local resolved
    resolved=$(readlink -m -- "$path" 2>/dev/null || true)
    if [[ -n $resolved && ${resolved,,} != "${path,,}" ]]; then
      # /var/run -> /run 是发行版标准别名，归一后
      # 与原路径等价，不拼接重复判定。
      if [[ /var${path,,} == "${resolved,,}" ||
            ${path,,} == /var${resolved,,} ]]; then
        path=$resolved
      else
        path="$path $resolved"
      fi
    fi
  fi
  printf '%s\n' "${path,,}"
}

# unix socket 路径是否面板身份（$1=小写 socket 路径）：
# 含 1panel 子串（既有口径）或 1/panel 相邻 token
# （1-panel.sock、my-1_panel.sock 等分隔符变体，
# panel 可带数字后缀如 1-panel2.sock）。
_tsm_tunnel_unix_sock_is_panel() {
  local sock=$1 prev="" token
  [[ -n $sock ]] || return 1
  [[ $sock == *1panel* ]] && return 0
  local -a tokens=()
  IFS='/-_.' read -ra tokens <<<"$sock"
  for token in "${tokens[@]}"; do
    if [[ $prev == 1 && $token =~ ^panel[0-9]*$ ]]; then
      return 0
    fi
    prev=$token
  done
  return 1
}

# unix socket 路径是否 Vaultwarden 缩写身份
# （$1=小写 socket 路径）：vw/bw 完整 token（可带
# 数字后缀），如 vw.sock、my-vw.sock、/run/vw/app.sock。
_tsm_tunnel_unix_sock_is_vw_abbr() {
  local sock=$1 token
  [[ -n $sock ]] || return 1
  local -a tokens=()
  IFS='/-_.' read -ra tokens <<<"$sock"
  for token in "${tokens[@]}"; do
    [[ $token =~ ^(vw|bw)[0-9]*$ ]] && return 0
  done
  return 1
}

# 高危 unix socket 名单（第二十七轮中危 10）：容器
# 运行时/虚拟化/系统控制面 socket 经隧道暴露等于
# 把宿主机控制权交给公网（docker.sock 可起特权
# 容器逃逸、libvirt 可控虚拟机、snapd/lxd/incus
# 可装/控系统、dbus/systemd private 是系统总线）。
# 整类按路径 token 判定（分隔符变体同口径），命中
# 输出类别名。普通应用 socket（blog.sock 等）不命中。
_tsm_tunnel_unix_sock_high_risk_label() { # 小写 socket 路径
  local sock=$1 token base
  [[ -n $sock ]] || return 1
  base=${sock##*/}
  case $base in
    system_bus_socket|multipass_socket)
      printf '系统控制面'; return 0 ;;
  esac
  local -a tokens=()
  IFS='/-_.' read -ra tokens <<<"$sock"
  for token in "${tokens[@]}"; do
    if [[ $token =~ ^(docker|dockerd|podman|containerd|crio|buildkit|buildkitd|nerdctl|kubelet)[0-9]*$ ]]; then
      printf '容器运行时'; return 0
    fi
    if [[ $token =~ ^(libvirt|qemu|kvm)[0-9]*$ ]]; then
      printf '虚拟化控制面'; return 0
    fi
    if [[ $token =~ ^(lxd|incus|snapd|multipass)[0-9]*$ ]]; then
      printf '系统容器/包管理控制面'; return 0
    fi
    if [[ $token =~ ^(dbus|systemd|tailscaled)[0-9]*$ ]]; then
      printf '系统控制面'; return 0
    fi
  done
  return 1
}

# 判断一条 ingress 是否疑似暴露 Vaultwarden：
# hostname 含 vault/bitwarden、service 主机名段含
# vaultwarden/bitwarden（容器名，如 http://vaultwarden:8080，
# 第八轮审计 9）、unix socket 路径含 vaultwarden/
# bitwarden（第二十一轮中危 8）或 vw/bw 缩写 token
# （vw.sock，第二十二轮低危），或 service 端口命中
# TSM_VW_PORTS。service 只看主机名段：http 路径/查询串
# 里出现 vaultwarden 不算，unix socket 路径是身份本身。
tsm_tunnel_is_vaultwarden() {
  local host=$1 svc=$2 port p svc_host sock
  case ${host,,} in
    *vault*|*bitwarden*|bw.*|*.bw.*) return 0 ;;
  esac
  IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
  case $svc_host in
    *vaultwarden*|*bitwarden*|vw|bw|vault|vw.*|bw.*) return 0 ;;
  esac
  sock=$(_tsm_tunnel_unix_socket_path "$svc")
  case $sock in
    *vaultwarden*|*bitwarden*|*vault[-_.]warden*|*bit[-_.]warden*)
      return 0 ;;
  esac
  _tsm_tunnel_unix_sock_is_vw_abbr "$sock" && return 0
  for p in ${TSM_VW_PORTS:-}; do
    [[ -n $port && $port == "$p" ]] && return 0
  done
  return 1
}

# 本地/内网型 Vaultwarden 的可查部分（第九轮低危、第十四轮
# 13）：未配置 TSM_VW_PORTS 时，本地/内网面主机（回环任意
# 形态、0.0.0.0、host.docker.internal、docker 网关、tailnet
# 地址、私网、容器短名等，见 _tsm_tunnel_host_localish）的
# 8080（Vaultwarden 容器默认端口）无法排除是 Vaultwarden，
# 报注意而非正常；已配置端口清单时以清单为准（命中由
# is_vaultwarden 报警告），不再猜测。$1=service。
tsm_tunnel_suspect_local_vw() {
  local svc=$1 svc_host port
  [[ -z ${TSM_VW_PORTS:-} ]] || return 1
  IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
  [[ $port == 8080 ]] || return 1
  _tsm_tunnel_host_localish "$svc_host"
}

# 配置是否含 NUL 字节（第二十轮低危）：含 NUL 时 grep 把
# 文件当二进制，只往 stderr 打 "binary file matches" 且
# stdout 为空，计数/正文被掏空后假干净；bash 命令替换
# 捕获含 NUL 输出还会打 warning 噪声。tr 删 NUL 后与原
# 文件 cmp，不等即含 NUL（中文注释等 UTF-8 字节不误报，
# 不用 [^[:print:]] 之类 locale 相关判据）。
_tsm_tunnel_conf_has_nul() { # $1=配置文件
  [[ -f $1 && -r $1 ]] || return 1
  ! tr -d '\000' <"$1" 2>/dev/null | cmp -s - "$1" 2>/dev/null
}

# 无法可靠解析的合法 YAML 形态检测（第八轮审计 8）：双引号键
# 转义（"host\u006eame"）、显式键（? hostname）、block scalar
# 值（hostname: >-）、大小写键（Hostname）等，解析器会静默
# 丢弃或捏造路由。命中输出形态名（空格分隔），无命中输出空；
# report 据此报无法判定，绝不把漏检条目当正常。注释先剥掉，
# 注释里提到这些写法不误报。含 NUL 字节（第二十轮低危）
# 直接计入无法判定，正文先删 NUL 再 grep -a，stderr 不
# 泄漏 binary file matches / 命令替换 warning 噪声。
tsm_tunnel_yaml_unparsable() {
  local conf=$1 body whole reasons=() k joined wl_problem
  # 白名单入口统一拒绝（OT 拍板）：白名单外
  # 形态先报行号+改法，既有 exotic 检测保留
  # 作纵深补充理由；全门经本分类器同口径。
  if wl_problem=$(_tsm_tunnel_whitelist_problem "$conf"); then
    reasons+=("白名单外形态（$wl_problem）")
  fi
  if _tsm_tunnel_conf_has_nul "$conf"; then
    reasons+=("含 NUL 字节")
  fi
  # 分类器与解析器同口径（第四十八轮 M-B′）：
  # hostname/service 形态只查真实 ingress 段集
  # （_tsm_tunnel_ingress_body），他段惰性文本
  # 里的大小写键/block scalar/锚点值不误报；
  # tab 缩进是整文件非法 YAML，仍查全文。
  # 不预删 # 开头行（第五十六轮 M-1）：跨行
  # 引号闭合行以 # 开头是引号内容，整段剥离
  # 状态机自行区分真注释与闭合行后键
  whole=$(tr -d '\000' <"$conf" 2>/dev/null |
    _tsm_tunnel_strip_comments || true)
  body=$(_tsm_tunnel_ingress_body "$conf" 2>/dev/null |
    tr -d '\000' | _tsm_tunnel_strip_comments segment || true)
  if grep -aqE '^[[:space:]]*ingress[[:space:]]*:[[:space:]]*\*[A-Za-z0-9_-]+' <<<"$body"; then
    reasons+=("ingress 别名值")
  fi
  # 条目/段键形态标记（第四十九轮 M-B）：扫描
  # 器 body 标记与解析同口径，别名/锚点/标签/
  # 标量/嵌套序列条目、段键大小写变体与重复
  # 段键一律无法判定。
  if grep -aqE '^__tvm_unparsable__: entry-' <<<"$body"; then
    reasons+=("ingress 条目形态（别名/锚点/标签/标量/嵌套序列/跨行flow）")
  fi
  if grep -aqE '^__tvm_unparsable__: section-case' <<<"$body"; then
    reasons+=("ingress 段键大小写变体")
  fi
  if grep -aqE '^__tvm_unparsable__: section-duplicate' <<<"$body"; then
    reasons+=("ingress 段键重复")
  fi
  if grep -aqE '^__tvm_unparsable__: section-value' <<<"$body"; then
    reasons+=("ingress 段值形态（锚点/标签/标量）")
  fi
  # originRequest 间接形态（第五十二轮 M）：
  # 别名/锚点+别名、子树合并键展开语义
  # 解析器不采信，模式键不可知无法判定。
  if grep -aqE '^__tvm_unparsable__: origin-indirect' <<<"$body"; then
    reasons+=("originRequest 间接形态（别名/合并键/未闭合或粘连 flow）")
  fi
  # 非法锚点名/flow 闭合尾随垃圾（第五十
  # 三轮 L-2）：扫描器标记同口径无法判定
  if grep -aqE '^__tvm_unparsable__: bad-anchor' <<<"$body"; then
    reasons+=("锚点名非法形态")
  fi
  if grep -aqE '^__tvm_unparsable__: flow-trailing' <<<"$body"; then
    reasons+=("flow 闭合后尾随垃圾")
  fi
  # block 头上下文非法（第五十九轮 M-2）：
  # 非空标量后更深头形/双属性整文件剥离
  # 打标记，内容可见且分类器无法判定。
  if grep -aqE '^__tvm_unparsable__: block-context' <<<"$whole"; then
    reasons+=("block scalar 头上下文非法（非空标量后更深头/双属性）")
  fi
  while IFS= read -r k; do
    case $k in
      hostname|service) ;;
      *)
        joined=" ${reasons[*]} "
        [[ $joined == *" 大小写键 "* ]] || reasons+=("大小写键")
        ;;
    esac
  done < <(grep -aoiE "[\"']?(hostname|service)[\"']?[[:space:]]*:" <<<"$body" |
    tr -d "\"' \t:" || true)
  if grep -aqE '^[[:space:]]*(-[[:space:]]+)?\?[[:space:]]' <<<"$body"; then
    reasons+=("显式键")
  fi
  # 缩进续行位置的转义键同样要认（第九轮审计 9）：条目以裸 "-"
  # 起行、键在下一行缩进时，行首是空格而非 "-"，旧正则漏检且
  # 解析器会把其 service 串到上一条路由上捏造正常行。
  # 锚点/标签/显式键修饰前缀后的转义键同样要认（第二十一轮
  # 中危 7）：块式 &a "\u0074oken":、flow 内
  # {? &a "\u0074oken": …} 此前前缀使「行首或 [{,] 后紧跟
  # 引号」的旧正则漏检，顶层 token 键被藏匿假干净。修饰符
  # 可任意组合重复（? &a / !!str / &a ? 等）。
  if grep -aqE '(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)(\?[[:space:]]*|(&[^[:space:],}]+|![^[:space:],}]+)[[:space:]]+)*"[^"]*\\[^"]*"[[:space:]]*:' <<<"$body"; then
    reasons+=("带转义的引号键")
  fi
  if grep -aqE "(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)(\?[[:space:]]*|(&[^[:space:],}]+|![^[:space:],}]+)[[:space:]]+)*'[^']*''[^']*'[[:space:]]*:" <<<"$body"; then
    reasons+=("带转义的引号键")
  fi
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*[>|]([+-][0-9]?|[0-9][+-]?)?[[:space:]]*$" <<<"$body"; then
    reasons+=("block scalar 值")
  fi
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*\"[^\"]*\\\\" <<<"$body"; then
    reasons+=("带转义的引号值")
  fi
  # 合并键含 flow 形态（第二十轮中危 12）：{<<: {token: …},
  # ingress: […]} 能把顶层路由键藏进被合并映射，块式
  # <<: 与 flow 内 [{,] 后的 <<: 一律无法判定。
  if grep -aqE '^[[:space:]]*(-[[:space:]]+)?(\?[[:space:]]*)?<<[[:space:]]*:' <<<"$body" ||
     grep -aqE '(^|[{,])[[:space:]]*(\?[[:space:]]*)?<<[[:space:]]*:' <<<"$body"; then
    reasons+=("合并键")
  fi
  # 锚点/标签单独占行尾、真值在下一行缩进续行时旧正则要求其后
  # 有空格而漏检（第九轮审计 9：hostname: &a 换行值被捏造成
  # 主机名 "&a" 报正常；service: &s、hostname: !!str 同理）。
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*((&[A-Za-z0-9_-]+|![^[:space:],}]*)([[:space:],}]|\$)|\\*[A-Za-z0-9_-])" <<<"$body"; then
    reasons+=("锚点/别名/标签值")
  fi
  # 值为空、真值在缩进续行（hostname: 换行缩进值）解析器取到
  # 空串会丢弃整条或串到相邻条目，必须报无法判定。
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]*([,}]|\$)" <<<"$body"; then
    reasons+=("值为空/续行")
  fi
  # 锚点/标签在键之前（- !!str hostname: x、- &a 占行尾后接
  # 缩进映射）与别名作键（*a: x），解析器同样认不出。
  if grep -aqiE "(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)(&[A-Za-z0-9_-]+|![^[:space:]]+)[[:space:]]+[\"']?(hostname|service)[\"']?[[:space:]]*:" <<<"$body" ||
     grep -aqE '^[[:space:]]*-[[:space:]]+(&[A-Za-z0-9_-]+|![^[:space:]]+)[[:space:]]*$' <<<"$body"; then
    reasons+=("锚点/标签键")
  fi
  if grep -aqE '(^[[:space:]]*(-[[:space:]]+)?|[{,][[:space:]]*)\*[A-Za-z0-9_-]+[[:space:]]*:' <<<"$body"; then
    reasons+=("别名键")
  fi
  # 引号值/键未在本行闭合（跨行引号标量）：解析器截断或丢弃。
  if grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]+\"[^\"]*\$" <<<"$body" ||
     grep -aqiE "[\"']?(hostname|service)[\"']?[[:space:]]*:[[:space:]]+'[^']*\$" <<<"$body" ||
     grep -aqE '^[[:space:]]*(-[[:space:]]+)?"[^"]*$' <<<"$body" ||
     grep -aqE "^[[:space:]]*(-[[:space:]]+)?'[^']*\$" <<<"$body"; then
    reasons+=("引号未闭合/跨行")
  fi
  # 平标量续行：hostname/service 值下一行是更深缩进的裸标量，
  # YAML 折叠拼接，解析器只取首行截断值。
  if awk '
    {
      line = $0
      indent = match(line, /[^ ]/) ? RSTART - 1 : length(line)
      stripped = substr(line, indent + 1)
      if (prev_hs && stripped != "" && indent > prev_indent &&
          stripped !~ /^[A-Za-z0-9_"'"'"'-]+[[:space:]]*:/ &&
          stripped !~ /^-([[:space:]]|$)/) found = 1
      prev_hs = 0
      if (line ~ /^[[:space:]]*(-[[:space:]]+)?["'"'"']?(hostname|service)["'"'"']?[[:space:]]*:[[:space:]]*[^[:space:]]/) {
        prev_hs = 1
        # 键的缩进：行首空格加可选 "- " 前缀
        rest = line
        sub(/^[[:space:]]*/, "", rest)
        prev_indent = length(line) - length(rest)
        if (rest ~ /^-[[:space:]]/) prev_indent += 2
      }
    }
    END { exit(found ? 0 : 1) }
  ' <<<"$body"; then
    reasons+=("标量续行")
  fi
  # tab 缩进（第十四轮低危）：YAML 禁止 tab 作缩进，cloudflared
  # 会拒绝整份配置；解析器 [[:space:]] 却认 tab，会把非法
  # 配置的路由当正常报出。行首空白含 tab、或 "- " 后 tab
  # 接键，一律报无法判定（注释已剥，注释里的 tab 不误报）。
  if grep -aqE "^[ ]*"$'\t' <<<"$whole" ||
     grep -aqE '^[[:space:]]*-[ ]*'$'\t' <<<"$whole"; then
    reasons+=("tab 缩进")
  fi
  # 同一条目内重复 hostname/service/path 键（第十四轮低危）：
  # YAML 重复映射键各解析器口径不一（报错/取首/取末），本
  # 解析器取末值——首个 service 指向 Vaultwarden、第二个
  # 指向无害服务时会被捏造成正常路由。块式按条目（"- " 起
  # 行）重置计数，flow 式按 {...} 段内计数，重复即无法判定。
  if awk '
    function key_of(line,   t) {
      t = line
      sub(/^[[:space:]]*(-[[:space:]]+)?/, "", t)
      sub(/^["\x27]/, "", t)
      if (t ~ /^hostname["\x27]?[[:space:]]*:/) return "hostname"
      if (t ~ /^service["\x27]?[[:space:]]*:/) return "service"
      if (t ~ /^path["\x27]?[[:space:]]*:/) return "path"
      return ""
    }
    function count_in(seg, key,   n, tmp) {
      tmp = seg
      n = gsub("(^|[,{[:space:]\"'"'"'])" key "[\"'"'"']?[[:space:]]*:", ":", tmp)
      return n
    }
    {
      line = $0
      if (line ~ /\{/ && line ~ /(hostname|service|path):/) {
        n = split(line, segs, /\}[[:space:]]*,[[:space:]]*\{/)
        for (i = 1; i <= n; i++) {
          if (count_in(segs[i], "hostname") > 1 ||
              count_in(segs[i], "service") > 1 ||
              count_in(segs[i], "path") > 1) found = 1
        }
        next
      }
      if (line ~ /^[[:space:]]*-[[:space:]]/ || line ~ /^[[:space:]]*-[[:space:]]*$/) {
        seen_hostname = 0; seen_service = 0; seen_path = 0
      }
      k = key_of(line)
      if (k == "hostname") { if (seen_hostname) found = 1; seen_hostname = 1 }
      else if (k == "service") { if (seen_service) found = 1; seen_service = 1 }
      else if (k == "path") { if (seen_path) found = 1; seen_path = 1 }
    }
    END { exit(found ? 0 : 1) }
  ' <<<"$body"; then
    reasons+=("重复键")
  fi
  if ((${#reasons[@]} > 0)); then
    printf '%s' "${reasons[*]}"
  fi
}

# 顶层路由/模式键检测（第十八轮低危、第十九轮中危 10/低危、
# 第二十轮中危 12/13）：顶层 url: 是单服务转发形态，
# token:/token-file: 是远程管理形态，warp-routing: 打开
# WARP 私网路由，bastion:/socks5:/hello-world:/
# quick-tunnel: 是 bastion/socks 代理或试用隧道模式——
# 与 ingress 并存时 ingress 都不是完整路由/可达面来源，
# 哪份生效语义未验，调用方一律降级无法判定，不把
# ingress 核对当完整结论。ingress service: bastion/
# socks-proxy/hello_world 与 originRequest bastionMode
# 同样绕过 ingress 路由，一并计入（见下方包装函数）。
# 顶层起始形态先分类（第二十轮中危 12）：剥 BOM 后认
# 块映射（首个键的缩进即顶层基准，统一缩进 1 空格等
# 同样认，基准以下的 dedent 行降级）、flow 映射（含
# 缩进 flow、锚点/标签前缀 &a {…} / !!map {…}、--- 后
# flow）、锚点/标签单独占行后接块映射；flow 合并键
# {<<: …}、根序列/标量、flow 未闭合、块映射中途出现
# flow 节点等无法归类形态输出 unclassified 降级无法
# 判定，不假干净。正常 cloudflared 块式配置（tunnel:/
# credentials-file:/ingress: 等列 0 键、ingress 序列与
# 顶层键同缩进）不误报。flow 平标量含撇号/引号
# （tunnel: abc'def）不进引号状态吞后续段：引号只在
# 标量起始位置（{[, 后、键值分隔冒号后、锚点/标签后）
# 打开。值为空/null/~ 不算存在（url: null 不降级口径
# 不变）；warp-routing 与模式键显式关闭不算存在：标量
# false/no/off、块式直接子键 enabled: false（只认直接
# 子键，foo.enabled: false 这类嵌套不算关闭，第二十轮
# 低危）、flow 内联 {enabled: false}（只认直接键）。
# 注释不计，缩进的同名键（ingress 条目内字段）不算
# 顶层。键名大小写不敏感（Token: 等保守计入）。
# 输出命中的键名（空格分隔，固定顺序，不含任何值，
# token 值绝不输出）；无命中输出空。
_tsm_tunnel_top_keys_scan() { # $1=配置文件
  local conf=$1
  [[ -f $conf && -r $conf ]] || return 1
  LC_ALL=C awk '
    function trim(v) { gsub(/^[[:space:]]+|[[:space:]]+$/, "", v); return v }
    function unquote(v,   q) {
      v = trim(v)
      if (length(v) >= 2) {
        q = substr(v, 1, 1)
        if ((q == "\"" || q == sq) && substr(v, length(v), 1) == q)
          v = substr(v, 2, length(v) - 2)
      }
      return trim(v)
    }
    function is_null(v) {
      v = unquote(v)
      return (v == "" || v == "null" || v == "Null" ||
              v == "NULL" || v == "~")
    }
    function is_bool_mode(k) {
      return (k == "warp-routing" || k == "bastion" ||
              k == "socks5" || k == "hello-world" ||
              k == "quick-tunnel")
    }
    function is_false_scalar(v) {
      v = tolower(unquote(v))
      return (v == "false" || v == "no" || v == "off")
    }
    # 引号感知注释剥离（第五十五轮同根、第
    # 五十六轮 M-1/M-3）：旧 sub 行式剥离截
    # 断引号值内 " # " 后整行，flow 根
    # {note: "a # b", url: ...} 顶层键藏匿；
    # 逐行重置状态又吞跨行引号闭合行后顶层
    # 键。改整文件状态化：引号/flow 深度/
    # scalar_start 跨行保持，口径与扫描器
    # strip_comments 一致（引号只在真标量起
    # 始位置打开，平标量中段指示符不置位，
    # 中段引号字面、其后 # 是注释）。顶层键
    # 值跨行 flow/引号未闭合时 cont_armed 置
    # 位，续行整行消费不误判无法归类（正常
    # 跨行 originRequest flow note 不误杀）；
    # 第五十七轮 M-1′：block scalar 内容行
    # 按 bk_parse 同口径整行跳过，其内未闭
    # 合引号不吞后续顶层键（此前缩进内容行
    # 冒号+空白置 scalar_start 引号误开，顶
    # 层行 cont_armed 误报 unclassified）。
    # block scalar 头识别与整段剥离 bk_parse
    # 同口径（第五十七轮 M-1′）：内容行整行
    # 空白化不更新引号状态、不置 cont_armed，
    # 内容内未闭合引号不吞后续顶层键；缩进
    # 不足行结束 block 正常判定，假头/flow
    # 内非法头不武装。
    # block scalar 头识别（第五十九/六十轮）：
    # 三份 bk_parse 同文法同上下文状态机——
    # 裸头父列取 prev-key 且同列合法（ind>=
    # prev 武装，内容自动缩进>父列/显式数字
    # 定列，真兄弟键仍可见）；其余头形（键头
    # 各键形/seqkey/dash 头/双 dash/冒号头）
    # 武装加上下文守卫：非空标量/flow 闭合/
    # 引号/序列非空项/裸标量节点之后更深缩
    # 进头形不武装，dedent 到非祖先中间列
    # 头形同不武装（祖先帧栈，第六十轮
    # M-1），内容保持可见 fail-closed
    # （整文件剥离另打 block-context 标记进
    # 分类器）；兄弟同列键头、空值键下嵌套、
    # 序列兄弟 dash 头、plain/引号多行续行后
    # 兄弟头、flow 闭合后兄弟头不误杀。伪空
    # 值键（非空标量续行位置的空值键形，A15）
    # 不置 prev，同列裸头不武装。双锚点/双标
    # 签属性（&a &b 独占/前缀/值）非法，prev
    # 收紧且上下文毒化后续头形不武装。头为
    # |/> + chomping/显式缩进数字（两序），
    # 锚点/标签（含 verbatim）各至多一枚，
    # 调用方先剥行尾注释；假头不认。父缩进
    # =键列（序列项键列含 dash 前缀，-头取
    # 末 dash 列，裸头取 prev-key 列）。
    function bk_trim(v) { gsub(/^[ \r\n]+|[ \r\n]+$/, "", v); return v }
    function bk_strip_prefixes(t,   seen_a, seen_t, tok) {
      while (match(t, /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^ \t{}\[\],]*)[ ]+/)) {
        tok = substr(t, 1, 1)
        if (tok == "&") { if (seen_a) BK_DUPPROP = 1; seen_a = 1 }
        else { if (seen_t) BK_DUPPROP = 1; seen_t = 1 }
        t = substr(t, RLENGTH + 1)
      }
      return t
    }
    function bk_prefix_alone(t,   u, seen_a, seen_t, tok) {
      u = bk_trim(t)
      if (u == "") return 0
      while (u != "") {
        if (!match(u, /^(&[A-Za-z0-9_-]+|!<[^>]*>|![^ \t{}\[\],]*)([ ]+|$)/))
          return 0
        tok = substr(u, 1, 1)
        if (tok == "&") {
          if (seen_a) { BK_DUPPROP = 1; return 0 }
          seen_a = 1
        } else {
          if (seen_t) { BK_DUPPROP = 1; return 0 }
          seen_t = 1
        }
        u = substr(u, RLENGTH + 1)
      }
      return 1
    }
    function bk_head_digit(t,   u) {
      u = bk_trim(bk_strip_prefixes(bk_trim(t)))
      if (u !~ /^[>|]([+-][1-9]?|[1-9][+-]?)?$/) return -1
      if (substr(u, 2, 1) ~ /[1-9]/) return substr(u, 2, 1) + 0
      if (substr(u, 3, 1) ~ /[1-9]/) return substr(u, 3, 1) + 0
      return 0
    }
    # 上下文守卫（第六十轮 M-1）：BK_STACK 为
    # 祖先帧栈（kind,col,open 以 ; 连接；kind
    # 1=键 2=序列 dash 4=裸节点，seqkey 占
    # dash+键两帧，嵌套 dash 逐帧），合法位置
    # 只有三类：与某祖先帧同类同列的兄弟/
    # dedent、空值帧（open）的子节点（列更深，
    # 序列子节点可与父键同列 indentless）、
    # 裸标量同列续行。非空节点后 dedent 到非
    # 祖先中间列、或与祖先列同列但形态不合
    # （dash 列键头/键列 dash 头）一律续行位
    # 置：头形不武装、伪空值不置 prev、节点不
    # 替换栈，整文件剥离打 block-context 标记。
    # 更深于叶节点的行同为续行位置（plain 续
    # 行/伪空值/伪节点）不替换栈。form 1=键
    # 2=seqkey 3=dash 4=裸头 5=冒号头 6=裸
    # 标量行；a=行首列（dash/键/显式键列）。
    function bk_stack_n(   frames) {
      if (BK_STACK == "") return 0
      return split(BK_STACK, frames, ";")
    }
    function bk_stack_deepest(field,   n, frames, f) {
      if (BK_STACK == "") return -1
      n = split(BK_STACK, frames, ";")
      split(frames[n], f, ",")
      return f[field] + 0
    }
    function bk_stack_match(form, a,   n, i, frames, f, idx) {
      idx = -1
      if (BK_STACK == "") return -1
      n = split(BK_STACK, frames, ";")
      for (i = 1; i <= n; i++) {
        split(frames[i], f, ",")
        if (f[2] + 0 != a) continue
        if (form == 1 && f[1] == 1) idx = i
        else if ((form == 2 || form == 3) && f[1] == 2) idx = i
        else if (form == 5 && (f[1] == 1 || f[1] == 2)) idx = i
        else if (form == 6 && f[1] == 4) idx = i
      }
      return idx
    }
    function bk_stack_child(form, a,   kind, col) {
      kind = bk_stack_deepest(1); col = bk_stack_deepest(2)
      if (kind < 0 || !bk_stack_deepest(3)) return 0
      if (form == 2 || form == 3)
        return (a > col || (kind == 1 && a == col))
      return (a > col)
    }
    function bk_ctx_blocks(form, a, k) {
      if (form == 4 || BK_STACK == "") return 0
      if (bk_stack_match(form, a) >= 0) return 0
      if (bk_stack_child(form, a)) return 0
      return 1
    }
    function bk_stack_push(kind, col, open) {
      BK_STACK = BK_STACK (BK_STACK == "" ? "" : ";") \
        kind "," col "," open
    }
    function bk_stack_truncate(idx,   n, i, frames, out) {
      out = ""
      if (idx > 1) {
        n = split(BK_STACK, frames, ";")
        for (i = 1; i < idx && i <= n; i++)
          out = out (out == "" ? "" : ";") frames[i]
      }
      BK_STACK = out
    }
    function bk_push_frames(open,   n, i, chain) {
      if (BK_FORM == 2) {
        n = split(BK_DASH_CHAIN, chain, ",")
        for (i = 1; i <= n; i++) bk_stack_push(2, chain[i] + 0, 0)
        bk_stack_push(1, (BK_EXPLICIT_COL >= 0 ?
          BK_EXPLICIT_COL : BK_NODE_COL), open)
      } else if (BK_FORM == 3) {
        n = split(BK_DASH_CHAIN, chain, ",")
        for (i = 1; i <= n; i++)
          bk_stack_push(2, chain[i] + 0,
            (open && i == n && BK_KEYCOL == chain[i] + 0) ? 1 : 0)
        if (open && BK_KEYCOL > chain[n] + 0)
          bk_stack_push(2, BK_KEYCOL, 1)
      } else if (BK_FORM == 1) {
        bk_stack_push(1, (BK_EXPLICIT_COL >= 0 ?
          BK_EXPLICIT_COL : BK_NODE_COL), open)
      } else if (BK_FORM == 5) {
        bk_stack_push(BK_NODE_KIND, BK_NODE_COL, open)
      } else if (BK_FORM == 6) {
        bk_stack_push(4, BK_IND, 0)
      }
    }
    function bk_parse(line,   ind, rest, col, dash_parent, t, d, i, c, key) {
      BK_PARENT = -1; BK_DIGIT = -1; BK_KEYCOL = -1; BK_EMPTY = 0
      BK_FORM = 0; BK_NODE_KIND = 0; BK_NODE_COL = -1
      BK_NODE_DASH = -1; BK_KEEP = 0; BK_CLEAR = 0
      BK_BLOCKED = 0; BK_BLOCK_CTX = 0
      BK_HEAD_ARMED = 0; BK_DUPPROP = 0
      BK_PREV_NEW_KIND = 0; BK_PREV_NEW_DASH = -1
      BK_IND = -1; BK_DASH_CHAIN = ""; BK_EXPLICIT_COL = -1
      sub(/\r$/, "", line)
      ind = 0
      while (substr(line, ind + 1, 1) == " ") ind++
      BK_IND = ind
      rest = substr(line, ind + 1)
      if (rest == "" || substr(rest, 1, 1) == "#") {
        BK_KEEP = 1; return 0
      }
      if (substr(rest, 1, 1) == "\t") return 0
      t = bk_trim(rest)
      if (t == "---" || t == "...") { BK_CLEAR = 1; return 0 }
      if (bk_prefix_alone(rest)) { BK_KEEP = 1; return 0 }
      if (rest == "-") {
        BK_DASH_CHAIN = ind
        BK_EMPTY = 1; BK_FORM = 3; BK_KEYCOL = ind
        BK_NODE_COL = ind; BK_NODE_DASH = ind
        BK_PREV_NEW_KIND = 2; BK_PREV_NEW_DASH = ind
        return 0
      }
      col = ind; dash_parent = -1
      while (rest ~ /^-[ ]+/) {
        BK_DASH_CHAIN = BK_DASH_CHAIN \
          (BK_DASH_CHAIN == "" ? "" : ",") col
        dash_parent = col
        match(rest, /^-[ ]+/)
        col += RLENGTH; rest = substr(rest, RLENGTH + 1)
      }
      if (dash_parent >= 0) {
        d = bk_head_digit(rest)
        if (d >= 0) {
          BK_FORM = 3; BK_NODE_KIND = 2
          BK_NODE_COL = dash_parent; BK_NODE_DASH = dash_parent
          if (BK_DUPPROP || bk_ctx_blocks(3, ind, col)) {
            BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
          }
          BK_PARENT = dash_parent; BK_DIGIT = d
          BK_HEAD_ARMED = 1; return 1
        }
        if (rest == "" || rest == "-" || bk_prefix_alone(rest)) {
          BK_EMPTY = 1; BK_FORM = 3
          BK_KEYCOL = (rest == "-" ? col : dash_parent)
          BK_NODE_COL = ind; BK_NODE_DASH = dash_parent
          BK_PREV_NEW_KIND = 2; BK_PREV_NEW_DASH = BK_KEYCOL
          return 0
        }
      }
      if (rest ~ /^\?[ ]+/) {
        BK_EXPLICIT_COL = col
        match(rest, /^\?[ ]+/)
        col += RLENGTH; rest = substr(rest, RLENGTH + 1)
      }
      if (rest ~ /^:[ ]+/ || rest == ":") {
        t = rest; sub(/^:[ ]*/, "", t)
        BK_FORM = 5
        BK_NODE_KIND = (dash_parent >= 0 ? 2 : 1)
        BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
        BK_NODE_DASH = dash_parent
        d = bk_head_digit(t)
        if (d >= 0) {
          if (BK_DUPPROP || bk_ctx_blocks(5, ind, col)) {
            BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
          }
          BK_PARENT = ind; BK_DIGIT = d
          BK_HEAD_ARMED = 1; return 1
        }
        if (t == "" || bk_prefix_alone(t)) {
          BK_EMPTY = 1; BK_KEYCOL = ind
          BK_PREV_NEW_KIND = BK_NODE_KIND
          BK_PREV_NEW_DASH = dash_parent
        }
        return 0
      }
      d = bk_head_digit(rest)
      if (d >= 0) {
        BK_FORM = 4
        if (BK_DUPPROP) {
          BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
        }
        if (BK_PREV_KEY < 0 || ind < BK_PREV_KEY) {
          BK_BLOCKED = 1
          if (BK_CTX_KIND > 0) BK_BLOCK_CTX = 1
          return 0
        }
        BK_PARENT = BK_PREV_KEY; BK_DIGIT = d
        BK_HEAD_ARMED = 1
        BK_NODE_KIND = (BK_PREV_KIND > 0 ? BK_PREV_KIND : 1)
        BK_NODE_COL = BK_PREV_KEY; BK_NODE_DASH = BK_PREV_DASH
        return 1
      }
      t = bk_strip_prefixes(rest)
      if (t ~ /^"/) {
        if (!match(t, /^"([^"\\]|\\.)*"/)) {
          BK_FORM = (dash_parent >= 0 ? 3 : 6)
          BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
          BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
          BK_NODE_DASH = dash_parent; return 0
        }
        t = substr(t, RLENGTH + 1)
      } else if (t ~ /^\x27/) {
        if (!match(t, /^\x27([^\x27]|\x27\x27)*\x27/)) {
          BK_FORM = (dash_parent >= 0 ? 3 : 6)
          BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
          BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
          BK_NODE_DASH = dash_parent; return 0
        }
        t = substr(t, RLENGTH + 1)
      } else {
        d = 0
        for (i = 1; i <= length(t); i++) {
          c = substr(t, i, 1)
          if (c == "\t") break
          if (c == ":" &&
              (i == length(t) || substr(t, i + 1, 1) == " ")) {
            d = i; break
          }
        }
        if (d > 0) {
          key = bk_trim(substr(t, 1, d - 1))
          if (key == "" || key ~ /#/ ||
              substr(key, 1, 1) ~ /[{}[\],&*!|>\x27"%@`]/)
            d = 0
        }
        if (d == 0) {
          BK_FORM = (dash_parent >= 0 ? 3 : 6)
          BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
          BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
          BK_NODE_DASH = dash_parent; return 0
        }
        t = substr(t, d)
      }
      sub(/^[ ]+/, "", t)
      if (substr(t, 1, 1) != ":") {
        BK_FORM = (dash_parent >= 0 ? 3 : 6)
        BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
        BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
        BK_NODE_DASH = dash_parent; return 0
      }
      t = substr(t, 2)
      BK_FORM = (dash_parent >= 0 ? 2 : 1)
      BK_KEYCOL = col
      BK_NODE_KIND = (dash_parent >= 0 ? 3 : 1)
      BK_NODE_COL = col; BK_NODE_DASH = dash_parent
      if (t != "" && t !~ /^[ ]/) {
        BK_FORM = (dash_parent >= 0 ? 3 : 6)
        BK_NODE_KIND = (dash_parent >= 0 ? 2 : 4)
        BK_NODE_COL = (dash_parent >= 0 ? dash_parent : ind)
        BK_NODE_DASH = dash_parent; BK_KEYCOL = -1
        return 0
      }
      t = bk_trim(t)
      if (t == "" || bk_prefix_alone(t)) {
        BK_EMPTY = 1
        BK_PREV_NEW_KIND = BK_NODE_KIND
        BK_PREV_NEW_DASH = dash_parent
        return 0
      }
      d = bk_head_digit(t)
      if (d >= 0) {
        if (BK_DUPPROP ||
            bk_ctx_blocks(BK_FORM, ind, col)) {
          BK_BLOCKED = 1; BK_BLOCK_CTX = 1; return 0
        }
        BK_PARENT = col; BK_DIGIT = d
        BK_HEAD_ARMED = 1; return 1
      }
      return 0
    }
    # 上下文状态转移（第五十九/六十轮）：合法
    # 位置（兄弟/dedent 帧匹配或空值帧子节点）
    # 截栈到匹配帧并压入本行帧，空值帧 open
    # 供子节点、非空/武装头叶帧；续行位置
    # （更深伪行/中间列/同列异形）保持祖先栈
    # 不置 prev，中间列与同列异形打
    # block-context；注释/空行/单属性独占行
    # 保持；文档标记清栈；双属性毒化整栈。
    # 裸头替换最深空值帧为叶帧。
    function bk_next_state(   idx) {
      if (BK_DUPPROP) {
        BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
        BK_CTX_KIND = 4; BK_CTX_COL = -1; BK_CTX_DASH = -1
        BK_STACK = "4,-1,0"
        return
      }
      if (BK_KEEP) return
      if (BK_CLEAR) {
        BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
        BK_CTX_KIND = 0; BK_CTX_COL = -1; BK_CTX_DASH = -1
        BK_STACK = ""
        return
      }
      if (BK_BLOCKED || BK_FORM == 0) { BK_PREV_KEY = -1; return }
      if (bk_ctx_blocks(BK_FORM, BK_IND, BK_NODE_COL)) {
        BK_PREV_KEY = -1
        if (BK_IND <= bk_stack_deepest(2)) BK_BLOCK_CTX = 1
        return
      }
      if (BK_FORM == 4) {
        idx = bk_stack_n()
        if (idx > 0) bk_stack_truncate(idx)
        bk_stack_push(BK_NODE_KIND == 3 ? 1 : BK_NODE_KIND,
          BK_NODE_COL, 0)
      } else {
        idx = bk_stack_match(BK_FORM, BK_IND)
        if (idx >= 0) bk_stack_truncate(idx)
        bk_push_frames(BK_EMPTY ? 1 : 0)
      }
      BK_CTX_KIND = BK_NODE_KIND; BK_CTX_COL = BK_NODE_COL
      BK_CTX_DASH = BK_NODE_DASH
      if (BK_EMPTY) {
        BK_PREV_KEY = BK_KEYCOL
        BK_PREV_KIND = BK_PREV_NEW_KIND
        BK_PREV_DASH = BK_PREV_NEW_DASH
      } else {
        BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
      }
    }
    function strip_comment(line,   out, i, c, nxt, prev, ind, was_clean, bind) {
      bk_line_armed = 0; bk_line_form = 0
      if (BK_ARMED) {
        if (line ~ /^[ \t\r]*$/) { cont_armed = 0; return "" }
        bind = 0
        while (substr(line, bind + 1, 1) == " ") bind++
        if (BK_CONTENT >= 0 && bind >= BK_CONTENT) {
          cont_armed = 0; return ""
        }
        if (BK_CONTENT < 0 && bind > BK_PARENT) {
          BK_CONTENT = bind; cont_armed = 0; return ""
        }
        BK_ARMED = 0; BK_CONTENT = -1
        sc_ss = 1; sc_prefix = 0; sc_prefix_angle = 0
        sc_prev_sig = ""; sc_depth = 0
        sc_in_s = 0; sc_in_d = 0; sc_esc = 0
      }
      was_clean = (!sc_in_s && !sc_in_d && sc_depth == 0)
      out = ""; prev = (NR > 1 ? "\n" : "")
      ind = 0
      while (substr(line, ind + 1, 1) == " " ||
             substr(line, ind + 1, 1) == "\t") ind++
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        nxt = substr(line, i + 1, 1)
        if (sc_in_d) {
          out = out c
          if (sc_esc) sc_esc = 0
          else if (c == "\\") sc_esc = 1
          else if (c == "\"") { sc_in_d = 0; sc_ss = 0 }
          prev = c
          if (c != " " && c != "\t") sc_prev_sig = c
          continue
        }
        if (sc_in_s) {
          out = out c
          if (c == sq) {
            if (nxt == sq) {
              out = out sq; i++; prev = sq; sc_prev_sig = sq
            } else {
              sc_in_s = 0; sc_ss = 0; prev = c; sc_prev_sig = c
            }
          } else {
            prev = c
            if (c != " " && c != "\t") sc_prev_sig = c
          }
          continue
        }
        if (c == "#" &&
            (i == 1 || prev ~ /[ \t{}\[\],?"\x27]/))
          break
        out = out c
        if (sc_prefix) {
          if (sc_prefix_angle) {
            if (c == ">") sc_prefix_angle = 0
            prev = c; sc_prev_sig = c
            continue
          }
          if (c == " " || c == "\t") {
            sc_prefix = 0; sc_ss = 1
            prev = c
            continue
          }
          if (c != "{" && c != "[" && c != "," &&
              c != "}" && c != "]") {
            prev = c; sc_prev_sig = c
            continue
          }
          sc_prefix = 0; sc_ss = 1
        }
        if ((c == "\"" || c == sq) && sc_ss) {
          if (c == "\"") sc_in_d = 1; else sc_in_s = 1
          sc_ss = 0
        } else if ((c == "&" || c == "!") && sc_ss) {
          sc_prefix = 1; sc_ss = 0
          sc_prefix_angle = (c == "!" && nxt == "<")
        } else if (c == "{" || c == "[") {
          if (sc_ss || sc_depth > 0) {
            sc_depth++; sc_ss = 1
          } else sc_ss = 0
        } else if (c == "}" || c == "]") {
          if (sc_depth > 0) sc_depth--
          sc_ss = 0
        } else if (c == ",") {
          sc_ss = (sc_depth > 0)
        } else if (c == ":") {
          if (nxt == "" || nxt == " " || nxt == "\t" ||
              (sc_depth > 0 &&
               (nxt == "," || nxt == "}" || nxt == "]")) ||
              sc_prev_sig == "\"" || sc_prev_sig == sq ||
              sc_prev_sig == "}" || sc_prev_sig == "]")
            sc_ss = 1
          else sc_ss = 0
        } else if (c == "?" || c == "-") {
          if (sc_ss &&
              (nxt == "" || nxt == " " || nxt == "\t" ||
               (sc_depth > 0 && c == "?")))
            sc_ss = 1
          else sc_ss = 0
        } else if (c != " " && c != "\t")
          sc_ss = 0
        prev = c
        if (c != " " && c != "\t") sc_prev_sig = c
      }
      # 行尾未闭合状态：顶层行（或已在续行中）
      # 置 cont_armed 供下一行消费；锚点/标签
      # 前缀行尾结束、下一行是真标量起始
      if (sc_prefix) { sc_prefix = 0; sc_prefix_angle = 0; sc_ss = 1 }
      if (sc_depth > 0 || sc_in_d || sc_in_s) {
        if (base < 0 || ind <= base || cont_armed)
          cont_armed = 1
      } else cont_armed = 0
      if (was_clean) {
        bk_armed = bk_parse(out)
        bk_line_armed = BK_HEAD_ARMED; bk_line_form = BK_FORM
        bk_next_state()
        if (bk_armed && !sc_in_s && !sc_in_d && sc_depth == 0) {
          BK_ARMED = 1
          BK_CONTENT = (BK_DIGIT > 0 ? BK_PARENT + BK_DIGIT : -1)
          cont_armed = 0
        }
      } else if (bk_trim(out) != "") {
        BK_PREV_KEY = -1
      }
      return out
    }
    # 解析一段 key: value 到全局 pk/pv。键前修饰符先循环
    # 剥离（第二十一轮中危 7）：锚点/标签/显式键指示符可
    # 任意组合出现在键之前（&a token:、!!str token:、
    # ? &a token:、? !!str token: 均为合法 YAML 且 token
    # 键成立），此前 flow 段不剥前缀、解析失败后静默
    # 放弃，顶层 wanted 键被藏匿假干净；块式同口径，
    # url/warp-routing/bastion 等全部 wanted 键同修。
    function parse_kv(t,   q, end, rest, i, c, d) {
      pk = ""; pv = ""
      while (1) {
        t = trim(t)
        if (sub(/^\?[[:space:]]+/, "", t)) continue
        if (sub(/^&[^[:space:]{}\[\],]+[[:space:]]+/, "", t)) continue
        if (sub(/^![^[:space:]{}\[\],]*[[:space:]]+/, "", t)) continue
        break
      }
      q = substr(t, 1, 1)
      if (q == "\"" || q == sq) {
        end = index(substr(t, 2), q)
        if (end == 0) return 0
        pk = substr(t, 2, end - 1)
        rest = substr(t, end + 2)
      } else {
        # 平键（第五十八轮 M-1）：分隔冒号后接
        # 空白/EOL，键内空格/冒号粘连/点/flow
        # 中段均为合法键形（my note:/a:b:/
        # my.note:），与 bk_parse 同口径不误报
        # unclassified；首字须字母数字/下划线，
        # # 起注释不认，tab 分隔 wanted 键仍检出。
        d = 0
        for (i = 1; i <= length(t); i++) {
          c = substr(t, i, 1)
          if (c == "\t") return 0
          if (c == ":" &&
              (i == length(t) || substr(t, i + 1, 1) == " " ||
               substr(t, i + 1, 1) == "\t")) { d = i; break }
        }
        if (d == 0) return 0
        pk = trim(substr(t, 1, d - 1))
        if (pk !~ /^[A-Za-z0-9_]/ || pk ~ /#/) return 0
        rest = substr(t, d)
      }
      rest = trim(rest)
      if (substr(rest, 1, 1) != ":") return 0
      pv = substr(rest, 2)
      return 1
    }
    # flow 映射值 {…} 是否以直接键 enabled: false 关闭：
    # 只认深度 1 的直接键，{foo: {enabled: false}} 不算
    # （第二十轮低危）；enabled 非 false 出现即未关闭。
    function flow_enabled_false(v,   i, c, depth, seg, r) {
      depth = 0; seg = ""
      for (i = 1; i <= length(v); i++) {
        c = substr(v, i, 1)
        if (c == "{") { depth++; if (depth > 1) seg = seg c; continue }
        if (c == "}") {
          if (depth == 1) {
            r = seg_enabled(seg)
            if (r < 0) return 0
            return (r > 0 || found_disabled)
          }
          depth--; seg = seg c; continue
        }
        if (c == "," && depth == 1) {
          r = seg_enabled(seg)
          if (r < 0) return 0
          if (r > 0) found_disabled = 1
          seg = ""; continue
        }
        seg = seg c
      }
      r = seg_enabled(seg)
      if (r < 0) return 0
      return (r > 0 || found_disabled)
    }
    function seg_enabled(seg) {
      if (!parse_kv(seg)) return 0
      if (tolower(pk) != "enabled") return 0
      return is_false_scalar(pv) ? 1 : -1
    }
    function value_present(k, v,   lv) {
      if (is_null(v)) return 0
      if (is_bool_mode(k)) {
        lv = tolower(trim(v))
        if (lv == "false" || lv == "no" || lv == "off") return 0
        if (substr(lv, 1, 1) == "{") {
          found_disabled = 0
          return flow_enabled_false(lv) ? 0 : 1
        }
      }
      return 1
    }
    function eval_segment(seg,   k, v) {
      if (trim(seg) ~ /^<<[[:space:]]*:/) { unclassified = 1; return }
      if (parse_kv(seg)) {
        k = tolower(pk); v = pv
        if ((k in wanted) && value_present(k, v)) present[k] = 1
      } else if (trim(seg) != "") {
        # 解析失败的顶层 flow 段一律无法归类（第二十一轮
        # 中危 7）：静默放弃会把藏匿形态当无此键假干净。
        # 空段（尾逗号）是合法 flow 形态，不降级；正常
        # 键值段（锚点/标签在值侧等）解析成立，不误报。
        unclassified = 1
      }
    }
    function finalize_pending() {
      if (pending != "" && is_bool_mode(pending) &&
          pending_nested && !bool_disabled)
        present[pending] = 1
      pending = ""; pending_nested = 0; bool_disabled = 0
      child_indent = -1; explicit = 0; enabled_seen = 0
    }
    # 剥行首锚点/标签前缀（&a {…}、!!map {…}、&a 单独
    # 占行、&a token: …）：标签只在后接 flow/锚点/行尾
    # 时在此剥，!!str token: 这类标签后接块键的形态原样
    # 返回，由 parse_kv 剥键前修饰符后按真键判定
    # （第二十一轮中危 7）。
    function strip_prefixes(t,   rest, rt) {
      while (1) {
        t = trim(t)
        if (match(t, /^&[^[:space:]{}\[\],]+([[:space:]]+|$)/)) {
          t = substr(t, RLENGTH + 1); continue
        }
        if (match(t, /^![^[:space:]]*([[:space:]]+|$)/)) {
          rest = substr(t, RLENGTH + 1); rt = trim(rest)
          if (rt == "" || substr(rt, 1, 1) == "{" ||
              substr(rt, 1, 1) == "&") {
            t = rest; continue
          }
          return t
        }
        break
      }
      return trim(t)
    }
    # flow 顶层映射扫描：只在顶层深度（brace=1、bracket=0）
    # 以逗号切分键值段，嵌套结构内的逗号/括号不切分；段
    # 可跨行，值在下一行同样认。引号只在标量起始位置
    # 打开（scalar_start：{[, 后、键值分隔冒号后、锚点/
    # 标签/?/- 指示符后），平标量中途的撇号/引号
    # （abc'\''def、abc"def、abc:"x）不进引号状态吞后续
    # 段（第二十轮中危 12）。冒号是否键值分隔：后接
    # 空白/逗号/闭括号/行尾，或前一 token 是引号标量/
    # 闭括号（JSON 式 "token":"x"）；平标量内冒号
    # （abc:"x）不是分隔。
    function scan_flow(line,   i, c, n, nxt) {
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        nxt = substr(line, i + 1, 1)
        if (in_d) {
          seg = seg c
          if (esc) esc = 0
          else if (c == "\\") esc = 1
          else if (c == "\"") { in_d = 0; prev_sig = c; scalar_start = 0 }
          continue
        }
        if (in_s) {
          seg = seg c
          if (c == sq) {
            if (nxt == sq) { seg = seg nxt; i++ }
            else { in_s = 0; prev_sig = c; scalar_start = 0 }
          }
          continue
        }
        if (anchor_token) {
          seg = seg c
          if (c == " " || c == "\t") anchor_token = 0
          else prev_sig = c
          continue
        }
        if (c == "\"" || c == sq) {
          if (scalar_start) {
            if (c == "\"") in_d = 1; else in_s = 1
          } else {
            scalar_start = 0
          }
          seg = seg c; prev_sig = c; continue
        }
        if (c == "{" || c == "[") {
          if (c == "{") { brace++; if (brace > 1) seg = seg c }
          else { bracket++; seg = seg c }
          prev_sig = c; scalar_start = 1; continue
        }
        if (c == "}") {
          if (brace == 1 && bracket == 0) {
            eval_segment(seg); seg = ""; brace = 0; flow = 0
          } else {
            if (brace > 0) brace--
            seg = seg c
          }
          prev_sig = c; scalar_start = 0; continue
        }
        if (c == "]") {
          if (bracket > 0) bracket--
          seg = seg c; prev_sig = c; scalar_start = 0; continue
        }
        if (c == ",") {
          if (brace == 1 && bracket == 0) { eval_segment(seg); seg = "" }
          else seg = seg c
          prev_sig = c; scalar_start = 1; continue
        }
        if (c == ":") {
          seg = seg c
          if (nxt == "" || nxt == " " || nxt == "\t" ||
              nxt == "," || nxt == "}" || nxt == "]" ||
              prev_sig == "\"" || prev_sig == sq ||
              prev_sig == "}" || prev_sig == "]")
            scalar_start = 1
          else
            scalar_start = 0
          prev_sig = c; continue
        }
        if (scalar_start && (c == "&" || c == "!") &&
            nxt != "" && nxt != " " && nxt != "\t") {
          anchor_token = 1
          seg = seg c; prev_sig = c; continue
        }
        if (scalar_start && (c == "?" || c == "-") &&
            (nxt == " " || nxt == "\t")) {
          seg = seg c; prev_sig = c; continue
        }
        seg = seg c
        if (c != " " && c != "\t") { prev_sig = c; scalar_start = 0 }
      }
      if (flow) seg = seg " "
    }
    function start_flow(t) {
      flow = 1; brace = 0; bracket = 0; seg = ""
      in_d = 0; in_s = 0; esc = 0; prev_sig = ""
      scalar_start = 1; anchor_token = 0
      scan_flow(t)
    }
    # 顶层基准缩进处的一行（块映射键/序列项/显式键等）
    function top_line(t,   k, v) {
      if (t == "") { unclassified = 1; return }
      if (substr(t, 1, 1) == "{") {
        # 块映射中途的 flow 节点无法归类，仍扫描收集键名
        unclassified = 1; start_flow(t); return
      }
      if (t ~ /^<<[[:space:]]*:/) { unclassified = 1; return }
      if (t ~ /^-([[:space:]]|$)/) return
      if (parse_kv(t)) {
        k = tolower(pk); v = pv
        if (k in wanted) {
          if (trim(v) == "") {
            pending = k; pending_nested = 0; bool_disabled = 0
            child_indent = -1; explicit = 0; enabled_seen = 0
          } else if (value_present(k, v)) {
            present[k] = 1
          }
        }
        return
      }
      if (t ~ /^\?[[:space:]]/ && pk != "") {
        k = tolower(pk)
        if (k in wanted) {
          pending = k; pending_nested = 0; bool_disabled = 0
          child_indent = -1; explicit = 1; enabled_seen = 0
        }
        return
      }
      unclassified = 1
    }
    BEGIN {
      sq = sprintf("%c", 39)
      bom = sprintf("%c%c%c", 239, 187, 191)
      wanted["url"] = 1; wanted["token"] = 1
      wanted["token-file"] = 1; wanted["warp-routing"] = 1
      wanted["bastion"] = 1; wanted["socks5"] = 1
      wanted["hello-world"] = 1; wanted["quick-tunnel"] = 1
      wanted["unix-socket"] = 1; wanted["hostname"] = 1
      started = 0; base = -1; root_flow = 0; unclassified = 0
      flow = 0; pending = ""; need_doc = 0; ended = 0
      sc_in_d = 0; sc_in_s = 0; sc_esc = 0; sc_ss = 1
      sc_prefix = 0; sc_prefix_angle = 0
      sc_depth = 0; sc_prev_sig = ""
      cont_armed = 0
      BK_ARMED = 0; BK_PARENT = -1; BK_CONTENT = -1
      BK_PREV_KEY = -1; BK_PREV_KIND = 0; BK_PREV_DASH = -1
      BK_CTX_KIND = 0; BK_CTX_COL = -1; BK_CTX_DASH = -1
      BK_STACK = ""
    }
    {
      line = $0
      if (NR == 1 && substr(line, 1, 3) == bom) line = substr(line, 4)
      was_cont = cont_armed
      line = strip_comment(line)
      if (flow) { scan_flow(line); next }
      # 顶层值跨行 flow/引号续行整行消费（第
      # 五十六轮 M-1 防误杀）：闭合行不落顶层
      # 判定误报无法归类，续行内键不是顶层键
      if (was_cont) next
      if (trim(line) == "") next
      if (substr(trim(line), 1, 1) == "#") next
      # 裸头/冒号头与父键同列（第五十九轮
      # M-1）：是上一空值键的值节点，不落
      # 顶层行判定 unclassified；wanted 键
      # pending 同计嵌套值存在。
      if (bk_line_armed &&
          (bk_line_form == 4 || bk_line_form == 5)) {
        if (pending != "") {
          if (is_bool_mode(pending)) pending_nested = 1
          else { present[pending] = 1; finalize_pending() }
        }
        next
      }
      if (!started && substr(trim(line), 1, 1) == "%") {
        need_doc = 1; next
      }
      if (line ~ /^---([[:space:]]|$)/) {
        finalize_pending()
        if (started) unclassified = 1
        need_doc = 0; ended = 0
        sub(/^---[[:space:]]*/, "", line)
        if (trim(line) == "") next
      } else if (line ~ /^\.\.\.([[:space:]]|$)/) {
        finalize_pending()
        ended = 1; next
      }
      if (ended) unclassified = 1
      indent = 0
      while (substr(line, indent + 1, 1) == " " ||
             substr(line, indent + 1, 1) == "\t") indent++
      content = substr(line, indent + 1)
      if (pending != "") {
        if (explicit && indent == base &&
            substr(content, 1, 1) == ":") {
          if (value_present(pending, substr(content, 2)))
            present[pending] = 1
          finalize_pending()
          next
        }
        if (indent > base) {
          pending_nested = 1
          if (is_bool_mode(pending)) {
            if (child_indent < 0) child_indent = indent
            if (indent == child_indent) {
              t = strip_prefixes(content)
              if (substr(t, 1, 1) == "{") {
                found_disabled = 0
                bool_disabled = flow_enabled_false(t) ? 1 : 0
              } else if (is_false_scalar(t)) {
                bool_disabled = 1
              } else if (parse_kv(t) &&
                         tolower(pk) == "enabled") {
                # 重复 enabled 键口径不一，不算显式关闭
                if (enabled_seen) bool_disabled = 0
                else {
                  enabled_seen = 1
                  bool_disabled = is_false_scalar(pv) ? 1 : 0
                }
              }
            }
            next
          }
          # url/token/token-file 的缩进续行即其值
          present[pending] = 1
          finalize_pending()
          next
        }
        finalize_pending()
      }
      if (!started) {
        if (need_doc) unclassified = 1
        t = strip_prefixes(content)
        if (t == "") next
        started = 1
        if (substr(t, 1, 1) == "{") {
          root_flow = 1; start_flow(t); next
        }
        base = indent
        if (parse_kv(t) || (t ~ /^\?[[:space:]]/ && pk != "") ||
            t ~ /^-([[:space:]]|$)/) {
          if (t ~ /^-([[:space:]]|$)/) unclassified = 1
          top_line(t)
        } else {
          unclassified = 1
        }
        next
      }
      if (root_flow) { unclassified = 1; next }
      if (indent > base) next
      if (indent < base) unclassified = 1
      top_line(strip_prefixes(content))
    }
    END {
      finalize_pending()
      if (cont_armed) unclassified = 1
      if (flow) {
        # flow 未闭合（含引号未闭合吞段）无法归类
        unclassified = 1
        eval_segment(seg)
      }
      out = ""
      split("url token token-file warp-routing bastion socks5 hello-world quick-tunnel unix-socket hostname", order, " ")
      for (i = 1; i <= 10; i++) {
        if (present[order[i]])
          out = out (out == "" ? "" : " ") order[i]
      }
      if (unclassified)
        out = out (out == "" ? "" : " ") "unclassified"
      if (out != "") print out
    }
  ' "$conf"
}

# originRequest bastionMode 检测（第二十轮中危 13）：
# 块式 originRequest: 下 bastionMode: true 与 flow 内联
# originRequest: {bastionMode: true} 均开启 bastion
# 模式绕过 ingress；显式 false/no/off/null 不算，注释
# 不计。只查键名与真值形态，不输出任何值。
_tsm_tunnel_origin_bastion_mode() { # $1=配置文件
  _tsm_tunnel_ingress_origin_body "$1" 2>/dev/null |
  _tsm_tunnel_strip_comments segment |
  LC_ALL=C awk '
    {
      line = tolower($0)
      # 不跳 # 开头行（第五十六轮 M-1）：整段
      # 剥离后真注释已删，# 开头行是跨行引号
      # 闭合行，其后模式键须检出
      rest = line
      # 键须在段首（行首/{/, 后，第五十三轮
      # M-2 正向）：note: "bastionMode: true"
      # 引号值内字样不误报模式存在
      while (match(rest, /(^|[{,])[[:space:]]*(-[[:space:]]+)?(\?[[:space:]]*|(&[^[:space:],}]+|!<[^>]*>|![^[:space:],}]+)[[:space:]]+)*["\x27]?bastionmode["\x27]?[[:space:]]*:/)) {
        tail = substr(rest, RSTART + RLENGTH)
        sub(/^[[:space:]]*/, "", tail)
        while (sub(/^(&[^[:space:],}]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", tail)) {}
        v = tail
        sub(/[,}\]].*$/, "", v)
        sub(/[[:space:]].*$/, "", v)
        gsub(/["\x27]/, "", v)
        if (v != "false" && v != "no" && v != "off" &&
            v != "null" && v != "~") found = 1
        if (tail == "") break
        rest = tail
      }
    }
    END { exit(found ? 0 : 1) }
  ' 2>/dev/null
}

# originRequest proxyType: socks 检测（第二十三轮
# 中危 3 整类枚举）：与 --socks5/顶层 socks5: 等价的
# socks 代理开启形态，顶层与条目内 originRequest 均
# 可写。值精确 socks（引号剥离、大小写不敏感）检出；
# 第五十二轮 M：值为空（真值或在续行）、锚点/标签
# 前缀单独占行尾（真值跨行）、别名/锚点+别名取值
# 一律按模式存在检出，行式检测不可知不假干净；
# 显式 ""/null/其他平标量不误报。注释不计，
# 不输出任何值。第五十四轮 M-3′：双引号
# 值含反斜杠转义（"soc\u006bs"/\x/\U，
# 锚点/标签前缀同）不做转义解码、fail-
# closed 按模式存在计（转义 direct 同拒
# 绝，可见 "direct"/"" 不误杀）；单引号
# 值按 '' 双写解码后精确比较（'socks' 检
# 出、'soc''ks'=soc'ks 不误杀），引号只
# 剥外层不全删。键前修饰任意组合循环同
# 认（? &b / &b ? 非法形同 fail-closed）。
_tsm_tunnel_origin_proxy_socks() { # $1=配置文件
  _tsm_tunnel_ingress_origin_body "$1" 2>/dev/null |
  _tsm_tunnel_strip_comments segment |
  LC_ALL=C awk '
    {
      line = tolower($0)
      # 不跳 # 开头行（第五十六轮 M-1）：整段
      # 剥离后真注释已删，# 开头行是跨行引号
      # 闭合行，其后模式键须检出
      rest = line
      # 键须在段首（行首/{/, 后，第五十三轮
      # M-2 正向）：note: "proxyType: socks"
      # 引号值内字样不误报模式存在
      while (match(rest, /(^|[{,])[[:space:]]*(-[[:space:]]+)?(\?[[:space:]]*|(&[^[:space:],}]+|!<[^>]*>|![^[:space:],}]+)[[:space:]]+)*["\x27]?proxytype["\x27]?[[:space:]]*:/)) {
        tail = substr(rest, RSTART + RLENGTH)
        sub(/^[[:space:]]*/, "", tail)
        while (sub(/^(&[^[:space:],}]+|!<[^>]*>|![^[:space:],{}\[\]]*)[[:space:]]+/, "", tail)) {}
        v = tail
        sub(/[,}\]].*$/, "", v)
        sub(/[[:space:]].*$/, "", v)
        raw = v
        if (raw ~ /^"/) {
          # 转义双引号值 fail-closed（M-3′）；
          # 无转义只剥外层引号精确比较
          if (raw ~ /\\/ || length(raw) < 2) found = 1
          else {
            v = raw
            sub(/^"/, "", v); sub(/"$/, "", v)
            if (v == "socks") found = 1
          }
        } else if (raw ~ /^\x27/) {
          # 单引号 '' 双写解码（M-3′）
          if (length(raw) < 2) found = 1
          else if (raw ~ /^\x27.*\x27$/) {
            v = substr(raw, 2, length(raw) - 2)
            gsub(/\x27\x27/, "\x27", v)
            if (v == "socks") found = 1
          } else if (substr(raw, 2) == "socks") found = 1
        }
        else if (raw == "socks") found = 1
        # 空值/别名/前缀单独/非标量值（第五十
        # 二轮 M）：raw 保留引号形态，显式 ""
        # 与 "*a" 字面不误报
        else if (raw == "" || raw ~ /^\*/ ||
                 raw ~ /^[&!>|{[]/) found = 1
        if (tail == "") break
        rest = tail
      }
    }
    END { exit(found ? 0 : 1) }
  ' 2>/dev/null
}

# 顶层路由/模式键全量检测：顶层扫描（上）+ ingress
# service: bastion/socks-proxy/hello_world + originRequest
# bastionMode（第二十轮中危 13）。service 按已解析路由/
# catch-all 条目精确判定，不误报路径/主机名里的字样。
_tsm_tunnel_top_keys_present() { # $1=配置文件
  local conf=$1 keys routes orphans host svc path token
  local -a extra=()
  keys=$(_tsm_tunnel_top_keys_scan "$conf" 2>/dev/null) || keys=""
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null) || routes=""
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null) || orphans=""
  while IFS=$'\t' read -r host svc; do
    case ${svc,,} in
      bastion) extra+=(bastion) ;;
      socks-proxy) extra+=(socks-proxy) ;;
      # hello-world 连字符形态上游同样接受（第二十一轮
      # 低危），与 hello_world 同口径降级。
      hello_world|hello-world) extra+=(hello-world) ;;
    esac
  done <<<"$routes"
  while IFS=$'\t' read -r svc path; do
    case ${svc,,} in
      bastion) extra+=(bastion) ;;
      socks-proxy) extra+=(socks-proxy) ;;
      # hello-world 连字符形态上游同样接受（第二十一轮
      # 低危），与 hello_world 同口径降级。
      hello_world|hello-world) extra+=(hello-world) ;;
    esac
  done <<<"$orphans"
  if _tsm_tunnel_origin_proxy_socks "$conf"; then
    extra+=(socks-proxy)
  fi
  if _tsm_tunnel_origin_bastion_mode "$conf"; then
    extra+=(bastion)
  fi
  for token in "${extra[@]}"; do
    case " $keys " in
      *" $token "*) ;;
      *) keys=${keys:+$keys }$token ;;
    esac
  done
  if [[ -n $keys ]]; then
    printf '%s\n' "$keys"
  fi
  return 0
}

# 面板端口×ingress 交叉核对（第十五轮中危 9）：出站隧道
# 常只绑 loopback 甚至无监听，强代理监听降级不触发；
# ingress 指向本机/内网/tailnet 主机的实际 1Panel 端口
# 即面板可能经隧道公开。参数：配置文件 面板端口...
# 输出命中描述（有界、已去控制字符）；返回 0=命中，
# 1=无命中且可核实，2=配置存在但无法可靠核实（不可读、
# 为空、无 ingress 路由、不可解析 YAML 形态或 hostname
# 漏检，重复键等藏匿形态不假干净；第十七轮中危 10 与
# tsm_tunnel_report 的无法判定口径一致）。配置不存在
# 返回 1，由调用方结合 cloudflared 是否运行判定缺失
# 降级。公网主机名同端口不命中；cloudflared 存在本身
# 不降级，公开应用经隧道正是目标架构。
tsm_tunnel_panel_ingress_hits() {
  local conf=$1; shift
  local -a panel_ports=("$@")
  if [[ ! -e $conf && ! -L $conf ]]; then
    return 1
  fi
  # 入口先查普通文件且可读：不可读时解析器/grep 只会得到
  # 空结果，此前被当作「无命中且可核实」假干净。
  [[ -f $conf && -r $conf ]] || return 2
  local routes orphans host svc path risk_label svc_host port pp sock
  local hits=() unverified=0
  # 捕获重定向 stderr：含 NUL 配置的解析输出经命令替换
  # 会打 bash warning 噪声（第二十轮低危），NUL 本身由
  # unparsable 检测降级无法判定。
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null)
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null)
  # 双空（空文件/无 ingress 段/只有 hostname 无 service 等）
  # 与 tunnel_report 一致报无法判定，不把「没解析到路由」
  # 当作「确认没有指向面板的路由」。
  if [[ -z $routes && -z $orphans ]]; then
    return 2
  fi
  local unparsable host_mentions null_host_mentions route_count
  unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null)
  [[ -n $unparsable ]] && unverified=1
  # 顶层 url:/token:/token-file:/warp-routing:/模式键
  # 与 ingress 并存语义未验、顶层形态无法归类（第十八
  # 轮低危、第十九轮中危 10/低危、第二十轮中危 12/13）：
  # 无面板命中时也不报可核实，降级无法判定；已命中
  # 面板时警告优先（下方 hits 先返回）。
  local top_keys
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null)
  [[ -n $top_keys ]] && unverified=1
  # hostname 计数与解析器同口径（第四十八轮
  # M-B′）：只数真实 ingress 段集，惰性他段
  # hostname 不触发部分漏检误报。
  host_mentions=$(_tsm_tunnel_ingress_body "$conf" 2>/dev/null |
    tr -d '\000' | _tsm_tunnel_strip_comments segment |
    grep -aoiE "[\"']?hostname[\"']?[[:space:]]*:" | wc -l)
  null_host_mentions=$(_tsm_tunnel_ingress_body "$conf" 2>/dev/null |
    tr -d '\000' | _tsm_tunnel_strip_comments segment |
    grep -aoE "[\"']?hostname[\"']?[[:space:]]*:[[:space:]]*(null|Null|NULL|~)([,}]|[[:space:]]|$)" | wc -l)
  host_mentions=$((host_mentions - null_host_mentions))
  route_count=$(printf '%s\n' "$routes" | grep -c .)
  ((host_mentions > route_count)) && unverified=1
  while IFS=$'\t' read -r host svc; do
    [[ -n ${host:-} && -n ${svc:-} ]] || continue
    # unix socket 路径含 1panel/1-panel 即面板身份
    # （第二十一轮中危 8、第二十二轮低危变体）：无主机/
    # 端口可比，路径字样本身算命中，
    # 与是否发现面板进程、面板端口多少无关。
    sock=$(_tsm_tunnel_unix_socket_path "$svc")
    if _tsm_tunnel_unix_sock_is_panel "$sock"; then
      ((${#hits[@]} < 3)) &&
        hits+=("$(tsm_strip_ctrl "$host") -> $(tsm_strip_ctrl "$svc")（unix socket 路径含 1panel/1-panel）")
      continue
    fi
    IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
    [[ -n $port ]] || continue
    _tsm_tunnel_host_localish "$svc_host" || continue
    for pp in "${panel_ports[@]}"; do
      if [[ $port == "$pp" ]]; then
        ((${#hits[@]} < 3)) &&
          hits+=("$(tsm_strip_ctrl "$host") -> $(tsm_strip_ctrl "$svc")")
      fi
    done
  done <<<"$routes"
  while IFS=$'\t' read -r svc path; do
    [[ -n ${svc:-} && $svc != "-" ]] || continue
    sock=$(_tsm_tunnel_unix_socket_path "$svc")
    if _tsm_tunnel_unix_sock_is_panel "$sock"; then
      ((${#hits[@]} < 3)) &&
        hits+=("catch-all/path-only -> $(tsm_strip_ctrl "$svc")（unix socket 路径含 1panel/1-panel）")
      continue
    fi
    IFS=$'\t' read -r svc_host port <<<"$(_tsm_tunnel_service_host_port "$svc")"
    [[ -n $port ]] || continue
    _tsm_tunnel_host_localish "$svc_host" || continue
    for pp in "${panel_ports[@]}"; do
      if [[ $port == "$pp" ]]; then
        ((${#hits[@]} < 3)) &&
          hits+=("catch-all/path-only -> $(tsm_strip_ctrl "$svc")")
      fi
    done
  done <<<"$orphans"
  if ((${#hits[@]} > 0)); then
    printf '%s\n' "${hits[*]}"
    return 0
  fi
  ((unverified)) && return 2
  return 1
}

# 管理面域名 token 判定（第四十四轮 M1，白名单
# 审计 M2 移至 tunnel.sh 为单一口径，setup.sh
# tsm_setup_host_mgmt_token 转调本函数）：域名按
# . 与 - 切 token，完整 token 命中管理面词表或
# 1/panel 相邻（1-panel、my-panel、manage、
# console 等），与 unix socket token 口径一致；
# panelist 等含字母序列的完整 token 不误拦。
_tsm_tunnel_host_mgmt_token() { # 域名
  local host=${1,,} label token prev=""
  local -a labels=() tokens=()
  IFS=. read -ra labels <<<"$host"
  for label in "${labels[@]}"; do
    IFS=- read -ra tokens <<<"$label"
    for token in "${tokens[@]}"; do
      if [[ $prev == 1 && $token =~ ^panel[0-9]*$ ]]; then
        return 0
      fi
      # 数字后缀同拦（第四十五轮低危）：panel1/
      # admin2/console2 等完整 token 命中；
      # panelist/administrator 等字母后缀不误拦。
      if [[ $token =~ ^(1panel|panel|ssh|admin|manage|management|console|webmin|cockpit)[0-9]*$ ]]; then
        return 0
      fi
      prev=$token
    done
  done
  return 1
}

# 管理面路由判定（白名单审计 M2）：report 逐条
# 路由与危险门同口径——本地/内网面 service 端口
# 经 tsm_cf_ingress_blocked 全集判定（22+
# TSM_SSH_PORT+sshd 实际端口、1Panel 已知/常见
# fail-closed 端口、Vaultwarden、管理域名 token、
# ssh.socket 未核实），非本地面/无端口时管理域名
# token 仍命中。命中打印原因返回 0，干净返回 1。
# setup.sh 未加载（部分加载口径，生产入口全加载）
# 时至少判 22/TSM_SSH_PORT/Vaultwarden 端口与
# 域名 token，面板/实际 SSH 端口全集需 setup。
_tsm_tunnel_mgmt_route_reason() { # 域名 service
  local host=$1 svc=$2 svc_host port blocked p
  IFS=$'\t' read -r svc_host port \
    <<<"$(_tsm_tunnel_service_host_port "$svc")"
  if [[ -n $port ]] && _tsm_tunnel_host_localish "$svc_host"; then
    if declare -F tsm_cf_ingress_blocked >/dev/null; then
      if blocked=$(tsm_cf_ingress_blocked "$host" "$port"); then
        printf '%s' "$blocked"
        return 0
      fi
      return 1
    fi
    if [[ $port == 22 || $port == "${TSM_SSH_PORT:-22}" ]]; then
      printf 'SSH 端口 %s' "$port"
      return 0
    fi
    for p in ${TSM_VW_PORTS:-}; do
      if [[ $port == "$p" ]]; then
        printf 'Vaultwarden 端口 %s' "$p"
        return 0
      fi
    done
  fi
  if _tsm_tunnel_host_mgmt_token "$host"; then
    printf '管理面域名'
    return 0
  fi
  return 1
}

tsm_tunnel_report() {
  local conf=${1:-$TSM_CLOUDFLARED_CONF} rc=0
  printf '== Cloudflare Tunnel ==\n'
  if tsm_have_cmd cloudflared; then
    printf 'cloudflared：%s\n' "$(tsm_strip_ctrl "$(tsm_timeout 10 tsm_cmd cloudflared --version 2>/dev/null | head -1)")"
  else
    printf '[注意] 本机未找到 cloudflared 二进制（可能以 Docker 运行或未安装）。\n'
    printf '引导：到 Cloudflare Zero Trust 控制台创建隧道，按其给出的命令安装并登录；本项目不代操作账号。\n'
    rc=1
  fi
  printf '提醒：Cloudflare 终止 TLS、能看到明文；Vaultwarden 默认只走 tailnet，不走隧道。\n'
  if [[ ! -e $conf && ! -L $conf ]]; then
    printf '[无法判定] 未找到隧道配置：%s。远程管理隧道无本地配置时路由无法本地核查，请在控制台逐条核对。\n' "$conf"
    ((rc < 1)) && rc=1
    return $rc
  fi
  # 入口查可读（第十七轮中危 10）：配置实存但不可读/非
  # 普通文件时解析只得空结果，与面板核对一致报无法判定，
  # 不把空解析当作无路由。
  if [[ ! -f $conf || ! -r $conf ]]; then
    printf '[无法判定] 隧道配置 %s 不可读或不是普通文件，ingress 无法本地核查，请人工核对。\n' "$conf"
    ((rc < 1)) && rc=1
    return $rc
  fi
  local routes orphans host svc path mgmt_reason
  # 捕获重定向 stderr：含 NUL 配置的解析输出经命令替换
  # 会打 bash warning 噪声（第二十轮低危），NUL 本身由
  # unparsable 检测降级无法判定。
  routes=$(tsm_tunnel_ingress_parse "$conf" 2>/dev/null)
  orphans=$(tsm_tunnel_ingress_orphans "$conf" 2>/dev/null)
  # 白名单外状态审计同口径拒绝干净结论（行号+
  # 改法）；只限 tvm 审计口径，cloudflared 本身
  # 不受影响。
  local wl_problem=""
  wl_problem=$(_tsm_tunnel_whitelist_problem "$conf") ||
    wl_problem=""
  if [[ -z $routes && -z $orphans ]]; then
    if [[ -n $wl_problem ]]; then
      printf '[无法判定] 配置 %s 不在 tvm 白名单文法内：%s。tvm 拒绝自动改/审计口径下不作干净结论；按提示改成标准形态，或保留并手动核对全部 ingress（cloudflared 本身不受影响）。\n' \
        "$conf" "$wl_problem"
      ((rc < 1)) && rc=1
      return $rc
    fi
    # 空解析但顶层形态无法归类/含不可解析形态时
    # 明说真因（根序列/转义键等），不只报无路由
    local empty_unparsable empty_top_keys
    empty_unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null)
    empty_top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null)
    if [[ $empty_top_keys == *unclassified* ]]; then
      printf '[无法判定] 配置 %s 顶层起始形态无法归类（非块映射/flow 映射、含合并键或 flow 未闭合等），无法确认顶层路由键未被藏匿，请人工核对全部路由。\n' "$conf"
    elif [[ -n $empty_unparsable ]]; then
      printf '[无法判定] 配置 %s 含无法可靠解析的 YAML 形态（%s），相关 ingress 可能被漏检，请人工核对全部 ingress。\n' \
        "$conf" "$empty_unparsable"
    else
      printf '[无法判定] 配置 %s 中未解析到 ingress 路由，请人工核对。\n' "$conf"
    fi
    ((rc < 1)) && rc=1
    return $rc
  fi
  # 部分漏检即假干净（审计 M13）：配置中 hostname 出现次数多于
  # 解析出路由数时报无法判定，不许静默丢弃报正常。计数大小写
  # 不敏感（第八轮审计 8：Hostname 键也要计数），注释不计数。
  # unverified 时已解析行也不许标 [正常]（第九轮审计 9：锚点值
  # 会被捏造成主机名 "&a"），只标 [未核实]。
  local host_mentions route_count unparsable unverified=0
  # hostname 计数与解析器同口径（第四十八轮
  # M-B′）：只数真实 ingress 段集，惰性他段
  # hostname 不触发部分漏检误报。
  host_mentions=$(_tsm_tunnel_ingress_body "$conf" 2>/dev/null |
    tr -d '\000' | _tsm_tunnel_strip_comments segment |
    grep -aoiE "[\"']?hostname[\"']?[[:space:]]*:" | wc -l)
  # 裸 null hostname 已按 catch-all 在 orphans 列出（第十轮 4），
  # 不计入 hostname 漏检计数；引号 "null" 字面主机名仍计数。
  local null_host_mentions
  null_host_mentions=$(_tsm_tunnel_ingress_body "$conf" 2>/dev/null |
    tr -d '\000' | _tsm_tunnel_strip_comments segment |
    grep -aoE "[\"']?hostname[\"']?[[:space:]]*:[[:space:]]*(null|Null|NULL|~)([,}]|[[:space:]]|$)" | wc -l)
  host_mentions=$((host_mentions - null_host_mentions))
  route_count=$(printf '%s\n' "$routes" | grep -c .)
  if ((host_mentions > route_count)); then
    printf '[无法判定] 配置 %s 含 %s 处 hostname 仅解析出 %s 条路由（可能含跨行 flow 式写法），请人工核对全部 ingress。\n' \
      "$conf" "$host_mentions" "$route_count"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  # 转义键/显式键/block scalar/大小写键等计数也数不到或会捏造
  # 路由的形态，单独检测（第八轮审计 8、第九轮审计 9）。
  unparsable=$(tsm_tunnel_yaml_unparsable "$conf" 2>/dev/null)
  if [[ -n $wl_problem ]]; then
    printf '[无法判定] 配置 %s 不在 tvm 白名单文法内：%s。以下路由只作纵深提取、不作干净结论；按提示改成标准形态，或保留并手动核对全部 ingress（cloudflared 本身不受影响）。\n' \
      "$conf" "$wl_problem"
    ((rc < 1)) && rc=1
    unverified=1
  elif [[ -n $unparsable ]]; then
    printf '[无法判定] 配置 %s 含无法可靠解析的 YAML 形态（%s），相关 ingress 可能被漏检，请人工核对全部 ingress。\n' \
      "$conf" "$unparsable"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  # 顶层路由/模式键与 ingress 并存（第十八轮低危、第十九
  # 轮中危 10/低危、第二十轮中危 12/13）：url:/token:/
  # token-file: 哪份生效语义未验，warp-routing: 打开
  # WARP 私网路由、bastion/socks5/hello-world/
  # quick-tunnel 模式（顶层键、ingress service:
  # bastion/socks-proxy、originRequest bastionMode）
  # 绕过 ingress 使其不是完整可达面，顶层起始形态无法
  # 归类时无法确认路由键未被藏匿——一律保守降级无法
  # 判定，已解析行只标 [未核实]。只报键名，token 值
  # 绝不输出。
  local top_keys top_key routing_keys="" mode_keys=""
  local warp_routing=0 top_unclassified=0
  top_keys=$(_tsm_tunnel_top_keys_present "$conf" 2>/dev/null)
  for top_key in $top_keys; do
    case $top_key in
      warp-routing) warp_routing=1 ;;
      bastion|socks5|hello-world|quick-tunnel|socks-proxy)
        [[ -n $mode_keys ]] && mode_keys+="/"
        mode_keys+=$top_key
        ;;
      unclassified) top_unclassified=1 ;;
      *)
        [[ -n $routing_keys ]] && routing_keys+="/"
        routing_keys+="$top_key:"
        ;;
    esac
  done
  if [[ -n $routing_keys ]]; then
    printf '[无法判定] 配置 %s 含顶层 %s 与 ingress 并存，实际生效路由语义未验（token/token-file 为远程管理、url/unix-socket 为单服务转发），请人工核对全部路由。\n' \
      "$conf" "$routing_keys"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  if ((warp_routing)); then
    printf '[无法判定] 配置 %s 含顶层 warp-routing:（WARP 私网路由），ingress 不是完整可达面，不能排除面板/Vaultwarden 经 WARP 私网路由可达，请人工核对 WARP 路由与 Access 策略。\n' \
      "$conf"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  if [[ -n $mode_keys ]]; then
    printf '[无法判定] 配置 %s 含 bastion/socks5/hello-world/quick-tunnel 模式（%s，顶层键、ingress service: bastion/socks-proxy 或 originRequest bastionMode），该模式绕过 ingress 路由或为试用隧道，ingress 不是完整路由来源，请人工核对全部路由。\n' \
      "$conf" "$mode_keys"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  if ((top_unclassified)); then
    printf '[无法判定] 配置 %s 顶层起始形态无法归类（非块映射/flow 映射、含合并键或 flow 未闭合等），无法确认顶层路由键未被藏匿，请人工核对全部路由。\n' \
      "$conf"
    ((rc < 1)) && rc=1
    unverified=1
  fi
  # 运行进程与被核对配置绑定（第十七轮中危 11、第十八
  # 轮中危 11）：实际 --config 不一致或 token 远程管理
  # 时，本文件路由不是实际路由，已解析行只标 [未核实]
  # 并报无法判定。运行证据传真实 comm 扫描结果，不再
  # 恒传 0——否则 comm 不可读/为空的 unknown 进程与
  # 改名隧道在 tunnel_report 侧永远不降级。绑定助手在
  # vhm-link.sh，manager 一并加载；助手缺失时无法确认
  # 绑定，同样 fail-closed。枚举边界见绑定助手注释。
  local cf_evidence=0
  if declare -F _tsm_cloudflared_running >/dev/null &&
     _tsm_cloudflared_running; then
    cf_evidence=1
  fi
  if declare -F _tsm_cloudflared_config_binding >/dev/null; then
    if ! _tsm_cloudflared_config_binding "$conf" "$cf_evidence"; then
      printf '[无法判定] %s，以下路由不作正常结论。\n' \
        "$_TSM_CLOUDFLARED_BINDING_REASON"
      ((rc < 1)) && rc=1
      unverified=1
    fi
  else
    printf '[无法判定] 无法确认运行中 cloudflared 与被核对配置的绑定，以下路由不作正常结论。\n'
    ((rc < 1)) && rc=1
    unverified=1
  fi
  while IFS=$'\t' read -r host svc; do
    [[ -n ${host:-} ]] || continue
    host=$(tsm_strip_ctrl "$host"); svc=$(tsm_strip_ctrl "$svc")
    if tsm_tunnel_is_vaultwarden "$host" "$svc"; then
      rc=2
      printf '[警告] %s -> %s 疑似 Vaultwarden 经隧道暴露公网。\n' "$host" "$svc"
      printf '  若确为公网模式，逐项核对防护：/admin 已用 Cloudflare 规则拦截（仅 tailnet）、开放注册已关闭（SIGNUPS_ALLOWED=false）、主密码强口令+两步验证、WAF/速率限制已启用。\n'
      printf '  默认建议：Vaultwarden 只走 tailnet，隧道只给真正公开的服务。\n'
    elif risk_label=$(_tsm_tunnel_unix_sock_high_risk_label \
        "$(_tsm_tunnel_unix_socket_path "$svc")"); then
      # 高危 socket 经隧道暴露（第二十七轮中危 10）
      rc=2
      printf '[警告] %s -> %s 疑似高危 unix socket（%s）经隧道暴露公网：该 socket 是宿主机控制面，公网可达等于交出控制权。立即移除该 ingress，控制面只走 tailnet/本机。\n' "$host" "$svc" "$risk_label"
    elif _tsm_tunnel_unix_sock_is_panel "$(_tsm_tunnel_unix_socket_path "$svc")"; then
      # unix socket 路径含 1panel/1-panel（第二十一轮
      # 中危 8、第二十二轮低危变体）：
      # 面板经隧道暴露同 Vaultwarden 口径警告，不标正常。
      rc=2
      printf '[警告] %s -> %s 疑似 1Panel 面板经隧道暴露公网（unix socket 路径含 1panel/1-panel）。面板应只走 tailnet，隧道只给真正公开的服务。\n' "$host" "$svc"
    elif mgmt_reason=$(_tsm_tunnel_mgmt_route_reason \
        "$host" "$svc"); then
      # 管理面路由（白名单审计 M2）：面板/SSH 实际
      # 端口与管理域名 token 与危险门同口径，命中
      # 不标正常；ssh.socket 未核实类标未核实。
      if [[ $mgmt_reason == *未核实* ]]; then
        ((rc < 1)) && rc=1
        printf '[未核实] %s -> %s 疑似管理面经隧道暴露（%s），不作正常结论，请人工核对该路由。\n' \
          "$host" "$svc" "$mgmt_reason"
      else
        rc=2
        printf '[警告] %s -> %s 疑似管理面（%s）经隧道暴露公网。管理面只走 tailnet，隧道只给真正公开的服务，请立即移除该 ingress。\n' \
          "$host" "$svc" "$mgmt_reason"
      fi
    elif tsm_tunnel_suspect_local_vw "$svc"; then
      ((rc < 1)) && rc=1
      printf '[注意] %s -> %s：8080 是 Vaultwarden 常见端口且未配置 TSM_VW_PORTS，无法排除本地/内网型 Vaultwarden；请配置 TSM_VW_PORTS 或人工确认该服务身份。\n' "$host" "$svc"
    elif ((unverified)); then
      printf '[未核实] %s -> %s（配置含无法可靠解析形态，此行不作正常结论）\n' "$host" "$svc"
    else
      printf '[正常] %s -> %s\n' "$host" "$svc"
    fi
  done <<<"$routes"
  # catch-all/path-only 逐条判定（第九轮审计 8）：指向
  # Vaultwarden 警告 rc=2；指向真实服务至少计数展示并报注意
  # （全部主机名都路由到它）；http_status 终结规则是标准形态。
  if [[ -n $orphans ]]; then
    local orphan_count label
    orphan_count=$(printf '%s\n' "$orphans" | grep -c .)
    printf '无 hostname 的 ingress 条目：%s 条（catch-all/path-only，匹配全部主机名，逐条列出）\n' "$orphan_count"
    while IFS=$'\t' read -r svc path; do
      [[ -n ${svc:-} ]] || continue
      path=$(tsm_strip_ctrl "$path"); svc=$(tsm_strip_ctrl "$svc")
      if [[ -n $path ]]; then
        label="path-only（path=$path）"
      else
        label="catch-all"
      fi
      if [[ $svc == "-" ]]; then
        ((rc < 1)) && rc=1
        printf '[无法判定] %s 条目 hostname/service 为裸 null 或缺 service（YAML null 即无主机名限制），请人工核对该 ingress。\n' "$label"
      elif tsm_tunnel_is_vaultwarden "" "$svc" ||
         [[ ${path,,} == *vault* || ${path,,} == *bitwarden* ]]; then
        rc=2
        printf '[警告] %s -> %s 疑似 Vaultwarden 经隧道暴露公网（无 hostname 限制，全部主机名均可达）。\n' "$label" "$svc"
        printf '  若确为公网模式，逐项核对防护：/admin 已用 Cloudflare 规则拦截（仅 tailnet）、开放注册已关闭（SIGNUPS_ALLOWED=false）、主密码强口令+两步验证、WAF/速率限制已启用。\n'
        printf '  默认建议：Vaultwarden 只走 tailnet，隧道只给真正公开的服务。\n'
      elif risk_label=$(_tsm_tunnel_unix_sock_high_risk_label \
          "$(_tsm_tunnel_unix_socket_path "$svc")"); then
        rc=2
        printf '[警告] %s -> %s 疑似高危 unix socket（%s）经隧道暴露公网（无 hostname 限制，全部主机名均可达）：该 socket 是宿主机控制面。立即移除该 ingress。\n' "$label" "$svc" "$risk_label"
      elif _tsm_tunnel_unix_sock_is_panel "$(_tsm_tunnel_unix_socket_path "$svc")"; then
        rc=2
        printf '[警告] %s -> %s 疑似 1Panel 面板经隧道暴露公网（unix socket 路径含 1panel/1-panel，无 hostname 限制，全部主机名均可达）。面板应只走 tailnet。\n' "$label" "$svc"
      elif mgmt_reason=$(_tsm_tunnel_mgmt_route_reason \
          "" "$svc"); then
        # 无 hostname 管理面路由（白名单审计 M2）：
        # 与具名路由同口径，全部主机名均可达更危险。
        if [[ $mgmt_reason == *未核实* ]]; then
          ((rc < 1)) && rc=1
          printf '[未核实] %s -> %s 疑似管理面经隧道暴露（%s，无 hostname 限制），不作正常结论，请人工核对该 ingress。\n' \
            "$label" "$svc" "$mgmt_reason"
        else
          rc=2
          printf '[警告] %s -> %s 疑似管理面（%s）经隧道暴露公网（无 hostname 限制，全部主机名均可达）。管理面只走 tailnet，请立即移除该 ingress。\n' \
            "$label" "$svc" "$mgmt_reason"
        fi
      elif [[ $svc == http_status:404 ]]; then
        if ((unverified)); then
          printf '[未核实] %s -> %s（配置含无法可靠解析形态，此行不作正常结论）\n' "$label" "$svc"
        else
          printf '[正常] %s -> %s\n' "$label" "$svc"
        fi
      elif [[ $svc == http_status:* ]]; then
        # 非 404 终结（第四十六轮 M-C）：对全部主机
        # 名返回该状态，计公开路由面，不标正常
        # catch-all；自动改写亦拒绝丢弃（setup 门）。
        ((rc < 1)) && rc=1
        printf '[注意] %s -> %s：非 http_status:404 终结规则，全部主机名均返回该状态，请确认这正是意图。\n' "$label" "$svc"
      elif ((unverified)); then
        ((rc < 1)) && rc=1
        printf '[未核实] %s -> %s（配置含无法可靠解析形态，此条目归属不作结论）\n' "$label" "$svc"
      else
        ((rc < 1)) && rc=1
        if tsm_tunnel_suspect_local_vw "$svc"; then
          printf '[注意] %s -> %s：全部主机名均路由到此服务，且 8080 是 Vaultwarden 常见端口、未配置 TSM_VW_PORTS，无法排除本地/内网型 Vaultwarden，请人工确认。\n' "$label" "$svc"
        else
          printf '[注意] %s -> %s：全部主机名均路由到此服务，请确认这正是意图且该服务确可公开。\n' "$label" "$svc"
        fi
      fi
    done <<<"$orphans"
  fi
  return $rc
}
