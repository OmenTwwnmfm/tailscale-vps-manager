#!/usr/bin/env bash
# release.yml 发布前 Release 状态预检（第二十七轮中危 11）。
#
# 此前预检用 GET /releases/tags/<tag>：该端点只返回已发布
# Release，draft 一律 404——「draft 预存附件拒绝」分支是
# 死代码，带污染附件的 draft 会被当成不存在，随后
# gh release create 撞名失败或上传进污染 draft。改走
# list releases（带 token 时含 draft），分页全取后按
# tag_name 精确匹配，draft/已发布同 tag 并存也逐个判定。
#
# 环境：GITHUB_REPOSITORY、GITHUB_REF_NAME、GH_TOKEN。
# stdout 输出状态词：none（无同 tag Release）或
# draft-empty（有空 draft，可直接上传）。
# 退出码：0 可继续；1 拒绝（已发布/预存附件）；
# 2 查询或解析失败（fail-closed，绝不按不存在放行）。
set -uo pipefail

repo=${GITHUB_REPOSITORY:-}
tag=${GITHUB_REF_NAME:-}
if [[ -z $repo || -z $tag ]]; then
  echo "::error::release-preflight 缺少 GITHUB_REPOSITORY/GITHUB_REF_NAME，拒绝继续。"
  exit 2
fi

out=""
if ! out=$(gh api --paginate \
    "repos/$repo/releases?per_page=100" 2>&1); then
  echo "::error::list releases 查询失败，拒绝继续：$out"
  exit 2
fi

# --paginate 输出是多个 JSON 数组首尾相接，逐段解码合并；
# 任一段畸形、条目字段类型异常一律解析失败（退出 2）。
printf '%s' "$out" | TAG="$tag" python3 -c '
import json, os, sys
tag = os.environ["TAG"]
raw = sys.stdin.read()
dec = json.JSONDecoder()
items, idx = [], 0
try:
    while True:
        while idx < len(raw) and raw[idx] in " \t\r\n":
            idx += 1
        if idx >= len(raw):
            break
        page, idx = dec.raw_decode(raw, idx)
        if not isinstance(page, list):
            raise ValueError("page not list")
        items.extend(page)
except Exception as e:
    print("::error::list releases 输出解析失败（%s），拒绝继续。" % e)
    sys.exit(2)
matches = []
for it in items:
    if not isinstance(it, dict):
        print("::error::list releases 条目类型异常，拒绝继续。")
        sys.exit(2)
    if it.get("tag_name") == tag:
        matches.append(it)
if not matches:
    print("none")
    sys.exit(0)
for it in matches:
    draft = it.get("draft")
    assets = it.get("assets")
    if not isinstance(draft, bool) or not isinstance(assets, list):
        print("::error::同 tag Release 字段类型异常（draft/assets），拒绝继续。")
        sys.exit(2)
    if not draft:
        print("::error::Release %s 已发布，禁止覆盖附件。附件有误须撤下明说并发新版本。" % tag)
        sys.exit(1)
    if assets:
        print("::error::draft Release %s 已有 %d 个预存附件，拒绝上传防污染。请人工检查后删除该 draft 再重跑。" % (tag, len(assets)))
        sys.exit(1)
print("draft-empty")
'
