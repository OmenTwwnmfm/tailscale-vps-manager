#!/usr/bin/env bash
set -euo pipefail

tag=${GITHUB_REF_NAME:-}
if [[ ! $tag =~ ^v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]{0,5})$ ]]; then
  echo '::error::Invalid release tag name; expected vX.Y.Z.' >&2
  exit 1
fi

expected_commit=$(git rev-parse --verify 'HEAD^{commit}')
git_options=()
if [[ -n ${GH_TOKEN:-} ]]; then
  auth=$(printf 'x-access-token:%s' "$GH_TOKEN" | base64 -w0)
  git_options+=(-c "http.https://github.com/.extraheader=AUTHORIZATION: basic $auth")
fi
git "${git_options[@]}" fetch --no-tags origin \
  "+refs/tags/$tag:refs/tags/$tag"

if [[ $(git cat-file -t "refs/tags/$tag") != tag ]]; then
  echo '::error::Release requires an annotated, signed tag; refusing a commit reference.' >&2
  exit 1
fi
if [[ $(git rev-parse --verify "refs/tags/$tag^{commit}") != "$expected_commit" ]]; then
  echo '::error::Fetched tag does not match the checked-out commit; refusing release.' >&2
  exit 1
fi
echo "Restored annotated release tag: $tag ($expected_commit); signature verification follows."
