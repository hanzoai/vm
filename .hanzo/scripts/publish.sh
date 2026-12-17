#!/usr/bin/env bash
# Publish release artifacts from native Hanzo Factory CI (ci.hanzo.ai / git.hanzo.ai)
# to BOTH:
#   1. Native Factory Release (${GITHUB_SERVER_URL:-https://factory.hanzo.ai})
#   2. GitHub mirror Release (https://api.github.com/repos/hanzoai/vm)
# Idempotent on (tag, filename). Never fails on concurrent matrix jobs creating the draft.
set -euo pipefail

dir=${1:?usage: publish.sh <dist-dir> [tag]}
tag=${2:-${TAG:-${GITHUB_REF_NAME:?TAG or GITHUB_REF_NAME required}}}
repo=${GH_REPO:-${GITHUB_REPOSITORY:-hanzoai/vm}}
sha=${GITHUB_SHA:-$(git rev-parse HEAD)}

# 1. Native Factory Release (Forgejo/Gitea API v1)
forge_url=${FORGE_URL:-${GITHUB_SERVER_URL:-https://factory.hanzo.ai}}
forge_url=${forge_url%/}
forge_tok=${FORGE_TOKEN:-${GITHUB_TOKEN:-}}
if [ -n "$forge_tok" ]; then
  fapi="$forge_url/api/v1/repos/$repo"
  fauth=(-H "Authorization: token $forge_tok" -H "Accept: application/json")
  fid=$(curl -fsS "${fauth[@]}" "$fapi/releases/tags/$tag" 2>/dev/null | jq -r '.id // empty' || true)
  if [ -z "$fid" ]; then
    fid=$(curl -fsS "${fauth[@]}" "$fapi/releases?limit=50" 2>/dev/null | jq -r --arg t "$tag" 'first(.[]|select(.tag_name==$t)|.id)//empty' || true)
  fi
  if [ -z "$fid" ]; then
    curl -fsS -X POST "${fauth[@]}" -H "Content-Type: application/json" \
      -d "$(jq -nc --arg t "$tag" --arg s "$sha" '{tag_name:$t,target_commitish:$s,name:("Hanzo VM " + $t),draft:true}')" \
      "$fapi/releases" >/dev/null || true
    fid=$(curl -fsS "${fauth[@]}" "$fapi/releases?limit=50" | jq -r --arg t "$tag" 'first(.[]|select(.tag_name==$t)|.id)//empty')
  fi
  if [ -n "$fid" ]; then
    for f in "$dir"/*; do
      [ -f "$f" ] || continue
      n=$(basename "$f")
      old=$(curl -fsS "${fauth[@]}" "$fapi/releases/$fid/assets" | jq -r --arg n "$n" '.[]|select(.name==$n)|.id')
      for oid in $old; do
        curl -fsS -X DELETE "${fauth[@]}" "$fapi/releases/$fid/assets/$oid" >/dev/null
      done
      code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${fauth[@]}" \
        -F "attachment=@$f" "$fapi/releases/$fid/assets?name=$n")
      [ "$code" = 201 ] || { echo "::error::factory upload $n failed ($code)"; exit 1; }
      echo "factory: uploaded $n"
    done
  else
    echo "::warning::could not resolve Factory release id for $tag"
  fi
fi

# 2. GitHub Mirror Release (requires org secret GH_PAT on git.hanzo.ai)
gh_tok=${GH_PAT:-}
if [ -n "$gh_tok" ]; then
  gapi="https://api.github.com/repos/$repo"
  gup="https://uploads.github.com/repos/$repo"
  gauth=(-H "Authorization: Bearer $gh_tok" -H "Accept: application/vnd.github+json")
  gid() { curl -fsS "${gauth[@]}" "$gapi/releases?per_page=100" | jq -r --arg t "$tag" 'first(.[]|select(.tag_name==$t)|.id)//empty'; }
  id=$(gid)
  if [ -z "$id" ]; then
    curl -fsS -X POST "${gauth[@]}" \
      -d "$(jq -nc --arg t "$tag" --arg s "$sha" '{tag_name:$t,target_commitish:$s,name:("Hanzo VM " + $t),draft:true,generate_release_notes:true}')" \
      "$gapi/releases" >/dev/null || true
    id=$(gid)
  fi
  [ -n "$id" ] || { echo "::error::no GitHub mirror release for $tag"; exit 1; }
  for f in "$dir"/*; do
    [ -f "$f" ] || continue
    n=$(basename "$f")
    old=$(curl -fsS "${gauth[@]}" "$gapi/releases/$id/assets?per_page=100" | jq -r --arg n "$n" '.[]|select(.name==$n)|.id')
    for oid in $old; do
      curl -fsS -X DELETE "${gauth[@]}" "$gapi/releases/assets/$oid" >/dev/null
    done
    code=$(curl -s -o /dev/null -w '%{http_code}' -X POST "${gauth[@]}" \
      -H 'Content-Type: application/octet-stream' --data-binary @"$f" \
      "$gup/releases/$id/assets?name=$n")
    [ "$code" = 201 ] || { echo "::error::github mirror upload $n failed ($code)"; exit 1; }
    echo "github-mirror: uploaded $n"
  done
else
  echo "::warning::GH_PAT not set; skipped GitHub mirror release upload"
fi
