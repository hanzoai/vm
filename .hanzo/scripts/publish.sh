#!/usr/bin/env bash
# Publish once on Hanzo Factory. Its app owns downstream mirrors.
set -euo pipefail

dir=${1:?usage: publish.sh <dist-dir> [tag]}
tag=${2:-${TAG:-${GITHUB_REF_NAME:?TAG or GITHUB_REF_NAME required}}}
repo=${FACTORY_REPO:-${GITHUB_REPOSITORY:-hanzoai/vm}}
sha=${GITHUB_SHA:-$(git rev-parse HEAD)}

factory_url=https://factory.hanzo.ai
factory_tok=${FACTORY_TOKEN:?Hanzo Factory release token required}
fapi="$factory_url/v1/repos/$repo"
fauth=(-H "Authorization: token $factory_tok" -H "Accept: application/json")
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
  echo "::error::could not resolve Hanzo Factory release id for $tag" >&2
  exit 1
fi
