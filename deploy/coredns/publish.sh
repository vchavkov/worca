#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf '%s\n' "$1" >&2; exit 1; }

# Defense in depth: the protected job and its existing Entra federation are the
# authorization boundary. Do not use this helper with local Azure credentials.
[[ ${GITHUB_ACTIONS:-} == true && ${GITHUB_EVENT_NAME:-} == workflow_dispatch &&
   ${GITHUB_REPOSITORY:-} == vchavkov/worca && ${GITHUB_REF:-} == refs/heads/dev &&
   ${GITHUB_WORKFLOW_REF:-} == vchavkov/worca/.github/workflows/aks-image.yml@refs/heads/dev &&
   ${PUBLISH_RESOLVER:-} == true ]] || fail 'Not the opted-in WorCA dev publisher workflow'
[[ ${REGISTRY:-} =~ ^[a-z0-9]+\.azurecr\.io$ ]] || fail 'Invalid configured ACR login server'
[[ $# == 1 ]] || fail 'Expected only prepare or publish'

builder="${BASH_SOURCE[0]%/*}/build.py"
work="${RUNNER_TEMP:?}/worca-resolver"
oci="$work/oci"

case $1 in
  prepare)
    mkdir -- "$work"
    mkdir -- "$work/upstream"
    fetch() {
      curl --disable --fail --silent --show-error --location --proto '=https' \
        --proto-redir '=https' --max-time 120 --output "$work/upstream/$2" "$1"
    }
    release=https://github.com/coredns/coredns/releases/download/v1.14.3
    asset=coredns_1.14.3_linux_arm64.tgz
    fetch "$release/$asset" "$asset"
    fetch "$release/$asset.sha256" "$asset.sha256"
    fetch 'https://raw.githubusercontent.com/coredns/coredns/17fceec6d93fd1dde5ba6888c363f131ff6d647f/LICENSE' LICENSE
    python3 -I "$builder" build "$work/upstream" "$oci"
    ;;
  publish)
    : "${GITHUB_STEP_SUMMARY:?}"
    digest=$(python3 -I "$builder" verify "$oci")
    ref="$REGISTRY/worca/coredns@$digest"
    auth_dir=$(mktemp -d "${RUNNER_TEMP}/worca-resolver-auth.XXXXXX")
    trap 'rm -rf -- "$auth_dir"' EXIT
    auth="$auth_dir/auth.json"
    az acr login --name "${REGISTRY%%.*}" --expose-token --query accessToken -o tsv |
      skopeo login --authfile "$auth" --username 00000000-0000-0000-0000-000000000000 \
        --password-stdin "$REGISTRY"
    # No tag is written. Fail rather than letting the transport rewrite the manifest.
    skopeo copy --preserve-digests --dest-authfile "$auth" \
      "oci:$oci:worca-coredns-1.14.3-arm64" "docker://$ref"
    actual=$(skopeo inspect --authfile "$auth" --raw "docker://$ref" | sha256sum)
    [[ ${actual%% *} == "${digest#sha256:}" ]] || fail 'ACR manifest read-back digest mismatch'
    printf 'Verified resolver: `%s`\n' "$ref" >> "$GITHUB_STEP_SUMMARY"
    ;;
  *) fail 'Expected only prepare or publish' ;;
esac
