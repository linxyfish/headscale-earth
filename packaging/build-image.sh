#!/usr/bin/env bash
set -euo pipefail

# bash packaging/build-image.sh [--push] REGISTRY/REPO:TAG [arm64|amd64|both]
output=--load
if [[ ${1:-} == --push ]]; then
    output=--push
    shift
fi
image=${1:-}
if [[ $# -gt 2 || ${image##*/} != ?*:?* || ( $output == --push && $image != */* ) ]]; then
    echo 'Usage: bash packaging/build-image.sh [--push] REGISTRY/REPO:TAG [arm64|amd64|both]' >&2
    exit 2
fi
case "${2:-$(go env GOHOSTARCH)}" in
    arm64) arches=(arm64) ;;
    amd64) arches=(amd64) ;;
    both) arches=(arm64 amd64) ;;
    *) echo 'Choose arm64, amd64 or both.' >&2; exit 2 ;;
esac

cd "$(dirname "$0")/.."
context=$(mktemp -d /tmp/headscale-image.XXXXXXXX)
trap 'rm -rf -- "${context:?}"' EXIT
platforms=''
for arch in "${arches[@]}"; do
    echo "Building headscale for linux/$arch"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=readonly -trimpath \
        -o "$context/headscale-$arch" ./cmd/headscale
    platforms="${platforms:+$platforms,}linux/$arch"
done

docker buildx build "$output" --platform "$platforms" --tag "$image" \
    --file packaging/Dockerfile "$context"
