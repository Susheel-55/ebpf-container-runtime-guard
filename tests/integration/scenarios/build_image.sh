#!/bin/bash
# build_image.sh — Build scenario test image (preset proxy args, auto-builds when network is available)
# Usage: bash build_image.sh <image_tag>
#   Image name determines Dockerfile: ebpf-test:mount → tests/images/Dockerfile.mount
#   Build context: project root

set -e
TAG="$1"
SCENARIOS_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCENARIOS_DIR/../../.." && pwd)"

if [ -z "$TAG" ]; then
    echo "Usage: bash build_image.sh <image_tag>"
    exit 1
fi

IMAGE_NAME="${TAG##*:}"
DOCKERFILE="$PROJECT_ROOT/tests/images/Dockerfile.${IMAGE_NAME}"

echo "--- Building $TAG ---"
echo "  Dockerfile: $DOCKERFILE"
echo "  Context:    $PROJECT_ROOT"

# Skip if image already exists
if docker image inspect "$TAG" > /dev/null 2>&1; then
    echo "  Image already exists, skipping build"
    exit 0
fi

# Build (use host network to share host DNS/proxy)
# Proxy can be overridden: PROXY=http://1.2.3.4:7890 bash build_image.sh <tag>; set PROXY= for no proxy
PROXY="${PROXY:-http://192.168.65.1:7890}"
PROXY_ARGS=()
if [ -n "$PROXY" ]; then
    PROXY_ARGS=(--build-arg "HTTP_PROXY=$PROXY" --build-arg "HTTPS_PROXY=$PROXY")
fi
if docker build --network host -t "$TAG" \
    "${PROXY_ARGS[@]}" \
    -f "$DOCKERFILE" "$PROJECT_ROOT" > /tmp/build_${IMAGE_NAME}.log 2>&1; then
    echo "  ✅ Build succeeded"
else
    echo "  ❌ Build failed (possible proxy/network issue)"
    if [ -n "$PROXY" ]; then
        echo "     Check: is proxy reachable ($PROXY); retry with PROXY= if no proxy"
    else
        echo "     Check: network/DNS (no proxy used)"
    fi
    echo "     Log: /tmp/build_${IMAGE_NAME}.log"
    sudo cat /tmp/build_${IMAGE_NAME}.log | tail -5
    exit 1
fi