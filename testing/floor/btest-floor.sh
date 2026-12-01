#!/usr/bin/env bash
#
# btest-floor.sh — build any spicy-<name> analyzer package inside a pinned
# official zeek/zeek:<floor> image and run its full btest suite there. Proves
# the package builds and the baselines hold on the oldest Zeek line it supports,
# independent of the host's newer Zeek install.
#
# Generic: the only package-specific value is the image tag, derived from the
# package directory name (IMAGE = <basename>-test:<ZEEK_VERSION>). The package
# is built via its own CMakeLists the way zkg builds it, so the harness needs no
# knowledge of the analyzer name or its Spicy/evt sources.
#
# Usage:
#   testing/floor/btest-floor.sh .                  # full btest suite (default)
#   testing/floor/btest-floor.sh . shell            # interactive shell
#   ZEEK_VERSION=7.2.2 testing/floor/btest-floor.sh .   # pin a different tag
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "usage: $(basename "$0") <package-dir> [test|shell]" >&2
    exit 1
fi

pkg="$(cd "$1" && pwd)"
mode="${2:-test}"

ZEEK_VERSION="${ZEEK_VERSION:-7.0.0}"
ENGINE="${ENGINE:-podman}"

name="$(basename "$pkg")"            # e.g. spicy-whois
IMAGE="${name}-test:${ZEEK_VERSION}"

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo ">> Building ${IMAGE} (Zeek ${ZEEK_VERSION}) ..."
"${ENGINE}" build \
    --build-arg "ZEEK_VERSION=${ZEEK_VERSION}" \
    -t "${IMAGE}" \
    -f "${here}/Containerfile" \
    "${here}"

# The package is bind-mounted read-only and copied to a writable layer in the
# container. We purge any host-built artifacts (build/, *.hlto) first: a macOS
# build is invalid on Linux and the loader rejects it.
#
# The package is built the same way zkg builds it — CMake into build/ — so the
# .hlto lands in build/ where the package's testing/Scripts/get-zeek-env expects
# it on the plugin path. (An earlier shortcut built the .hlto into the repo root
# with bare spicyz; that diverged from the zkg layout and broke against the
# canonical get-zeek-env, which looks under build/.)
run_in_container() {
    "${ENGINE}" run --rm "${@:2}" \
        -v "${pkg}:/src:ro" \
        "${IMAGE}" bash -c "$1"
}

BUILD='cp -r /src /work && cd /work && rm -rf build && \
       mkdir build && cd build && cmake .. && cmake --build . && cd ..'

case "${mode}" in
    shell)
        echo ">> Opening shell (package copied to /work, not yet built) ..."
        run_in_container '
            cp -r /src /work && cd /work && rm -rf build
            echo "Package copied to /work. Build it the zkg way with:"
            echo "  mkdir -p build && cd build && cmake .. && cmake --build ."
            exec bash
        ' -it
        ;;
    test)
        echo ">> Running btest suite under Zeek ${ZEEK_VERSION} ..."
        run_in_container "
            set -e
            ${BUILD}
            cd testing && btest -c btest.cfg
        "
        ;;
    *)
        echo "usage: $(basename "$0") <package-dir> [test|shell]" >&2
        exit 1
        ;;
esac
