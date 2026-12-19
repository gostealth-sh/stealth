#!/usr/bin/env bash
# Installs the pinned nargo and bb into circuits/.toolchain/bin, checking each download against the SHA-256 digest
# published with its GitHub release. The toolchain is local to this repository: the global ~/.nargo and ~/.bb are
# left alone, since other projects pin other versions.
#
# Versions:
# - bb 6.1.0, chosen on 2026-12-03: the latest stable Barretenberg release (GitHub release v6.1.0, 2026-11-19, tag
#   commit 6595672, `Latest` in aztec-packages and in the barretenberg mirror; npm `latest` of
#   @aztec-foundation/bb.js). It keeps the small-subgroup IPA soundness fix (commit 58bf73a, first released in
#   v5.0.0): its Solidity verifier opens the grand sum at 1 (NUM_SMALL_IPA_OPENING_CLAIMS = 5). 6.x draws full-width
#   Fiat-Shamir challenges (a69ffdf), so the verifier has no splitChallenge. It replaces 5.2.1 (chosen on
#   2026-10-13); proofs made with one do not verify with the other. bbup's compatibility table is never used: it has
#   mapped Noir releases to nightlies that predate security fixes, so versions are pinned here.
#   The archive digests below are GitHub's published digests, equal for the same assets in aztec-packages and in the
#   barretenberg mirror, and recomputed on archives downloaded from both on 2026-12-03.
# - nargo 1.0.0, chosen on 2026-11-03: the first stable Noir release (GitHub release v1.0.0, 2026-10-29, commit
#   275d3ab; npm `latest` for every @noir-lang package), replacing 1.0.0-beta.25. It compiles the transact circuit to
#   the same ACIR bytecode as beta.25: the SHA-256 of the bytecode is pinned in packages/sdk/test/circuit.test.ts.
#   bb 6.1.0 is built on Noir 1.0.0-rc.3 and proves the witness nargo 1.0.0 writes; on this bytecode it produces the
#   same VK as bb 5.2.1 did. See docs/elysium/dependency-check.md, sections "Barretenberg" and "Noir".
#   From 1.0.0 the release ships nargo in the noir-<target> archives (no more nargo-<target>).
#
# Usage: circuits/scripts/toolchain.sh          install (no-op when already installed)
#        source circuits/scripts/toolchain.sh   from another script: also puts the toolchain first on PATH
set -euo pipefail

NARGO_VERSION="1.0.0"
BB_VERSION="6.1.0"

TOOLCHAIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/.toolchain"
TOOLCHAIN_BIN="$TOOLCHAIN_DIR/bin"

_platform() {
    case "$(uname -s)-$(uname -m)" in
        Darwin-arm64) echo "darwin-arm64" ;;
        Darwin-x86_64) echo "darwin-amd64" ;;
        Linux-aarch64 | Linux-arm64) echo "linux-arm64" ;;
        Linux-x86_64) echo "linux-amd64" ;;
        *) echo "unsupported platform: $(uname -s)-$(uname -m)" >&2; return 1 ;;
    esac
}

_nargo_asset() {
    case "$1" in
        darwin-arm64) echo "noir-aarch64-apple-darwin.tar.gz ac2166fc06fe289fd2524f9eb9da228550159c976e88c1013bfc6d0e0b4a2309" ;;
        darwin-amd64) echo "noir-x86_64-apple-darwin.tar.gz a68f08c656d7b2e0160feee4194feea790d49e582b40b873a72dc8473d73d64f" ;;
        linux-arm64) echo "noir-aarch64-unknown-linux-gnu.tar.gz b4ad6521a580c576548f1fc8240d7f2b245ab569a9e8dde33ec0dd6b8cd55056" ;;
        linux-amd64) echo "noir-x86_64-unknown-linux-gnu.tar.gz a62f5b44a6db8ca8f0c20f841aa788ea56776e5aaf2ebd672c02dcf397901264" ;;
    esac
}

_bb_asset() {
    case "$1" in
        darwin-arm64) echo "barretenberg-arm64-darwin.tar.gz ae98e57a3a8ad0623276325808a72771ad23afbf119c1725efbdeba9b1fa9a3d" ;;
        darwin-amd64) echo "barretenberg-amd64-darwin.tar.gz 6c2eff9dc7b3e6bdbda3879aa821269fbb6cb1ba3356b0667fccb2f1a9af2b5b" ;;
        linux-arm64) echo "barretenberg-arm64-linux.tar.gz 92cfa2d2b4143caf722e21ea60ecda27f1e3453177743d835fdddb7898739f78" ;;
        linux-amd64) echo "barretenberg-amd64-linux.tar.gz 6146d8a9fbe15f6b200397bddd29dde4dc154ae9736be7a4040fb0783ada5ceb" ;;
    esac
}

_sha256() {
    if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# Downloads a release asset, checks its digest and extracts the named binary into TOOLCHAIN_BIN.
_install() {
    local url=$1 digest=$2 binary=$3
    local tmp
    tmp="$(mktemp -d)"
    curl -fsSL "$url" -o "$tmp/asset.tar.gz"
    local actual
    actual="$(_sha256 "$tmp/asset.tar.gz")"
    if [ "$actual" != "$digest" ]; then
        echo "checksum mismatch for $url: expected $digest, got $actual" >&2
        rm -rf "$tmp"
        return 1
    fi
    tar -xzf "$tmp/asset.tar.gz" -C "$tmp"
    mkdir -p "$TOOLCHAIN_BIN"
    mv "$(find "$tmp" -type f -name "$binary" | head -1)" "$TOOLCHAIN_BIN/$binary"
    chmod +x "$TOOLCHAIN_BIN/$binary"
    rm -rf "$tmp"
}

# Fails unless the installed binaries are exactly the pinned versions.
toolchain_check() {
    "$TOOLCHAIN_BIN/nargo" --version | grep -q "nargo version = $NARGO_VERSION$" ||
        { echo "circuits/.toolchain: nargo is not $NARGO_VERSION" >&2; return 1; }
    [ "$("$TOOLCHAIN_BIN/bb" --version)" = "$BB_VERSION" ] ||
        { echo "circuits/.toolchain: bb is not $BB_VERSION" >&2; return 1; }
}

toolchain_install() {
    if [ -x "$TOOLCHAIN_BIN/nargo" ] && [ -x "$TOOLCHAIN_BIN/bb" ] && toolchain_check 2>/dev/null; then
        return 0
    fi
    local platform asset digest
    platform="$(_platform)"
    read -r asset digest <<<"$(_nargo_asset "$platform")"
    _install "https://github.com/noir-lang/noir/releases/download/v$NARGO_VERSION/$asset" "$digest" nargo
    read -r asset digest <<<"$(_bb_asset "$platform")"
    _install "https://github.com/AztecProtocol/aztec-packages/releases/download/v$BB_VERSION/$asset" "$digest" bb
    toolchain_check
}

toolchain_install
export PATH="$TOOLCHAIN_BIN:$PATH"
