#!/bin/sh
# Routier installer for Linux and macOS.
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/nowaalex/routier/main/install.sh | sh
#   curl -fsSL https://raw.githubusercontent.com/nowaalex/routier/main/install.sh | ROUTIER_VERSION=v0.3.0 sh

set -eu

REPO="nowaalex/routier"
INSTALL_DIR="${ROUTIER_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${ROUTIER_VERSION:-latest}"

say() {
    printf '%s\n' "$*"
}

err() {
    printf 'error: %s\n' "$*" >&2
    exit 1
}

need_cmd() {
    command -v "$1" >/dev/null 2>&1 || err "required command not found: $1"
}

detect_target() {
    os="$(uname -s)"
    arch="$(uname -m)"

    case "$os" in
        Linux)  os_part="unknown-linux-gnu" ;;
        Darwin) os_part="apple-darwin" ;;
        *)      err "unsupported OS: $os" ;;
    esac

    case "$arch" in
        x86_64|amd64)  arch_part="x86_64" ;;
        aarch64|arm64) arch_part="aarch64" ;;
        *)             err "unsupported architecture: $arch" ;;
    esac

    printf '%s-%s' "$arch_part" "$os_part"
}

verify_sha256() {
    file="$1"
    sums="$2"
    asset="$3"

    expected="$(awk -v name="$asset" '$2 == name || $2 == ("*" name) { print $1; exit }' "$sums")"
    [ -n "$expected" ] || err "checksum entry for $asset not found in SHA256SUMS.txt"

    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{ print $1 }')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{ print $1 }')"
    else
        say "warning: neither sha256sum nor shasum found; skipping checksum verification"
        return 0
    fi

    [ "$actual" = "$expected" ] || err "checksum mismatch for $asset (expected $expected, got $actual)"
}

main() {
    need_cmd curl
    need_cmd tar

    target="$(detect_target)"
    asset="routier-${target}.tar.gz"

    if [ "$VERSION" = "latest" ]; then
        base_url="https://github.com/${REPO}/releases/latest/download"
    else
        base_url="https://github.com/${REPO}/releases/download/${VERSION}"
    fi

    tmpdir="$(mktemp -d)"
    trap 'rm -rf "$tmpdir"' EXIT INT TERM

    say "Downloading ${asset} (${VERSION})..."
    curl -fsSL "${base_url}/${asset}" -o "${tmpdir}/${asset}" \
        || err "failed to download ${base_url}/${asset}"
    curl -fsSL "${base_url}/SHA256SUMS.txt" -o "${tmpdir}/SHA256SUMS.txt" \
        || err "failed to download ${base_url}/SHA256SUMS.txt"

    verify_sha256 "${tmpdir}/${asset}" "${tmpdir}/SHA256SUMS.txt" "$asset"

    mkdir -p "$INSTALL_DIR"
    tar -xzf "${tmpdir}/${asset}" -C "$tmpdir"
    [ -f "${tmpdir}/routier" ] || err "archive did not contain routier binary"

    stage="${INSTALL_DIR}/.routier.tmp.$$"
    cp "${tmpdir}/routier" "$stage"
    chmod 0755 "$stage"
    mv -f "$stage" "${INSTALL_DIR}/routier"

    say "Installed routier to ${INSTALL_DIR}/routier"
    "${INSTALL_DIR}/routier" --version || true
    if ! "${INSTALL_DIR}/routier" skill check >/dev/null 2>&1; then
        say "Tip: run 'routier setup' to create config & install/refresh agent skills, or 'routier' to inspect this host."
    else
        say "Try: 'routier' (inventory), 'routier for <intent>' (tool picks), 'routier hosts' (fleet)."
    fi

    case ":${PATH}:" in
        *":${INSTALL_DIR}:"*) ;;
        *)
            say ""
            say "Add ${INSTALL_DIR} to your PATH:"
            say "  export PATH=\"${INSTALL_DIR}:\$PATH\""
            ;;
    esac
}

main "$@"
