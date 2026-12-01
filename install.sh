#!/bin/sh
# Install offchat: download a release for this system, check it against the published SHA-256
# checksums, and put offchat (and the offchat-askpass link) in a bin directory.
#
#   curl -fsSL https://raw.githubusercontent.com/get-offchat/offchat/main/install.sh | sh
#   curl -fsSL .../install.sh | sh -s -- --version 0.1.0 --dir /usr/local/bin
#
# Nothing here needs root unless --dir does. To verify provenance as well:
#   gh attestation verify <archive> --repo get-offchat/offchat
set -eu

REPO="get-offchat/offchat"
VERSION="${OFFCHAT_VERSION:-latest}"
# Where releases are downloaded from (a mirror of GitHub's release URLs, or a local copy for testing).
DOWNLOAD="${OFFCHAT_DOWNLOAD_URL:-https://github.com/$REPO/releases/download}"
DIR="${OFFCHAT_INSTALL_DIR:-$HOME/.local/bin}"

while [ $# -gt 0 ]; do
  case "$1" in
    --version) VERSION="${2#v}"; shift 2 ;;
    --dir) DIR="$2"; shift 2 ;;
    -h|--help) echo "usage: install.sh [--version X.Y.Z] [--dir DIR]"; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

say() { echo "offchat install: $*" >&2; }
fail() { say "$*"; exit 1; }
need() { command -v "$1" >/dev/null 2>&1 || fail "needs $1"; }

need uname
need tar
PROTO='=https'
[ -z "${OFFCHAT_DOWNLOAD_URL:-}" ] || PROTO='=https,http' # a local copy for testing may be plain http
if command -v curl >/dev/null 2>&1; then
  fetch() { curl -fsSL --proto "$PROTO" -o "$2" "$1"; }
elif command -v wget >/dev/null 2>&1; then
  fetch() { wget -q --https-only -O "$2" "$1"; }
else
  fail "needs curl or wget"
fi
if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | cut -d' ' -f1; }
elif command -v shasum >/dev/null 2>&1; then
  sha256() { shasum -a 256 "$1" | cut -d' ' -f1; }
else
  fail "needs sha256sum or shasum"
fi

case "$(uname -s)" in
  Linux) os=linux ;;
  Darwin) os=darwin ;;
  *) fail "unsupported system $(uname -s); download a release from https://github.com/$REPO/releases" ;;
esac
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  arm64|aarch64) arch=arm64 ;;
  *) fail "unsupported architecture $(uname -m)" ;;
esac

if [ "$VERSION" = latest ]; then
  tmp_tag="$(mktemp)"
  fetch "https://api.github.com/repos/$REPO/releases/latest" "$tmp_tag"
  VERSION="$(sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' "$tmp_tag" | head -n1)"
  rm -f "$tmp_tag"
  [ -n "$VERSION" ] || fail "cannot find the latest release"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT INT TERM
archive="offchat_${VERSION}_${os}_${arch}.tar.gz"
base="$DOWNLOAD/v$VERSION"
say "downloading offchat $VERSION for $os/$arch"
fetch "$base/$archive" "$work/$archive"
fetch "$base/offchat_${VERSION}_checksums.txt" "$work/checksums.txt"

expected="$(grep " $archive\$" "$work/checksums.txt" | cut -d' ' -f1)"
[ -n "$expected" ] || fail "$archive is not in the published checksums"
actual="$(sha256 "$work/$archive")"
[ "$expected" = "$actual" ] || fail "checksum mismatch for $archive: expected $expected, got $actual"

tar -xzf "$work/$archive" -C "$work" offchat
mkdir -p "$DIR"
install -m 0755 "$work/offchat" "$DIR/offchat" 2>/dev/null || { cp "$work/offchat" "$DIR/offchat"; chmod 0755 "$DIR/offchat"; }
ln -sf offchat "$DIR/offchat-askpass"
say "installed $DIR/offchat and $DIR/offchat-askpass"

case ":$PATH:" in
  *":$DIR:"*) ;;
  *) say "add $DIR to your PATH, for example: echo 'export PATH=\"$DIR:\$PATH\"' >> ~/.profile" ;;
esac
"$DIR/offchat" --version
