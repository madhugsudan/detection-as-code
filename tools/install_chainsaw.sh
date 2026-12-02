#!/usr/bin/env bash
# Downloads the latest Chainsaw release for this OS into bin/chainsaw/.
set -euo pipefail
cd "$(dirname "$0")/.."
REPO="WithSecureOpenSource/chainsaw"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)  pat="x86_64-unknown-linux-gnu.tar.gz" ;;
  Linux-aarch64) pat="aarch64-unknown-linux-gnu.tar.gz" ;;
  Darwin-arm64)  pat="aarch64-apple-darwin.zip" ;;
  Darwin-x86_64) pat="x86_64-apple-darwin.zip" ;;
  *) echo "Unsupported platform; download manually from github.com/${REPO}/releases"; exit 1 ;;
esac
url=$(curl -sL "https://api.github.com/repos/${REPO}/releases/latest" \
  | grep -o "https://[^\"]*${pat}" | head -n1)
[ -n "$url" ] || { echo "Could not find a release asset matching ${pat}"; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -sL "$url" -o "$tmp/pkg"
rm -rf bin/chainsaw && mkdir -p bin
case "$pat" in
  *.zip) unzip -q "$tmp/pkg" -d bin ;;
  *)     tar -xzf "$tmp/pkg" -C bin ;;
esac
chmod +x bin/chainsaw/chainsaw
bin/chainsaw/chainsaw --version
