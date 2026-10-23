#!/usr/bin/env bash
# F176: Build the real CLI sidecar for this Linux target and verify the native host.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
if [[ "${1:---check}" != "--check" && "${1:---check}" != "--bundle" ]]; then
  echo 'usage: bash packaging/desktop/build.sh [--check|--bundle]' >&2
  exit 2
fi
if [[ "$(uname -s)" != Linux ]]; then
  echo 'The v0.1 desktop package requires Linux.' >&2
  exit 2
fi
target="$(rustc -vV | sed -n 's/^host: //p')"
cargo build --bin codewash --release --locked
mkdir -p desktop/src-tauri/binaries
install -m 0755 target/release/codewash "desktop/src-tauri/binaries/codewash-${target}"
cd desktop
npm ci --no-audit --no-fund
npm run build
if [[ "${1:---check}" == "--bundle" ]]; then
  npm run tauri -- build --bundles deb
else
  cargo check --manifest-path src-tauri/Cargo.toml --locked
fi
