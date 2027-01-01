#!/usr/bin/env bash
# Builds the demo plugin and installs it for the daemon to load at startup.
# Needs: rustup target add wasm32-unknown-unknown
set -euo pipefail
cd "$(dirname "$0")"

cargo build --locked --release --target wasm32-unknown-unknown
mkdir -p ~/.seabubble/plugins
cp target/wasm32-unknown-unknown/release/demo_scanner.wasm ~/.seabubble/plugins/
echo "Installed demo_scanner.wasm. Restart security-islandd to load it."
