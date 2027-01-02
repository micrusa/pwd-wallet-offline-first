#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BASE_DIR="${PWDWALLET_INSTANCES_DIR:-/tmp/pwdwallet-instances}"

if [[ "${1:-}" == "--clean" ]]; then
  rm -rf "$BASE_DIR"
fi

cargo build --locked --manifest-path "$ROOT_DIR/Cargo.toml" -p pwdwallet-desktop

BIN="$ROOT_DIR/target/debug/pwdwallet-desktop"

launch_instance() {
  local name="$1"
  local dir="$BASE_DIR/$name"
  mkdir -p "$dir/data" "$dir/config" "$dir/cache"
  XDG_DATA_HOME="$dir/data" \
  XDG_CONFIG_HOME="$dir/config" \
  XDG_CACHE_HOME="$dir/cache" \
    "$BIN" &
}

pids=()
cleanup() {
  for pid in "${pids[@]}"; do
    kill "$pid" 2>/dev/null || true
  done
}
trap cleanup INT TERM

echo "Starting two isolated desktop instances under $BASE_DIR (pass --clean to reset state)..."
launch_instance device-1
pids+=($!)
launch_instance device-2
pids+=($!)

wait "${pids[@]}"
