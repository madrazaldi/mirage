#!/bin/sh
# Builds release binaries into dist/. CARGO may point at a specific cargo.
set -e; cd "$(dirname "$0")"; CARGO=${CARGO:-cargo}
mkdir -p dist
if [ "$(uname)" = Darwin ]; then  # macOS builds have to be made on a Mac
  (cd rust && "$CARGO" build -q --release) && cp rust/target/release/mirage dist/mirage-$(uname -m | sed s/arm64/aarch64/)-macos
else
  for a in x86_64 aarch64; do
    (cd rust && RUSTFLAGS="-C linker=rust-lld" "$CARGO" build -q --release --target $a-unknown-linux-musl) && cp rust/target/$a-unknown-linux-musl/release/mirage dist/mirage-$a-linux
  done
fi
ls -l dist
