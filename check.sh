#!/usr/bin/env bash
set -euo pipefail
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
clang -std=c11 -Wall -Wextra -Werror -Wsign-conversion -funsigned-char -I c/include c/src/mesosphere.c c/tests/test_mesosphere.c -o /tmp/mesosphere_test
/tmp/mesosphere_test
rm -f /tmp/mesosphere_test
clang --target=aarch64-linux-gnu -std=c11 -Wall -Wextra -Werror -Wsign-conversion -funsigned-char -fsyntax-only -I c/include c/src/mesosphere.c
if command -v cargo-deny >/dev/null 2>&1; then
    cargo deny check
fi
echo "mesosphere: checks OK"
