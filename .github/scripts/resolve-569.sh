#!/usr/bin/env bash
set -euo pipefail

packages=$(awk -F '"' '
    /^name = "/ { name=$2 }
    /^version = "/ { print name, $2 }
' Cargo.lock)
for spec in 'url 2.5.9' 'quinn-udp 0.5.16' 'chacha20 0.10.2' 'pin-project-lite 0.2.19' 'spin 0.9.9'; do
    read -r name version <<< "$spec"
    actual=$(awk -v name="$name" '$1 == name { print $2 }' <<< "$packages" | sort -u)
    if [[ "$name" == spin && -z "$actual" ]]; then
        continue
    fi
    if [[ "$actual" != "$version" ]]; then
        echo "Unexpected version for $name in the dependency graph" >&2
        exit 1
    fi
done

for name in curve25519-dalek ed25519-dalek rsa crypto-bigint; do
    if awk -v name="$name" '$1 == name { found=1 } END { exit !found }' <<< "$packages"; then
        echo "Unexpected dependency $name in the dependency graph" >&2
        exit 1
    fi
done

cargo fmt --all -- --check
cargo test --locked --no-default-features --test dependency_security --test cli_token --test pat_api_tests
cargo test --locked --no-default-features --lib auth::tests
