#!/usr/bin/env bash
set -euo pipefail
cargo update -p jsonwebtoken@11.1.0 --precise 11.1.0
for spec in 'url 2.5.9' 'quinn-udp 0.5.16' 'chacha20 0.10.2' 'pin-project-lite 0.2.19' 'spin 0.9.9'; do
    read -r name version <<< "$spec"
    cargo update -p "$name" --precise "$version"
done
python3 - <<'PY'
import tomllib
with open("Cargo.lock", "rb") as f:
    packages = tomllib.load(f)["package"]
expected = {"url":"2.5.9", "quinn-udp":"0.5.16", "chacha20":"0.10.2", "pin-project-lite":"0.2.19", "spin":"0.9.9"}
for name, version in expected.items():
    actual = {p["version"] for p in packages if p["name"] == name}
    if actual != {version}:
        raise SystemExit(f"{name}: expected {version}, found {actual}")
for name in ("curve25519-dalek", "ed25519-dalek"):
    if any(p["name"] == name for p in packages):
        raise SystemExit(f"Unexpected remaining dependency: {name}")
jwt = next(p for p in packages if p["name"] == "jsonwebtoken")
assert any(d.split()[0] == "aws-lc-rs" for d in jwt["dependencies"]), jwt
PY
cargo fmt --all -- --check
cargo test --locked --no-default-features --test dependency_security
cargo test --locked --no-default-features --lib auth::tests
