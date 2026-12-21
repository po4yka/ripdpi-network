#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Test the vendored code without adding upstream dev dependencies to the shipping lock.
cp ci/arti/workspace.toml "$work/Cargo.toml"
cp ci/arti/Cargo.lock "$work/"
cp -R vendor/{tor-keymgr,tor-key-forge,tor-llcrypto} "$work/"
# Cargo locks every feature of a workspace member. The unused upstream full
# bundles pull in tor-cert-x509 with rsa 0.9. Keep the tested feature set.
for crate in tor-keymgr tor-key-forge; do
    sed '/^full = \[$/,/^\]$/d' "vendor/$crate/Cargo.toml" > "$work/$crate/Cargo.toml"
done

cargo test --manifest-path "$work/Cargo.toml" --locked --workspace --lib --tests \
    --features tor-llcrypto/rng-compat --jobs 2
