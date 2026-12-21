#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cp ci/arti/workspace.toml "$work/Cargo.toml"
cp ci/arti/Cargo.lock "$work/"
cp -R vendor/{tor-keymgr,tor-key-forge,tor-llcrypto} "$work/"
for crate in tor-keymgr tor-key-forge; do
    sed '/^full = \[$/,/^\]$/d' "vendor/$crate/Cargo.toml" > "$work/$crate/Cargo.toml"
done

cargo test --manifest-path "$work/Cargo.toml" --locked --workspace --lib --tests \
    --features tor-llcrypto/rng-compat --jobs 2
