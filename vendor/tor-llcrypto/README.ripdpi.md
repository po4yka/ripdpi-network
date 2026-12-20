# Arti key dependencies

These crates come from crates.io release 0.49.0 at Arti revision
`1feb307b60d84e6e87d5477728d2465b785e2f42`. The following SHA-256 values
identify the original archives, including the public test keys.

| Crate | Archive SHA-256 |
| --- | --- |
| tor-llcrypto | `e1f114c13c14b0b2668304e2c9f102534ef95a2a004d1294ede969211c9bc60d` |
| tor-key-forge | `2788d37b8b723a83da9c3f22ee44530ffef4bf0fb13588bd88f44c90cdaa9bae` |
| tor-keymgr | `119f0f26e6b2a11cd0868374a2287c786e97f22330cd8a8ff69cee96b08670cb` |

The three patches use the same `rsa` 0.10 and `ssh-key` 0.7 types as the SSH
client. The key manager and key conversion code must use the same SSH types.
The RSA wrapper uses the PKCS#1 DER encoder from `rsa` and passes the current
random number generator directly. The optional RNG adapter remains available
with the upstream `rng-compat` feature.

Each consuming workspace must apply all three patches at its root. Its
`Cargo.lock` controls the Arti dependencies. Omit the standalone archive
lockfiles when you refresh the vendored libraries. Keep `Cargo.toml.orig`
unchanged for comparison.

Remove the patches together when the upstream Arti graph no longer requires
`rsa` below 0.10. Run `cargo tree --locked --workspace --target all -i rsa`,
`cargo deny --locked check advisories` and `cargo test --locked -p ripdpi-tor`
after each update.
