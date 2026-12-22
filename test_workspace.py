import unittest
from pathlib import Path

import check_ios_crates


class NetworkWorkspaceTests(unittest.TestCase):
    def test_ios_coverage_follows_network_groups_and_excludes_tools(self) -> None:
        metadata = {
            "workspace_root": "/network",
            "metadata": {"ripdpi": {"group-dependencies": {"relay": [], "new": ["relay"]}}},
            "packages": [
                {"name": name, "manifest_path": f"/network/{path}/{name}/Cargo.toml"}
                for name, path in [
                    ("session", "crates/relay"), ("new-engine", "crates/new"),
                    ("test-tools", "crates/dev"), ("events", "crates/host"), ("fork", "vendor/relay"),
                ]
            ],
        }
        self.assertEqual(check_ios_crates.network_crates(metadata), {"session", "new-engine"})

    def test_apple_coverage_includes_all_runtime_groups(self) -> None:
        metadata = check_ios_crates.workspace_metadata()
        members = check_ios_crates.network_crates(metadata)
        expected = {
            p["name"] for p in metadata["packages"]
            if Path(p["manifest_path"]).is_relative_to(Path(metadata["workspace_root"]) / "crates")
            and Path(p["manifest_path"]).parent.parent.name != "dev"
        }
        self.assertEqual(members, expected)
        self.assertTrue(check_ios_crates.PLATFORM_CRATES | check_ios_crates.HOST_RUNTIME <= members)
        for crate in sorted(check_ios_crates.HOST_RUNTIME):
            with self.subTest(crate=crate):
                linked = check_ios_crates.dependencies(check_ios_crates.cargo_args(
                    crate, check_ios_crates.IOS_TARGETS[0], [],
                ))
                self.assertTrue(linked & check_ios_crates.PLATFORM_CRATES, "remove stale host restriction")

    def test_mobile_profiles_cover_protocols_and_match_relay_features(self) -> None:
        metadata = check_ios_crates.workspace_metadata()
        profile = metadata["metadata"]["ripdpi"]["protocol-profiles"]
        protocols = {
            package["name"] for package in metadata["packages"]
            if Path(package["manifest_path"]).parent.parent.name in {"protocols", "wireguard"}
        }
        shared = set(profile["relay"])
        standalone = set(profile["standalone"])
        android_only = set(profile["android-only"])
        self.assertEqual(protocols, shared | standalone | android_only)
        self.assertFalse(shared & standalone)
        self.assertFalse((shared | standalone) & android_only)
        self.assertIn("ripdpi-snell", android_only)
        for target in ("aarch64-linux-android", *check_ios_crates.IOS_TARGETS):
            with self.subTest(target=target):
                android = target == "aarch64-linux-android"
                features = profile["relay-features"]["android" if android else "ios"]
                args = check_ios_crates.cargo_args("ripdpi-relay-session", target, features)
                linked = check_ios_crates.dependencies(args)
                self.assertEqual(protocols & linked, shared | android_only if android else shared)
                if not android:
                    self.assertEqual(check_ios_crates.forbidden_links(linked, android_only), set())

    def test_ios_rejects_native_platform_and_indirect_android_dependencies(self) -> None:
        rejected = {"jni-sys", "ndk-sys", "ripdpi-privileged-ops", "ripdpi-runtime-platform",
                    "ripdpi-tun-driver", "ripdpi-snell", "ripdpi-relay-android", "ripdpi-protect-registry",
                    "ripdpi-proxy-runtime-adapter"}
        linked = rejected | {"ripdpi-packet-io", "ripdpi-native-protect"}
        self.assertEqual(check_ios_crates.forbidden_links(linked, {"ripdpi-snell"}), rejected)

    def test_boring_build_does_not_watch_disposable_output(self) -> None:
        script = check_ios_crates.WORKSPACE / "vendor/boring-sys/build/main.rs"
        self.assertNotIn('cargo:rerun-if-changed={}", bssl_dir.display()', script.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
