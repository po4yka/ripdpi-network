#!/usr/bin/env python3
"""Compile each network crate separately so feature unification cannot hide missing dependencies."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent
MANIFEST = WORKSPACE / "Cargo.toml"
IOS_TARGETS = ("aarch64-apple-ios", "aarch64-apple-ios-sim")
PLATFORM_CRATES = {
    "ripdpi-runtime-platform", "ripdpi-privileged-ops", "ripdpi-tun-driver", "ripdpi-root-helper-protocol",
}


ANDROID_JNI_DEPENDENCY_NAMES = frozenset({"jni", "android-support", "android_logger"})


def is_android_jni_dependency(name: str) -> bool:
    return (
        name in ANDROID_JNI_DEPENDENCY_NAMES
        or name == "ndk"
        or name.startswith(("ndk-", "jni-"))
    )


def forbidden_links(linked: set[str], android_only: set[str]) -> set[str]:
    return {
        name for name in linked
        if name in android_only or name in PLATFORM_CRATES or is_android_jni_dependency(name)
        or name.startswith(("android-", "ripdpi-android-")) or name.endswith("-android")
    }


def network_crates(metadata: dict) -> set[str]:
    groups = metadata["metadata"]["ripdpi"]["group-dependencies"]
    crates = Path(metadata["workspace_root"]) / "crates"
    result = set()
    for package in metadata["packages"]:
        manifest = Path(package["manifest_path"])
        if manifest.is_relative_to(crates) and manifest.parent.parent.name in groups:
            result.add(package["name"])
    return result


def workspace_metadata() -> dict:
    return json.loads(
        subprocess.run(
            ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1", "--manifest-path", str(MANIFEST)],
            cwd=WORKSPACE,
            check=True,
            capture_output=True,
            text=True,
        ).stdout
    )


def cargo_args(crate: str, target: str, features: list[str]) -> list[str]:
    args = ["--locked", "-p", crate, "--target", target]
    if features:
        args.extend(["--features", ",".join(features)])
    return args


def dependencies(args: list[str]) -> set[str]:
    closure = subprocess.run(
        ["cargo", "tree", *args, "--edges", "normal", "--prefix", "none"],
        cwd=WORKSPACE,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return {line.split(" ", 1)[0] for line in closure.splitlines()}


def main() -> int:
    metadata = workspace_metadata()
    members = network_crates(metadata)
    profile = metadata["metadata"]["ripdpi"]["protocol-profiles"]
    forbidden = set(profile["android-only"])
    listed = sorted(members - forbidden)
    failures = [f"{crate}: forbidden, but not a network crate" for crate in sorted(forbidden - members)]
    if not listed:
        failures.append("no network crates to check")
    checks = [(crate, []) for crate in listed]
    checks.append(("ripdpi-relay-session", profile["relay-features"]["ios"]))
    for target in IOS_TARGETS:
        for crate, features in checks:
            args = cargo_args(crate, target, features)
            print(f"==> cargo check {' '.join(args)}", flush=True)
            check = subprocess.run(["cargo", "check", *args], cwd=WORKSPACE, check=False)
            if check.returncode != 0:
                failures.append(f"{crate}: does not compile for {target} with {features}")
            for name in sorted(forbidden_links(dependencies(args), forbidden)):
                failures.append(f"{crate}: links {name}, which {target} must not contain")
    for failure in failures:
        print(f"ios-check: {failure}", file=sys.stderr)
    if failures:
        return 1
    print(f"ios-check: {len(listed)} crates compile for {', '.join(IOS_TARGETS)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
