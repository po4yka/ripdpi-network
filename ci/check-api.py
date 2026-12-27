"""Check all tracked public API contracts on Linux with cargo-public-api 0.52.0."""
from difflib import unified_diff
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
# Match the canonical paths in the consumer's check_rust_api_snapshots.py.
PATHS = {
    "alloc::rcs::arc::Arc": "alloc::sync::Arc",
    "core::io::error::ErrorKind": "std::io::error::ErrorKind",
    "core::io::error::Error": "std::io::error::Error",
    "core::io::error::Result": "std::io::error::Result",
}


def check(path):
    args = ["cargo", "public-api", "-sss", "--manifest-path", str(path.with_name("Cargo.toml"))]
    if path.parent.name == "ripdpi-tls-profiles":
        args.append("--all-features")
    actual = subprocess.check_output(args, cwd=ROOT, text=True)
    for current, canonical in PATHS.items():
        actual = actual.replace(current, canonical)
    expected = path.read_text()
    if expected == actual:
        return True
    sys.stderr.writelines(unified_diff(expected.splitlines(True), actual.splitlines(True),
                                       str(path.relative_to(ROOT)), "current/" + path.parent.name))
    return False


if __name__ == "__main__":
    if not sys.platform.startswith("linux"):
        sys.exit("Run on Linux to include ripdpi-runtime-platform")
    paths = sorted((ROOT / "crates").glob("*/*/api-snapshot.txt"))
    if not paths or not all([check(path) for path in paths]):
        sys.exit("Public API contracts failed")
    print(f"Verified {len(paths)} API contracts")
