"""Run the application's pinned peer suite against this network checkout."""
import ast
from collections import Counter
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "https://github.com/po4yka/RIPDPI.git"
REVISION = "d43cc8f4aa576cfae6fe910750d297dc111aaeda"


def prepare(directory):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=directory, timeout=180, text=True).strip()

    git("init", "--quiet")
    git("remote", "add", "origin", SOURCE)
    git("config", "remote.origin.promisor", "true")
    git("config", "remote.origin.partialclonefilter", "blob:none")
    git("fetch", "--quiet", "--depth=1", "--filter=blob:none", "origin", REVISION)
    if git("rev-parse", "FETCH_HEAD") != REVISION:
        raise RuntimeError("Unexpected runner revision")
    # Only extract the scripts. The peer runner must compile the current tree.
    git("checkout", REVISION, "--", "scripts/ci/_common.py", "scripts/ci/run-outbound-interop.py",
        "scripts/tests/run-outbound-interop.py", "scripts/tests/outbound-*-oracle/main.go")
    network = directory / "native/rust/network"
    network.parent.mkdir(parents=True)
    network.symlink_to(ROOT, target_is_directory=True)
    print("Network", subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
          "runner", REVISION, flush=True)
    # Missing and duplicate cases must fail even when the pinned runner exits successfully.
    script = ast.parse((directory / "scripts/tests/run-outbound-interop.py").read_text())
    tests, = [ast.literal_eval(node.value) for node in script.body if isinstance(node, ast.Assign)
              and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "TESTS"]
    cases = Counter((("relay-core" if name.startswith("tests::") else protocol), name.split("::")[-1])
                    for protocol, names in tests.items() for name in names)
    expected = Counter()
    pattern = r'#\[ignore = ".*?ci/run-outbound-interop.py"\]\s+(?:async )?fn (\w+)'
    for file in (ROOT / "crates").glob("*/*/**/*.rs"):
        package = file.relative_to(ROOT / "crates").parts[1].removeprefix("ripdpi-")
        expected.update((package, name) for name in re.findall(pattern, file.read_text()))
    if not expected or cases != expected:
        raise RuntimeError(f"Peer case mismatch: missing {expected - cases}, stale {cases - expected}")
    print(f"Verified {cases.total()} peer cases", flush=True)


def run(directory):
    prepare(directory)
    subprocess.run([sys.executable, "scripts/ci/run-outbound-interop.py"], cwd=directory, check=True)


if __name__ == "__main__":
    if sys.platform == "darwin" and os.getenv("BUILD_GATE_HELD") != "1":
        sys.exit("Use build-gate -- python3 ci/run-outbound-interop.py")
    with tempfile.TemporaryDirectory(prefix="network-interop-") as scratch:
        run(Path(scratch))
