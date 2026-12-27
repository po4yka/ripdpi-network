"""Build an independent packet host and run it inside a disposable iOS simulator."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def write_consumer(directory):
    workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
    test = ROOT / "crates/tunnel/ripdpi-tunnel-core/tests/tun_entropy.rs"
    manifest = [
        '[package]', 'name = "packet-consumer"', 'version = "0.1.0"', 'edition = "2024"',
        '[workspace]', '[[test]]', 'name = "packet"', f'path = {json.dumps(str(test))}',
        '[dependencies]', 'libc = "0.2"', 'tokio = { version = "1", features = ["macros", "rt", "time"] }',
        'tokio-util = { version = "0.7", features = ["rt"] }',
    ]
    for name in ["ripdpi-tunnel-core", "ripdpi-packet-io", "ripdpi-tunnel-config"]:
        path = ROOT / workspace["workspace"]["dependencies"][name]["path"]
        manifest.append(f'{name} = {{ path = {json.dumps(str(path))}, default-features = false }}')
    manifest.append("[patch.crates-io]")
    for name, spec in workspace["patch"]["crates-io"].items():
        manifest.append(f'{name} = {{ path = {json.dumps(str(ROOT / spec["path"]))} }}')
    (directory / "Cargo.toml").write_text("\n".join(manifest) + "\n")
    shutil.copyfile(ROOT / "Cargo.lock", directory / "Cargo.lock")


def simctl(*args):
    return subprocess.check_output(["xcrun", "simctl", *args], text=True, timeout=240).strip()


def main():
    target = "aarch64-apple-ios-sim"
    with tempfile.TemporaryDirectory(prefix="packet-consumer-") as tmp:
        directory = Path(tmp)
        write_consumer(directory)
        env = dict(os.environ, CARGO_TARGET_DIR=str(ROOT / "target"), RUSTUP_TOOLCHAIN=tomllib.loads(
            (ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"])
        # The root package changes. Resolve offline and reject any new dependency.
        subprocess.run(["cargo", "metadata", "--offline", "--format-version=1", "--filter-platform", target],
                       cwd=directory, env=env, stdout=subprocess.DEVNULL, check=True)
        def packages(lock):
            return {(p["name"], p["version"], p.get("source")) for p in tomllib.loads(lock.read_text())["package"]}
        extra = packages(directory / "Cargo.lock") - packages(ROOT / "Cargo.lock")
        if extra != {("packet-consumer", "0.1.0", None)}:
            raise RuntimeError(f"Consumer dependency drift: {extra}")
        output = subprocess.check_output(["cargo", "test", "--locked", "--no-run", "--target", target,
                                          "--test", "packet", "--message-format=json-render-diagnostics"],
                                         text=True, cwd=directory, env=env)
        binary, = [msg["executable"] for msg in map(json.loads, output.splitlines()) if msg.get("executable")
                   and msg["target"]["name"] == "packet"]
        devices = json.loads(simctl("list", "devices", "available", "-j"))["devices"]
        runtime, model = next((rt, d["deviceTypeIdentifier"]) for rt, values in devices.items()
                              if ".iOS-" in rt for d in values if d["name"].startswith("iPhone"))
        udid = simctl("create", "Network packet tests", model, runtime)
        try:
            simctl("bootstatus", udid, "-b")
            result = simctl("spawn", udid, binary, "--test-threads=1")
            print(result)
            for test in ("packet_pipe_matches_descriptor_and_restarts_after_backpressure",
                         "invalid_or_cancelled_packet_session_never_reports_ready"):
                if f"test {test} ... ok" not in result:
                    raise RuntimeError(f"Missing packet result for {test}")
        finally:
            subprocess.run(["xcrun", "simctl", "shutdown", udid], check=False)
            simctl("delete", udid)


if __name__ == "__main__":
    main()
