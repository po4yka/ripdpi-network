"""Require one active owner and deadline for each cargo-deny exception."""
from datetime import date, datetime, timezone
from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def validate(ignored, waivers, today):
    ids = [item["id"] for item in ignored]
    metadata = [item["id"] for item in waivers]
    if sorted(ids) != sorted(metadata) or len(ids) != len(set(ids)):
        raise ValueError("Each ignored advisory must have exactly one waiver")
    for item in ignored:
        if not item["id"].strip() or not item["reason"].strip():
            raise ValueError("Missing advisory ID or reason")
    for item in waivers:
        if not item["owner"].strip() or not item["tracking"].startswith("https://"):
            raise ValueError(f"Missing owner or tracking URL for {item['id']}")
        if type(item["expires"]) is not date or item["expires"] <= today:
            raise ValueError(f"Invalid or expired waiver for {item['id']}")


if __name__ == "__main__":
    policy = tomllib.loads((ROOT / "deny.toml").read_text())
    exceptions = tomllib.loads((ROOT / "advisory-waivers.toml").read_text())
    validate(policy["advisories"]["ignore"], exceptions["waivers"], datetime.now(timezone.utc).date())
