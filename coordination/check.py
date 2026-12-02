"""Offline structural checks; not firmware validation."""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
def load(path):
    return json.loads((ROOT / path).read_text(encoding="utf-8"))
def require(ok, message):
    if not ok:
        raise ValueError(message)
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--integration", action="store_true")
    args = parser.parse_args()
    m = load("coordination/manifest.json")
    baseline = load("firmware/baseline.json")["sha256"]
    require(m["baseline_sha256"] == baseline, "baseline mismatch")
    rows = m["workstreams"]
    for field in ("pr", "branch", "id"):
        require(len({r[field] for r in rows}) == len(rows), "duplicate " + field)
    pins = {r["commit"] for r in rows}
    require(all(re.fullmatch(r"[0-9a-f]{40}", p) for p in pins), "invalid pin")
    for r in rows:
        if args.integration and r["handoff"]:
            require((ROOT / r["handoff"]).is_file(), "missing handoff " + r["handoff"])
    count = 0
    for name in ("registers", "symbols", "abi"):
        data = load("shared/" + name + ".json")
        require(data["baseline_sha256"] == baseline, "index baseline mismatch")
        entries = data.get("entries", data.get("interfaces", []))
        require(len({r["id"] for r in entries}) == len(entries), "duplicate evidence ID")
        for r in entries:
            s = r["source"]
            require(s["commit"] in pins, "unlisted evidence pin")
            p = ROOT / s["path"]
            require(p.resolve().is_relative_to(ROOT), "source path escapes checkout")
            if args.integration:
                require(p.is_file(), "missing source " + s["path"])
            if name != "abi":
                require(r["confidence"] in ("A", "B", "C"), "invalid confidence")
                require(isinstance(r["physical_validated"], bool), "missing validation state")
            count += 1
    print(f"PASS: {len(rows)} pinned PRs, {count} evidence entries; structural checks only")
if __name__ == "__main__":
    main()
