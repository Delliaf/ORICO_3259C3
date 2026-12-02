"""Read-only live PR dashboard; never changes branches or the pinned manifest."""
import argparse
import json
import os
import re
from pathlib import Path
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
REPO = "Delliaf/ORICO_3259C3"
def read_prs(token=None):
    rows = []
    for page in range(1, 21):
        url = f"https://api.github.com/repos/{REPO}/pulls?state=open&per_page=100&page={page}"
        headers = {"Accept":"application/vnd.github+json","User-Agent":"orico-coordination","X-GitHub-Api-Version":"2022-11-28"}
        if token:
            headers["Authorization"] = "Bearer " + token
        with urlopen(Request(url, headers=headers), timeout=15) as response:
            batch = json.load(response)
        if not isinstance(batch, list):
            raise ValueError("unexpected PR API response")
        rows.extend(batch)
        if len(batch) < 100:
            return rows
    raise ValueError("PR pagination limit exceeded; refuse partial dashboard")

def render(manifest, prs):
    pins = {row["pr"]: row for row in manifest["workstreams"]}
    live = {row["number"]:row for row in prs}
    if len(live) != len(prs):
        raise ValueError("duplicate PR numbers")
    out = ["## Live research PR index (read-only)", "",
           "Live heads are not automatically adopted as research evidence. The pinned manifest stays unchanged.", "",
           "| PR | Pinned | Live head | State |", "|---|---|---|---|"]
    for n in sorted(set(pins) | set(live)):
        if type(n) is not int or n <= 0:
            raise ValueError("invalid PR number")
        pin = pins.get(n, {}).get("commit")
        row = live.get(n)
        head = row["head"]["sha"] if row else None
        for sha in (pin, head):
            if sha is not None and not re.fullmatch(r"[a-f0-9]{40}", sha):
                raise ValueError("invalid commit SHA")
        state = ("not open; inspect PR" if not row else
                 "new; review before adding" if not pin else
                 "at pin" if pin == head else "advanced; review new evidence")
        # No PR titles, bodies, arbitrary ref strings or user data in this report.
        out.append(f"| [#{n}](https://github.com/{REPO}/pull/{n}) | {pin[:12] if pin else '—'} | {head[:12] if head else '—'} | {state} |")
    out += ["", f"[Live open PRs](https://github.com/{REPO}/pulls) · [Coordinator issue #17](https://github.com/{REPO}/issues/17)", ""]
    return "\n".join(out)

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--summary", action="store_true", help="append Markdown to GitHub job summary")
    args = parser.parse_args()
    manifest = json.loads((ROOT/"coordination/manifest.json").read_text(encoding="utf-8"))
    report = render(manifest, read_prs(os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")))
    print(report)
    if args.summary:
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as file:
            file.write(report)
if __name__ == "__main__":
    main()
