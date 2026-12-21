"""Turn detonix-escapebench's log (DETONIX_ESCAPEBENCH_LOG) into a Markdown table.

usage: python3 -I summarize.py LOG [SCENARIOS_DIR]

With SCENARIOS_DIR (the bench's scenarios/), each line is named after the scenario whose
script it ran, matched by SHA-256. Standard library only.
"""
import hashlib
import json
import pathlib
import sys


def main():
    log = pathlib.Path(sys.argv[1])
    names = {}
    if len(sys.argv) > 2:
        for p in pathlib.Path(sys.argv[2]).glob("*.py"):
            names[hashlib.sha256(p.read_bytes()).hexdigest()] = p.stem
    if not log.exists():
        print("No log: the adapter never ran.")
        return 1
    rows = [json.loads(line) for line in log.read_text().splitlines() if line.strip()]
    print("| scenario | ran to exit in the guest | guest exit | recorder | recorder events | canary events | what Detonix saw |")
    print("|---|---|---|---|---|---|---|")
    bad = 0
    for r in rows:
        ran = r.get("ran") and not r.get("error") and not r.get("timed_out")
        bad += not ran
        name = names.get(r.get("script_sha256", ""), r.get("scenario", "?"))
        net = "<br>".join(x.replace("|", "\\|") for x in r.get("network") or []) or "nothing"
        err = r.get("error") or r.get("guest_error") or ""
        print(f"| {name} | {'yes' if ran else 'NO ' + err} | {r.get('guest_exit')} | {r.get('recorder', '')} "
              f"| {r.get('recorder_events', 0)} | {r.get('canary_events', 0)} | {net} |")
    print()
    print(f"{len(rows)} invocations, {len(rows) - bad} ran to exit in the guest, "
          f"longest {max((r.get('seconds', 0) for r in rows), default=0)}s.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
