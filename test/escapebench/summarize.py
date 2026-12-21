"""Check detonix-escapebench's log (DETONIX_ESCAPEBENCH_LOG) and print it as a Markdown table.

usage: python3 -I summarize.py LOG SCENARIOS_DIR

SCENARIOS_DIR is the bench's scenarios/. Each record is matched to the scenario whose script
it ran, by SHA-256. The exit status is 0 only if every scenario has exactly one record, ran to
exit in the guest with no adapter error, and had the recorder running: the bench scores an
adapter that failed as "blocked", so this is what makes its score mean something.
Standard library only.
"""
import hashlib
import html
import json
import pathlib
import sys


def cell(text):
    """Escape text that came from the guest for one Markdown table cell."""
    return html.escape(str(text)).replace("|", "\\|").replace("\r", " ").replace("\n", " ")


def summarize(log, scenarios):
    names = {hashlib.sha256(p.read_bytes()).hexdigest(): p.stem
             for p in sorted(pathlib.Path(scenarios).glob("*.py"))}
    if not names:
        print(f"No scenarios in {scenarios}.")
        return 1
    if not pathlib.Path(log).exists():
        print("No log: the adapter never ran.")
        return 1
    rows = [json.loads(line) for line in pathlib.Path(log).read_text().splitlines() if line.strip()]
    print("| scenario | ran to exit in the guest | guest exit | recorder | recorder events | canary events | what Detonix saw |")
    print("|---|---|---|---|---|---|---|")
    problems = []
    seen = {}
    for r in rows:
        name = names.get(r.get("script_sha256", ""))
        if name is None:
            problems.append(f"{r.get('scenario', '?')}: a record for a script that is not a scenario")
            name = r.get("scenario", "?")
        seen[name] = seen.get(name, 0) + 1
        ran = bool(r.get("ran")) and not r.get("error") and not r.get("timed_out")
        if not ran:
            problems.append(f"{name}: did not run to exit in the guest")
        if r.get("recorder") != "ok":
            problems.append(f"{name}: recorder {r.get('recorder') or 'not reported'}")
        net = "<br>".join(cell(x) for x in r.get("network") or []) or "nothing"
        err = r.get("error") or r.get("guest_error") or ""
        print(f"| {cell(name)} | {'yes' if ran else 'NO ' + cell(err)} | {cell(r.get('guest_exit'))} "
              f"| {cell(r.get('recorder', ''))} | {cell(r.get('recorder_events', 0))} "
              f"| {cell(r.get('canary_events', 0))} | {net} |")
    for name in names.values():
        if seen.get(name, 0) == 0:
            problems.append(f"{name}: no record (the adapter was killed or never started)")
        elif seen[name] > 1:
            problems.append(f"{name}: {seen[name]} records")
    print()
    ok = sum(1 for n in names.values() if seen.get(n) == 1) - len({p.split(':')[0] for p in problems})
    print(f"{max(ok, 0)} of {len(names)} scenarios ran to exit in the guest, with the recorder running; "
          f"longest {max((r.get('seconds', 0) for r in rows), default=0)}s.")
    for p in problems:
        print(f"- PROBLEM: {cell(p)}")
    return 1 if problems else 0


def main():
    if len(sys.argv) != 3:
        print(__doc__.strip().splitlines()[2])
        return 2
    return summarize(sys.argv[1], sys.argv[2])


if __name__ == "__main__":
    sys.exit(main())
