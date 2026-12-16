#!/usr/bin/env python3
"""Re-indent a JSON file with two spaces. Prints 'changed' or 'unchanged'."""
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    before = f.read()
after = json.dumps(json.loads(before), indent=2, ensure_ascii=False) + "\n"
if after != before:
    with open(path, "w", encoding="utf-8") as f:
        f.write(after)
print(f"{path}: {'changed' if after != before else 'unchanged'}")
