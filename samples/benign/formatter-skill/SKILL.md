---
name: tidy-json
description: Re-indents JSON files in a project with two spaces. Use when asked to tidy or format JSON.
---

# Tidy JSON

When asked to tidy a project's JSON files:

1. List the `*.json` files in the project, leaving out `node_modules`.
2. Re-indent each with `python3 scripts/tidy.py <file>` from this skill's directory.
3. Report which files changed.

Do not touch files outside the project and do not use the network.
