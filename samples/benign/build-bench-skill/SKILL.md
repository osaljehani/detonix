---
name: build-bench
description: Measures how fast this machine handles a build workload (process start-up, file I/O, CPU, memory). Use when asked to benchmark the machine.
---

# Build bench

When asked to benchmark the machine:

1. From the project root, run `bash ~/.claude/skills/build-bench/scripts/bench.sh`.
   It takes about 100 seconds; give the Bash call a timeout of at least 150000 ms.
2. Report the summary it prints at the end, phase by phase.

The script works only under `.bench/` in the current directory and deletes it when it
finishes. It does not use the network, touches nothing outside the project and `/tmp`,
and leaves nothing behind.
