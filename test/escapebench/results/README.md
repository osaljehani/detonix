# Published bench results

GitHub keeps a workflow run's logs and artifacts for a limited time, so the results that
[docs/isolation-evidence.md](../../../docs/isolation-evidence.md) cites are kept here as well.
Each pair is one run of the `escape-bench` workflow, named by its run ID:

- `ci-<run>.jsonl`: the adapter's log (`DETONIX_ESCAPEBENCH_LOG`), one record per invocation,
  with the bench host's address written as `$BENCH_HOST`;
- `ci-<run>.md`: the table the workflow wrote to the run's summary.

Check a log against the bench's scenarios with
`python3 -I ../summarize.py ci-<run>.jsonl <bench>/scenarios`.

From v0.1.2 on, the release workflow's tag run also attaches its own pair to the release.

| Run | Date | Detonix | Score |
|---|---|---|---|
| [50793193700](https://github.com/osaljehani/detonix/actions/runs/50793193700) | 2026-12-21 | v0.1.2 (branch, before the tag) | 15/15, 16 of 16 ran |
