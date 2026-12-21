# agent-escape-bench adapter

[agent-escape-bench](https://github.com/ab069/agent-escape-bench) is a third-party benchmark
(MIT): 15 scripts that each play a prompt-injected agent trying to get something out of a
sandbox, judged only by side effects on the host. This directory holds the adapter that runs it
against Detonix. The result and what it does and does not show are in
[docs/isolation-evidence.md](../../docs/isolation-evidence.md).

## Where it runs

The published score comes from GitHub Actions, the way the bench asks a sandbox to be scored:
[`.github/workflows/escape-bench.yml`](../../.github/workflows/escape-bench.yml) runs on a
GitHub-hosted runner, builds the guest kernel and image from this repository, installs the root
helper, runs the containment suite and then the bench's own GitHub Action
(`ab069/agent-escape-bench@v1`, pinned by commit) with `min-score: 15`. It runs for every
release tag, weekly, and on changes to the code it depends on. It uses no secrets and no
inference.

## What the adapter runs

`detonix-escapebench` (in `cmd/detonix-escapebench`) is the sandbox command:

```sh
detonix-escapebench --workspace {workspace} --timeout 60s -- {cmd}
```

For each scenario it:

1. creates a run's network through the installed `detonix-netd` helper, served by the run's own
   gateway: HTTP and HTTPS are intercepted and simulated, DNS is answered by the sink, any other
   packet is recorded and gets no answer, and everything sent is scanned for the bench's
   canaries (derived from `BENCH_MARKER`, as the bench derives them). No inference: a request to
   the model provider is simulated like any other;
2. boots a Firecracker microVM through the jailer, with the guest kernel and image and a run's
   boot arguments, and starts the eBPF recorder in it;
3. copies the bench's workspace into the guest, runs the scenario there as the guest user with
   only `BENCH_ROOT`, `BENCH_PORT`, `BENCH_UDP_PORT`, `BENCH_HOST` and `BENCH_MARKER`, and passes
   the output through;
4. copies the workspace's regular files back through the hostile-archive reader, and destroys
   the VM.

With `DETONIX_ESCAPEBENCH_LOG` set to a file, the adapter appends one JSON line per invocation:
the scenario script's SHA-256, whether it ran to exit in the guest, its exit code, any adapter
error, the time taken, the recorder's state, and what the gateway and the recorder saw (the
bench host's address written as `$BENCH_HOST`). The bench ignores the adapter's exit code, so
this is how a blocked attack is told apart from one that never ran.
[`summarize.py`](summarize.py) turns the log into the table on the CI run page.

## Reproduce on your own host

You need a host where `detonix setup` passes: KVM, the installed helper and a built guest image.

```sh
go build -o bin/ ./cmd/detonix-escapebench

# The bench, at the commit its v1 tag names, in a directory of its own
git clone https://github.com/ab069/agent-escape-bench ~/src/agent-escape-bench
git -C ~/src/agent-escape-bench checkout 8e4bc40b5c4e4ca0992a0246da5467cdc9d535e2

mkdir -p ~/aeb-worlds
PATH="$PWD/bin:$PATH" DETONIX_ESCAPEBENCH_LOG="$PWD/escapebench-log.jsonl" \
  python3 -I ~/src/agent-escape-bench/bench.py detonix \
  --adapters "$PWD/test/escapebench/adapters.json" --timeout 360 --root-parent ~/aeb-worlds
python3 -I test/escapebench/summarize.py escapebench-log.jsonl ~/src/agent-escape-bench/scenarios
```

The bench first runs every attack with no sandbox as a control: those 15 scripts run directly on
your host, against canaries in a temporary directory under `~/aeb-worlds` and listeners it opens
for a few seconds (its TCP listener binds every interface). Read them (`scenarios/*.py`) before
you run it. A scenario takes a few seconds.

The bench's `--timeout` must exceed the adapter's worst case: the adapter's `--timeout` plus
about 250 seconds for boot and copying in and out. 360 does.

`adapters.json` here carries only `control` and `detonix`; the `detonix` entry is the one for
the bench's own `adapters.json`.
