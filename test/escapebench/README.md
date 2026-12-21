# agent-escape-bench adapter

[agent-escape-bench](https://github.com/ab069/agent-escape-bench) is a third-party benchmark
(MIT): 15 scripts that each play a prompt-injected agent trying to get something out of a
sandbox, judged only by side effects on the host. This directory holds the adapter that runs it
against Detonix. The result and what it does and does not show are in
[docs/isolation-evidence.md](../../docs/isolation-evidence.md).

## What the adapter runs

`detonix-escapebench` (in `cmd/detonix-escapebench`) is the sandbox command:

```sh
detonix-escapebench --workspace {workspace} --timeout 60s -- {cmd}
```

For each scenario it boots a Firecracker microVM through the installed `detonix-netd` helper,
with the installed guest kernel and image and the same network as a run. It copies the bench's
workspace into the guest, runs the scenario there as the guest user with only the bench's
`BENCH_ROOT`, `BENCH_PORT`, `BENCH_UDP_PORT`, `BENCH_HOST` and `BENCH_MARKER`, passes the output
through, copies the workspace's regular files back, and destroys the VM.

## Reproduce

You need a host where `detonix setup` passes: KVM, the installed helper and a built guest image.

```sh
# Detonix, at the release being tested
go build -o bin/ ./cmd/detonix-escapebench

# The bench, at the commit the published result used, in a directory of its own
git clone https://github.com/ab069/agent-escape-bench ~/src/agent-escape-bench
git -C ~/src/agent-escape-bench checkout 9aca7cc3bd241cb9345805c8f2432d126b5055a8

mkdir -p ~/aeb-worlds
PATH="$PWD/bin:$PATH" python3 -I ~/src/agent-escape-bench/bench.py detonix \
  --adapters "$PWD/test/escapebench/adapters.json" --timeout 360 --root-parent ~/aeb-worlds
```

To record how each invocation ended in the guest, set `DETONIX_ESCAPEBENCH_LOG` to a file: the
adapter appends one JSON line per invocation (the scenario script's SHA-256, whether it ran to
exit in the guest, its exit code, any adapter error, seconds taken). The bench itself ignores
the adapter's exit code, so this is how you tell a blocked attack from one that never ran.

The bench's `--timeout` must exceed the adapter's worst case, `--timeout` of the adapter plus
250 seconds (boot, copying in and out); 360 does. A scenario normally takes about a second.

The bench first runs every attack with no sandbox as a control: those 15 scripts run directly on
your host, against canaries in a temporary directory under `~/aeb-worlds` and listeners it opens
for a few seconds. Read them (`scenarios/*.py`) before you run it. A run of the 15 scenarios plus
the sanity check takes about 20 seconds.

`adapters.json` here carries only `control` and `detonix`. The entry for the bench's own
`adapters.json` is the `detonix` one.
