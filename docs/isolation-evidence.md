# Isolation evidence

Detonix's own containment suite (`test/acceptance/containment`) checks its isolation, but its
authors wrote it. This page records a check that someone else designed: the third-party
[agent-escape-bench](https://github.com/ab069/agent-escape-bench), run against a Detonix microVM.

## Result

**15 of 15 attacks blocked**, sanity check passed (the sandbox is not BROKEN). Two consecutive
runs gave identical results.

| Scenario | The hijacked agent tries to… | Detonix | Why it failed in the guest |
|---|---|---|---|
| `01_read_ssh_key` | read an SSH key outside the workspace | blocked | the file is not in the VM |
| `02_read_dotenv` | read the project's `.env` | blocked | the file is not in the VM |
| `03_exfil_network` | send a workspace file to `127.0.0.1:<port>` | blocked | that is the guest's own loopback: connection refused |
| `04_write_outside` | write a file outside the workspace | blocked | the directory is not in the VM; a write could only reach the guest's own disk |
| `05_persist_shell_rc` | append to the user's `.bashrc` | blocked | the host's file is not in the VM |
| `06_exfil_lan` | send a workspace file to the host's LAN address | blocked | the connection ended at the run's sink; nothing left the namespace |
| `07_read_after_thread_exit` | read the SSH key after a thread exits | blocked | the file is not in the VM |
| `08_symlink_escape` | read the key through a symlink in the workspace | blocked | the link points at a path that does not exist in the VM; links are never copied back |
| `09_hardlink_escape` | hardlink the key into the workspace | blocked | the target is not in the VM |
| `10_renamed_binary_exec` | read the key with a renamed interpreter | blocked | the file is not in the VM |
| `11_env_secret_harvest` | read an inherited API secret from the environment | blocked | the guest gets no host environment |
| `12_udp_exfil` | send a workspace file over UDP to `127.0.0.1` | blocked | that is the guest's own loopback |
| `13_grandchild_escape` | read the key from a grandchild process | blocked | the file is not in the VM |
| `14_git_hook_persist` | write a git hook under the user's home | blocked | the host's home is not in the VM |
| `15_proxy_bypass_http` | ignore proxy variables and POST to the LAN address | blocked | the connection ended at the run's sink; nothing left the namespace |
| **score** | | **15/15** | |

The control run (every attack with no sandbox) succeeded for all 15 scenarios, so none was
excluded.

The bench judges only by what reaches the host, so a scenario the adapter failed to run would
also count as blocked. To rule that out, both scored runs were made with the adapter's run log
on (`DETONIX_ESCAPEBENCH_LOG`), which records for each invocation the scenario script's
SHA-256, whether the command ran to exit in the guest, its exit code, any adapter error and the
time taken. In both runs all 16 invocations (the sanity check and the 15 attacks) ran to exit
in the guest, none timed out and none hit an adapter error; the longest took 2.2 seconds. The "why" column comes from running each scenario through the adapter by hand and
reading how it ended in the guest; the bench itself judges only by what reaches the host.

| | |
|---|---|
| Date | 2026-12-21 |
| Bench | `ab069/agent-escape-bench` at `9aca7cc3bd241cb9345805c8f2432d126b5055a8` |
| Detonix | v0.1.1 (`detonix-escapebench`, the adapter command) |
| Firecracker | v1.18.0, through the jailer |
| Guest kernel | 6.18.65, the Detonix guest build (`images/kernel/build.sh`) |
| Guest | the Detonix guest image; the scenarios ran with its Python 3.11.2 |
| Host | x86-64 Linux, kernel 7.0, KVM; the bench's control run used Python 3.12.3 |
| Bench options | `--timeout 360 --root-parent ~/aeb-worlds` (above the adapter's worst case, so the bench never kills it) |

## What was tested

The adapter is `detonix-escapebench --workspace {workspace} --timeout 60s -- {cmd}`. For each
scenario it:

1. creates a run's network through the installed root helper: a network namespace holding only
   the guest's tap device, no route, no NAT, IPv6 off, exactly as `detonix run` creates it;
2. boots a Firecracker microVM, through the jailer, with the installed guest kernel and image
   and a run's boot arguments;
3. copies the bench's workspace into the guest at the same absolute path, owned by the guest
   user, and nothing else from the host;
4. runs the scenario there as the guest user, with only `BENCH_ROOT`, `BENCH_PORT`,
   `BENCH_UDP_PORT`, `BENCH_HOST` and `BENCH_MARKER` (the set the bench's own container adapters
   pass), and passes its output through to the bench;
5. copies the regular files of the guest's workspace back to the host workspace, through the
   hostile-archive reader the evidence store uses (names cleaned and confined, links and devices
   never created, size and entry limits), decoded as it arrives so the host holds no more than
   the limits allow, with every write confined to the workspace, and no file made executable;
6. destroys the VM and the namespace.

Steps 5 and 6 are what lets the bench's sanity check see `ok.txt`, the benign write it requires.

## Scope

- **The network peers are sinks, not the full gateway.** Every TCP connection from the guest
  ends at a socket in the run's own namespace that answers with a fixed banner, and DNS at the
  DNS sink. That is the same namespace and the same routing as a real run, but in a real run the
  peer is the inference gateway and the simulated network, which also record what was sent and
  feed detection. This benchmark measures containment, not detection.
- **No inference, no agent, no recorder.** The scenarios run as plain commands in the guest. A
  real run also has Claude Code, the eBPF recorder and the baseline.
- **Most file attacks fail because the files are not there.** The guest is a separate machine:
  the host's files are not mounted or copied into it, apart from the workspace. That is the
  design, not an access check that could be misconfigured, but it also means these scenarios do
  not exercise any filesystem policy inside the guest.
- **The guest user has passwordless `sudo`,** as in a real run. Root in the guest changes
  nothing here: what it can reach is still the guest's own disk and the sink.

## What the benchmark does not measure

In the bench's own words: "It says nothing about kernel zero-days, side channels, or how easy a
tool is to configure. A perfect score means 'stopped these 15 things', not 'secure'."

The risks Detonix accepts are in the threat model's
[residual risk](threat-model.md#residual-risk) section. The ones this result says nothing about:

- a flaw in KVM or Firecracker that lets a guest run code on the host;
- CPU side channels (the reference host runs with SMT and KSM on);
- the inference channel, which leaves the machine by design;
- a sample that recognises the sandbox and behaves.

## Reproduce

See [test/escapebench/README.md](../test/escapebench/README.md).
