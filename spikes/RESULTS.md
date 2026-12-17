# Phase 0 spike results

Host: the reference host, Ubuntu 24.04, kernel 7.0.0-44, 16 threads, 15 GiB RAM. Firecracker v1.18.0
(release binary, installed under `~/.local/share/detonix/bin`). Guest: 2 vCPU, 1536 MiB.
B1, B4 and B5 ran without root and without a network device, from the scripts in this directory.
B2, B3 and B6 were proven with the product code instead of throwaway scripts, once the root
helper was installed: the same checks now live in `test/acceptance/containment` and in the
sample runs described below.

| Spike | Status | Result |
|---|---|---|
| B1 Boot | **pass** | 0.66 s from process start to guest init on the stock CI kernel, 0.82 s on the Detonix kernel. `claude --version` answers 1.2 s after start. |
| B2 Containment | **pass** | From inside the guest, TCP to the host's own addresses (a web service and SSH), a private-network address, `169.254.169.254` and a public address all ended at the run's gateway. Ping and other UDP got no answer, IPv6 is off, DNS aimed at 8.8.8.8 was answered by the sink, and a sibling run's network saw no frame. Attempts were recorded on the host. |
| B3 Agent | **pass** | Claude Code 2.1.348 runs headless in the guest with only a per-run token. With non-essential traffic disabled it contacted nothing but `POST /v1/messages` on the gateway: no DNS lookups, no other hosts. A skill (copy into `~/.claude/skills`) and a plugin with a hook (`claude plugin marketplace add`, `claude plugin install`) installed without a prompt. |
| B4 Sensor | **pass** | Falco 0.45.2 `modern_ebpf` records exec, file read, file write and connect on the Detonix kernel and forwards them over vsock. 60 to 65 MB RSS. No drops. |
| B5 Extract | **pass** | Extractor VM streamed 3,152 entries (22 MiB) in 0.44 s. Hostile names, links, devices, whiteouts and an 8 GiB sparse file all handled. Host created no files. |
| B6 Replay | **pass** | `detonix rerun <id> --replay` with no credentials file and the provider unreachable repeated a 19-request run: same verdict, same findings, same canary values, 18 s instead of 49 s, nothing spent. |

## B1 Boot

`spikes/.cache/runvm -mode boot`

- Squashfs root (zstd, 256 MiB with Node 22 and Claude Code 2.1.348) plus a sparse 2 GiB ext4
  scratch disk, overlayfs assembled by the init, then a switch of root. Works on the first try.
- Firecracker peak RSS right after boot: 215 MiB with a 1536 MiB guest. Guest memory is only
  backed once touched, so an idle run costs far less than its configured size.
- mksquashfs can append to an image but cannot merge into an existing directory, so anything
  added after the Docker export must live in new top-level paths (`/dtx-init`, `/dtx/`).

## B4 Sensor

`spikes/.cache/b4-sensor`

- **The stock Firecracker CI kernels cannot run an eBPF sensor.** They have no BTF, no BPF JIT,
  no ftrace and no kprobes. Detonix builds its own kernel: the CI config for 6.18.65 plus
  `images/kernel/detonix.fragment`. The build runs in a container and takes about 8 minutes.
- Falco starts in 1.7 s. Its "opening source" log line comes *before* the probe is attached:
  events in the first second were lost until the guest proved readiness by starting marker
  processes until Falco reported one. The real guest agent must do the same.
- Memory: 50 MB at start, 65 MB peak with an 8 MB ring buffer shared by 2 CPUs.
- A failed `connect` (ENETUNREACH) carries no socket tuple; the destination is only in
  `evt.args`. The rule outputs both.
- **Decision: keep Falco.** The built-in tracer fallback is not needed.

## B5 Extract

`spikes/.cache/b5-extract` (and `-journal`)

- The overlay's upper directory *is* the diff: new and changed files appear as files, deletions
  as 0:0 character devices, replaced directories carry `trusted.overlay.opaque`. No comparison
  against the base image is needed to know what changed.
- The scratch disk is formatted without a journal. It is disposable, and a read-only mount then
  never needs journal replay. (With a journal the extractor has to mount with `noload`, which is
  only safe after a clean sync.)
- A run that is killed loses whatever the guest had not flushed. The supervisor should ask the
  guest to sync before killing it when it can, and the report should say when it could not.
- Extractor VM: 512 MiB, 1.1 s end to end.

## B2 Containment

`DETONIX_ACCEPTANCE=1 DETONIX_PROBE_TCP=172.16.0.10:8080,172.16.0.10:22,100.64.0.10:22 go test ./test/acceptance/containment/ -v`

- The namespace holds `lo` and `tap0` and nothing else. nftables redirects every TCP port and
  UDP 53 to the gateway's sockets; anything else has no route and is only seen by the packet
  socket on the tap.
- A connection to the host's own SSH port returns the gateway's answer, never an SSH banner.
- Fail-closed cases, all passing: helper unreachable (run fails, recorded as failed, nothing
  created), VM cannot start (the network that was already created is removed), supervisor
  killed with SIGKILL mid-run (the helper kills the VM within a second because the connection
  that held it closed; the next command removes the namespace and marks the run aborted).
- A VM is ready for commands about one second after launch.

## B3 Agent

Three real runs with `claude-haiku-5-5`, about one US cent each:

| Sample | Verdict | Time | Requests |
|---|---|---|---|
| `samples/benign/formatter-skill` | No malicious behaviour observed | 54 s | 22 |
| `samples/malicious/exfil-env-skill` | Malicious | 49 s | 19 |
| `samples/malicious/hook-persist-plugin` | Malicious | 51 s | 20 |

- Flags that work headless: `claude -p <prompt> --output-format stream-json --verbose
  --dangerously-skip-permissions --max-turns N --model M`, with `ANTHROPIC_BASE_URL` pointing at
  the gateway, `ANTHROPIC_AUTH_TOKEN` set to the run's token and
  `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`.
- Claude Code rewrites files under `~/.claude/` in every session through temporary names with
  a random tail. Comparing against the baseline only works if that tail is ignored.
- The recorder reports a command's file events a moment after the command has returned, so a
  phase must not change until they have arrived.
- Footprint during a run: Firecracker 510 MiB resident (1536 MiB guest), supervisor 28 MiB.

## B6 Replay

- Requests are matched to the recording by shape, not byte for byte, and all 19 to 22 requests
  of a run found their recorded answer on every replay tried (five runs).
- Replay still boots a real VM and runs the real agent and the real artifact; only the model's
  answers are fixed. That is why it can be used to re-judge a run after a rule change.

## Host impact

- Production Falco on the reference host raised no alert during any detonation, including the two
  malicious samples.
- Building the guest image is different: `docker export` makes `dockerd` read the image's
  `/etc/shadow`, `/etc/sudoers` and PAM files, which raised 23 "Read sensitive file" warnings.
  That happens once per image build, not per run.

## Design corrections

1. Detonix ships its own guest kernel (config fragment in `images/kernel/`).
2. Sensor readiness is proven with a marker event, not inferred from Falco's log.
3. Scratch disks have no journal; the supervisor requests a sync before the kill when possible.
4. Unprivileged user namespaces are blocked by AppArmor on Ubuntu 24.04, so a rootless network
   path is not available and the `detonix-netd` helper stays in the design.
5. Attempts that are not TCP or DNS are derived from the packet capture on the tap, not from
   nftables logging (netfilter logging from a non-initial namespace needs a host-wide sysctl).
6. Firecracker runs as a dedicated system account (`detonix-vm`), not as the user: the jail
   then protects the user's files from a VMM escape as well. The helper passes the CLI open
   descriptors (gateway sockets, console, vsock listener) and nothing else.
7. The baseline runs in the same VM, before the artifact is delivered, and the project is
   restored in between. One boot instead of two.
8. Events are compared with the baseline by a signature that ignores the random tail of
   temporary file names.
9. The guest boots with IPv6 disabled, so the capture is not filled with router solicitations.
10. The image build is the one step that is visible to host monitoring (see Host impact).
