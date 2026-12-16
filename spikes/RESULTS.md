# Phase 0 spike results

Host: a home server, Ubuntu 24.04, kernel 7.0.0-44, 16 threads, 15 GiB RAM. Firecracker v1.18.0
(release binary, installed under `~/.local/share/detonix/bin`). Guest: 2 vCPU, 1536 MiB.
All spikes so far ran without root and without a network device.

| Spike | Status | Result |
|---|---|---|
| B1 Boot | **pass** | 0.66 s from process start to guest init on the stock CI kernel, 0.82 s on the Detonix kernel. `claude --version` answers 1.2 s after start. |
| B2 Containment | waiting | Needs `sudo` (network namespace and tap). Code ready: `spikes/netspike`, `spikes/gwspike`, guest mode `contain`. |
| B3 Agent | waiting | Needs `sudo` and the API key. Code ready: guest mode `agent`, fixtures in `spikes/fixtures`. |
| B4 Sensor | **pass** | Falco 0.45.2 `modern_ebpf` records exec, file read, file write and connect on the Detonix kernel and forwards them over vsock. 60 to 65 MB RSS. No drops. |
| B5 Extract | **pass** | Extractor VM streamed 3,152 entries (22 MiB) in 0.44 s. Hostile names, links, devices, whiteouts and an 8 GiB sparse file all handled. Host created no files. |
| B6 Replay | waiting | Needs a cassette recorded by B3. |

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

## Design corrections so far

1. Detonix ships its own guest kernel (config fragment in `images/kernel/`).
2. Sensor readiness is proven with a marker event, not inferred from Falco's log.
3. Scratch disks have no journal; the supervisor requests a sync before the kill when possible.
4. Unprivileged user namespaces are blocked by AppArmor on Ubuntu 24.04, so a rootless network
   path is not available and the `detonix-netd` helper stays in the design.
5. Attempts that are not TCP or DNS are derived from the packet capture on the tap, not from
   nftables logging (netfilter logging from a non-initial namespace needs a host-wide sysctl).
