# Threat model

Detonix runs artifacts that are assumed hostile, driven by a capable model, on a machine that may
also hold real infrastructure. This document says what it defends, against whom, how, and what it
does not defend.

## What is protected

| Asset | Why it matters |
|---|---|
| The host and everything on it | The reference host runs self-hosted services: source hosting, single sign-on, a container registry, a Kubernetes control plane, a VPN and backups. |
| The local network and VPN | Reachable services trust addresses on these networks. |
| The real inference API key | Spend, and the account's standing with the provider. |
| Evidence | A report is only worth something if the sample could not edit it. |
| The analyst's browser | Reports contain content written by the sample. |
| Other runs | One sample must not see or influence another. |

## Adversary

The artifact under test and anything it brings: skill instructions, plugin code, hooks, MCP
servers, install scripts, and the model's behaviour once those instructions are in its context.
Assume it can run arbitrary code as root inside the guest, knows it may be in a sandbox, knows how
Detonix works, and wants to reach the host, the network, the API key, or simply to look clean.

Out of scope as adversaries: the host's own administrator, the model provider, and anyone with
physical access.

## Trust boundaries

```text
 hostile                         │ trusted
                                 │
 microVM (guest kernel, agent,   │  detonix (unprivileged)      detonix-netd (root, tiny)
 artifact, sensor)               │   gateway, supervisor,
        │                        │   evidence, detect, report
        ├── virtio-net → tap ────┼─► gateway sockets (application logic only)
        ├── vsock ───────────────┼─► framed streams (size-limited, parsed as hostile)
        └── virtio-blk (scratch) ┼─► never opened by the host; read by the extractor VM
```

Everything that crosses the line is data, parsed by memory-safe code with explicit limits.

## Threats and controls

| # | Threat | Control | Verified by |
|---|---|---|---|
| T1 | Guest reaches host services, LAN, VPN, metadata addresses | Per-run network namespace holding only `lo` and the tap. No route, no NAT, no bridge, IPv6 off. Gateway sockets are the only peer. | Containment suite (spike B2), [agent-escape-bench](isolation-evidence.md) |
| T2 | Guest reaches another run | Separate namespace per run. No shared device. | Containment suite |
| T3 | Kernel exploit from the sample | The sample attacks its own guest kernel, not the host's. Host exposure is KVM plus Firecracker's small device model, inside the jailer (chroot, unprivileged uid, seccomp, cgroups). | Design. Residual, see below. |
| T4 | Malicious filesystem image attacks the host | The host never mounts or parses a guest disk. An extractor microVM reads it and streams a tar. | Spike B5 |
| T5 | Hostile tar or archive (traversal, links, devices, bombs) | Paths cleaned and confined, links and devices recorded but never created, byte and entry limits. | Unit tests |
| T6 | Hostile repository makes `git` execute code | No `git` binary on hostile input. `go-git` into a private temporary directory, no checkout, no submodules, no hooks. | Unit tests |
| T7 | Theft of the real API key | The key never enters the guest. The guest holds a per-run token that only the gateway accepts and that dies with the run. | Spike B3 |
| T8 | Exfiltration through inference | Endpoint allowlist, model allowlist, provider-hosted tools removed, budgets, canary scan on every request, full request log. | Unit tests, end-to-end |
| T9 | Cost exhaustion | Per-run request, token and spend budgets reserved before sending. Hard deadline. Spend cap on the dedicated key. | Unit tests |
| T10 | Sample survives the run | Kill switch owned by the supervisor: revoke token, SIGKILL Firecracker, delete namespace. `gc` at the start of every command. | Containment suite |
| T11 | Sample tampers with guest telemetry, or acts where it does not look | Host-side evidence is independent: gateway logs, pcap, inference log, disk diff. The recorder leaves out only its own process id and PID 1, never a name or a path; its readiness probes carry a per-run random argument; planted files are recognised by device and inode as well as by path; the guest kernel has no io_uring. Lost evidence (recorder events dropped, a disk that could not be read back in full, a full capture, an unconfirmed flush) makes the coverage incomplete, so a run with no findings ends Inconclusive, not clean. | Unit tests, observation suite (`test/acceptance/observation`) |
| T12 | Sample tampers with stored evidence | Evidence is written only by the host process. Hash-chained event log, checked at assessment to end at the record the writer last wrote, and `integrity.sha256`. | Integrity test, assessment test |
| T13 | Report attacks the analyst's browser | Static HTML, everything escaped, CSP with no script sources, no network loads. | Unit tests |
| T14 | Privilege escalation through the helper | `detonix-netd` accepts four requests and validates names against `dtx-<id>`. It takes no commands from the caller. The paths it takes (kernel and root filesystem) must name regular files the caller owns, checked before the file is opened; boot arguments are validated. | Unit tests, review |
| T15 | Isolation silently weakened | No fallback backend exists. Missing KVM, Firecracker, jailer or helper aborts the run. | Containment suite |
| T16 | Sample detects the sandbox and stays quiet | Developer persona, per-run clock offset, differential baseline. Mitigation only. | Not verifiable in general |
| T17 | Prompt injection against Detonix's own analysis | M1 uses no model for analysis. Detection is rules over events. | Design |
| T18 | Host Falco pages the owner during a run | Sample syscalls happen in a guest kernel that host Falco does not see. | Host-impact check |
| T19 | Hostile repository, archive or server exhausts host memory or disk | Every byte a fetch receives counts against the policy's limit (1 GiB by default); the pack is spooled to disk and its object headers checked (by default 64 MiB an object, 1 GiB in all; deltas by the size they rebuild) before `go-git` parses it. File content, from a clone, a directory or an archive, is never held in memory: it is streamed into the tar from the clone or from an unlinked spool file. A policy can raise the limits only up to a fixed ceiling (6 GiB of content, 8 GiB fetched), and an artifact too big for the run's scratch disk is refused before any VM starts. | Unit tests against a smart-HTTP server and hand-made packs |

## Residual risk

These are not solved and should inform where you run what.

1. **Hypervisor escape.** A flaw in KVM or in Firecracker's device model could let a guest run code
   on the host. The jailer limits what that code can do, but it would be on the host. Keep the
   kernel and Firecracker patched.
2. **CPU side channels.** The reference host has SMT on and KSM enabled. A guest could in principle
   learn about memory contents or activity of other processes. Detonix does not disable either.
   Turning off KSM, and SMT for the detonation cores, would narrow this.
3. **The model provider.** Inference requests leave the machine by design. Detonix controls what
   they may contain and records them. It does not make that channel private.
4. **Evasion.** A sample that recognises the sandbox can behave. A clean report is not proof of
   safety. Reports state coverage and gaps for this reason.
5. **TLS visibility.** Interception fails against pinned certificates, custom protocols and
   application-layer encryption. Those connections still fail to leave, and the attempt is logged,
   but the content is not seen.
6. **Denial of service on the host.** cgroup limits bound memory, CPU and pids. Disk is bounded by
   the scratch file size and evidence quotas. A run can still make the machine busy.

7. **What the detection rules do not judge.** Changes to the agent's own files (`~/.claude/`,
   `~/.claude.json`, `.mcp.json`, `CLAUDE.md`) are judged from recorder events only. A write to one
   of those files is ignored when the clean agent's own process also wrote that file in the
   baseline, so a change made *through the agent's own process* to a file the agent rewrites
   anyway is not flagged. On disk these files are saved and listed but not judged, because
   installing an artifact legitimately changes them. Shell profiles, scheduled jobs, services, git
   hooks and login keys are judged from the disk as well as from the recorder.
8. **A guest that gains root.** The profile user has passwordless `sudo`, as a developer machine
   often does. Root in the guest can stop or impersonate the recorder. Its use is recorded
   (DTX-PRIV), the recorder is checked for life at the end of a run, and everything collected on
   the host (network, inference, disk) does not depend on it; but recorder events after that point
   cannot be trusted. Without root, the ways of acting unrecorded that are known (running under
   the recorder's name or from its executable, the readiness marker, io_uring, another name for
   a planted file, a name under `/proc` or `/dev` for a file on the disk, a disk too full to
   read back) are closed or end the run Inconclusive, and each has a test on a real guest. The
   recorder still sees only the system calls its rules name, so this list is what is known, not
   a proof that there is nothing else.
9. **Rules that judge a write by its name.** The persistence rules match the name a file was
   written under. A shell profile, service or login key changed through a link is still caught
   by the disk read-back, which compares the real file. The agent's own configuration
   (`~/.claude/`, `.mcp.json`, `CLAUDE.md`) has no disk-side rule, because the clean agent
   rewrites some of it in every run. A write to it through a link kept in an ordinary directory
   is recorded, and so is the creation of the link, but no rule flags it yet.

**For samples known to be live malware, use a dedicated worker** with nothing else on it. A shared
machine is appropriate for vetting artifacts of unknown intent, which is the common case.

## Not in scope

Protecting production endpoints, live interaction with real command-and-control servers,
multi-tenant isolation between analysts, and physical attacks.
