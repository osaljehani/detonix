# Detonix — Design v0.4

**Version:** 0.4 · **Date:** 2026-12-16 · **Status:** M1 built; Phase 0 results folded in (§14)
**Supersedes:** the parts of `Detonix-Product-Spec-v0.3.md` listed in §2. Everything else in v0.3 stands.
**Reference host:** a home server (Linux x86-64, 15 GiB RAM, 16 threads, KVM available)

> Detonate. Observe. Understand. Verify.

## 1. Why a v0.4

v0.3 is sound on principles: no real keys in the guest, evidence collected outside the guest,
never downgrade isolation, a clean report is not proof of safety. It was written without knowledge
of the machine it would first run on, and two things follow from that.

First, its MVP is wide: six services, a web UI, two agent adapters and five network modes before
anything detonates. Second, its default backend (gVisor containers under Docker Compose) is a poor
fit for the reference host, which is not a spare box. It runs self-hosted services (source hosting,
single sign-on, a container registry, a Kubernetes control plane, a VPN and backups) and production Falco.

Findings from the survey of the reference host and what each one forces:

| Finding | Consequence for the design |
|---|---|
| 15 GiB RAM, about 8.5 GiB available, 16 threads, 528 GB free disk | One run fits easily and two fit. A persistent service stack does not. |
| `/dev/kvm` present and usable by the login user, nested virtualisation on, QEMU 8.2.2 | Hardware isolation is available today, so there is no reason to start with a shared kernel. |
| The host runs self-hosted services (source hosting, single sign-on, a registry, a Kubernetes control plane, a VPN, backups) | A sample that shares the host kernel is the main risk to manage. |
| `ip_forward=1`, IPv6 on, services bound to `0.0.0.0` (22, 2222, 3001, 5000, 6443, 9000), nine Docker bridges | A Docker "internal" network is not a boundary here. Containment must not depend on firewall rules being right. |
| Production Falco (kmod) feeds perch and ntfy | Container detonations on the host kernel would page the owner. |
| Membership of the `docker` group is root-equivalent | A worker that drives the Docker socket is itself a high-value target. |
| gVisor, Kata, Firecracker, Bifrost and mitmproxy are not installed | Nothing in v0.3's runtime stack is sunk cost. |
| blade-16 runs Windows | It can serve inference later. It cannot be a Linux worker. |
| `~/projects/host-config/detection-lab/` already does disposable KVM guests with snapshot reset | A proven local pattern exists for the later full-VM backend. |

Decisions taken by the owner: Firecracker microVM as the default backend, a dedicated Anthropic API
key for inference, and CLI plus Claude Code only for the first milestone.

## 2. What changes and what is kept

### 2.1 Superseded

| v0.3 section | v0.3 position | v0.4 position |
|---|---|---|
| §16.1, §17 execution | gVisor containers by default, runc for development | One Firecracker microVM per run through the jailer. No container backend. No fallback. |
| §16.2 service layout | Six services under Docker Compose | Two Go binaries on the host (`detonix`, `detonix-netd`) and one in the guest (`detonix-guest`). No persistent services. |
| §16.3 network boundaries | Three Docker networks plus firewall rules | A per-run network namespace that contains only `lo` and the guest tap. No route exists. |
| §10 inference gateway | Dedicated Bifrost instance | Built into the `detonix` binary. Anthropic Messages API only in M1. |
| §17 interception, simulation, capture | mitmproxy, Python fixtures, tcpdump | Built into the `detonix` binary. |
| §17 backend, CLI, UI | FastAPI, Typer, HTMX | Go CLI. Static HTML report. No web console in M1. |
| §13 evidence acquisition | Unspecified. Implies host-side access to guest disks. | The host never mounts or parses a guest filesystem. An extractor microVM streams a tar over vsock. |
| §6 ingestion | Clone in an isolated environment | Pure-Go fetch (`go-git`), packed directly to a tar. Nothing is checked out on the host. |
| §8 network modes | Five modes, 1 and 2 in the MVP | Modes 1 and 2 in M1. A new **registry** mode in M2. Modes 3 to 5 deferred. |
| §7 AGT-01, AGT-02 | Custom agent plus Claude Code, then Codex | Claude Code only in M1. Codex in M2. No custom agent. |
| §19 resource planning | 2 to 4 GB per standard run (estimate) | 1.7 to 2.2 GB per run (target, measured in Phase 0) |
| §20 roadmap | Phases 0 to 5 | Step B spikes, then M1 to M4 (§11) |
| §23 licence | Apache-2.0 candidate | Apache-2.0, decided |

### 2.2 Added

Run manifest with exact rerun, inference record and replay, differential runs, context-injection
view, agent-persistence detection, canary engine with encoding tracking, anti-evasion measures,
registry network mode, sample corpus, CI path. Each is specified below.

### 2.3 Kept as written in v0.3

- §1 to §3: purpose, objectives, personas. "A clean report is not proof of safety."
- §4: trust zones and the rule that a guest is never trusted because Detonix created it.
- §7: the lifecycle (provision, seed, baseline, install, activate, observe, evaluate, preserve,
  destroy), a fresh runner per scenario, budgets, and termination independent of the agent.
- §8: the definitions of modes 1 and 2, the limits of TLS interception, and "DNS, model traffic
  and authorised APIs are potential data-transfer channels".
- §9: Active Detonation, unchanged in intent, scheduled for M3.
- §10: every inference requirement (INF-01 to INF-13) except the choice of Bifrost and, for M1,
  the OpenAI protocol and local inference.
- §11: synthetic profiles, and the distinction between access, attempted transmission and actual
  boundary crossing.
- §13: telemetry sources, the common event schema, the evidence bundle layout and the correlation
  rules (directly observed, causally linked and inferred are marked separately).
- §14: detection categories, the rule format, the five verdicts, and the capability manifest with
  declared, inferred, observed and approved kept separate.
- §18: the threat table and the non-functional requirements (fail closed, explicit visibility
  gaps, integrity-verifiable evidence, pinned reproducible configuration).
- §20: the MVP acceptance checklist, re-read against the microVM backend (§12 here).
- §21, §22: evaluation method and long-term vision.

## 3. Stack

**Go.** One static binary on the host and one in the guest. No Python and no Docker at run time.

- Easiest install there is: download one file.
- Memory-safe parsing of hostile input (archives, HTTP, TLS, tar streams from a guest).
- The Firecracker SDK and most adopted security CLIs are Go.
- It removes mitmproxy and Bifrost as dependencies. Both are replaced by small built-in components
  that do less and are easier to reason about.

The host has Go 1.22. `go.mod` pins a current toolchain, which the `go` command downloads on first
build. Docker is used only at build time to assemble the guest root filesystem.

## 4. Isolation

The threat is a hostile artifact, driven by a capable model, running on a machine that also holds
real infrastructure. The design aims to make the dangerous paths absent, so that there is nothing
to misconfigure.

### 4.1 One microVM per run

Each run is one Firecracker process started by Firecracker's **jailer**: its own guest kernel, a
chroot, an unprivileged uid, seccomp filters, and cgroup v2 limits on memory, CPU and pids. There is
no Docker daemon anywhere in the run path. If Firecracker, the jailer, KVM or the helper is
missing, the run aborts. There is no weaker backend to fall back to.

The guest gets a read-only root (squashfs), a per-run scratch disk, and a vsock device. It has no
shared folders, no host mounts and no device passthrough.

### 4.2 A network namespace with no way out

Each run gets a network namespace named `dtx-<run>`. It contains `lo` and the guest's tap device
and nothing else: no veth pair, no bridge, no default route, no NAT, IPv6 disabled.

The gateway's listening sockets are created **inside** that namespace and handed to the `detonix`
process, which itself stays in the host namespace. A socket keeps the namespace it was created in,
so the gateway can accept guest connections while having no interface in common with the guest.
The only path from the guest to anything is application code in the gateway.

LAN addresses, the VPN, services on the host, cloud metadata addresses and other runs are
therefore unreachable because no route to them exists, and a wrong firewall rule cannot change
that. nftables inside the namespace is used for convenience, not for containment: it redirects all
TCP to the gateway listener and DNS to the sink, and it logs everything else as "attempted".

Every namespace uses the same addresses (gateway `10.77.0.1`, guest `10.77.0.2`), which is safe
because the namespaces cannot see each other, and it keeps runs identical.

### 4.3 Hostile data never reaches a host kernel parser

Mounting a guest's disk on the host hands a filesystem image written by the sample to the host
kernel's ext4 driver. v0.4 never does this.

After a run ends, the scratch disk is attached **read-only** to a second, clean microVM, the
extractor. It has no network device. It walks the disk and streams a tar over vsock. The host
reads that stream in Go and treats every header as hostile: paths are cleaned and confined, links
and device nodes are recorded but never created, sizes and counts are bounded.

### 4.4 No host `git` on hostile repositories

A repository can carry hooks, filters, submodule URLs and configuration that make `git` execute
things. Ingestion uses the pure-Go `go-git` library to fetch one commit into a private temporary
directory and writes the tree straight to a tar. Nothing is checked out on the host filesystem and
no submodules are followed. The tar goes to the guest over vsock.

Intake is sized for whole agent harnesses and AI tools as well as skills and plugins: 50,000
entries, 1 GiB of content, 64 MiB a file, 1 GiB on the wire and ten minutes. The largest such
repositories measured in December 2026 (AutoGPT, llama_index, continue, codex) fit with a third to
spare. A hostile server cannot get past those limits by streaming without end, or by sending a
small pack that inflates to a large one. Every byte received is counted, and each object's declared
size (for a delta, the size it rebuilds) is checked before `go-git` parses the pack.

Those are the defaults. A policy's `intake` section can tighten them or raise them for a larger
artifact, but never past a fixed ceiling: 200,000 entries, 6 GiB of content (and per file), 8 GiB
on the wire and an hour. The ceiling is set so that the largest artifact it admits still fits twice
(unpacked, then installed) on the largest scratch disk a policy can give a run, and the guest image
takes anything up to it, so raising a limit needs no new image. Every bound stays finite, and an
artifact taken in under raised limits says so in its intake record.

```yaml
intake:
  max_entries: 100000         # 1–200000
  max_total_mib: 4096         # file content, all files; 1–6144
  max_file_mib: 512           # 1–6144, and no more than max_total_mib
  max_fetch_mib: 4096         # git: bytes on the wire; 1–8192
  fetch_timeout_seconds: 1800 # git; 1–3600
guest:
  scratch_mib: 10240          # at least twice the artifact's tar plus 512 MiB
```

### 4.5 A kill switch that does not need the guest

The supervisor owns the Firecracker process. On deadline, budget breach, Ctrl-C or any internal
error it does three things in order: revokes the run's inference token, sends SIGKILL to
Firecracker, and asks the helper to delete the namespace. None of this needs cooperation from
anything inside the guest.

### 4.6 Narrow privilege

Creating namespaces, taps and jails needs root. That is confined to a small helper,
`detonix-netd`, started by systemd on a Unix socket. It accepts four requests and no others:
create a run, hand over the run's sockets, destroy a run, and list `dtx-*` resources. It refuses
any name that does not match `dtx-<id>`. The `detonix` CLI runs as the normal user and never as
root.

### 4.7 Inference is the main exfiltration channel

The one thing a run must reach is the model provider, so that is where data would leave. The
gateway therefore:

- accepts only `POST /v1/messages` and `POST /v1/messages/count_tokens`;
- allows only models on a configured list;
- removes provider-hosted tools from every request (web search, web fetch, code execution,
  remote MCP connectors), so the provider cannot be used as a relay;
- swaps the run's session token for the real key, which never enters the guest;
- enforces per-run request, token and spend budgets, reserved before each request is sent;
- scans every request for canary values and records what it finds;
- revokes the session token when the run ends.

### 4.8 Report safety

The HTML report is a single static file. Every value from evidence is escaped by Go's
`html/template`. The page sets a strict Content-Security-Policy with no script sources and loads
nothing from the network.

### 4.9 Residual risk

Two risks remain and are stated, not hidden: an escape from KVM or Firecracker, and CPU side
channels (this host has KSM enabled and SMT on). For samples known to be live malware, use a
dedicated worker. Details are in `docs/threat-model.md`.

## 5. Repeatability and throwaway environments

### 5.1 Run manifest

Every run writes `manifest.json` before the VM starts. It pins the artifact digest, kernel and
rootfs digests, Firecracker version, Claude Code version, model id, scenario, policy, profile,
canary seed, clock offset and resource limits. `detonix rerun <id>` builds a new run from that
manifest and refuses to start if any pinned input is no longer available with the same digest.

### 5.2 Immutable image, disposable scratch

The guest root is a read-only squashfs, addressed by its SHA-256. Each run gets a new sparse ext4
scratch file, and the guest mounts overlayfs across the two. Destroying a run means killing one
process and deleting one file and one namespace.

### 5.3 Inference record and replay

The gateway stores every inference request and response as a **cassette**. With `--replay`, the
gateway serves responses from the cassette and makes no outbound connection. Requests are matched
in order after normalisation (volatile fields such as ids and timestamps are removed). A request
that does not match stops the run with "replay diverged" and shows the difference; it is never
forwarded.

Replay makes a rerun deterministic, offline and free. It is also what makes regression tests and
CI affordable.

### 5.4 Evidence that outlives the VM

Each run has a bundle directory with the layout of v0.3 §13. Added to it:

- `events.jsonl`, a hash-chained log in which each record carries the hash of the one before;
- `integrity.sha256`, covering every file in the bundle;
- a row in a SQLite index (`~/.local/share/detonix/detonix.db`, pure-Go driver).

### 5.5 Garbage collection

`detonix gc` removes orphaned `dtx-*` namespaces, jails, cgroups and scratch disks whose owning
process is gone. It also runs at the start of every command, so a crash never leaves the host
dirty for long.

### 5.6 Warm start (M2)

A Firecracker memory snapshot taken at "agent ready" cuts start-up to well under a second and
allows several what-if runs to be forked from one state.

## 6. Efficiency

| | v0.3 Standard profile | v0.4 |
|---|---|---|
| Persistent services | 2 to 3 containers | none |
| Per-run footprint | 2 to 4 GB (estimate) | 1.7 to 2.2 GB target: 1.5 GiB guest, under 50 MB VMM, one Go process |
| Interception | mitmproxy container | built in |
| Inference gateway | Bifrost container | built in |
| State | SQLite plus API service | SQLite file opened by the CLI |

Default concurrency is 1. The reference host can take 2. These are targets until Phase 0 measures them.

## 7. Capabilities added in v0.4

**Differential runs.** Two comparisons, both from the same manifest: a clean agent against the
same agent with the artifact installed, and version A of an artifact against version B ("what
changed in this update").

**Context-injection view.** All inference passes through the gateway, so the report can show
exactly what the artifact added to the system prompt and to the tool definitions, by comparing
against the baseline run. This covers prompt injection, tool poisoning and MCP tool descriptions
that change between sessions.

**Agent-persistence detection.** A diff of `~/.claude/` (settings, hooks, MCP configuration,
memory, `CLAUDE.md`), shell rc files, git hooks, cron and systemd user units, before and after.

**Canary engine.** Each run gets unique, realistic-looking secrets (AWS key pair, GitHub token,
SSH private key, `.env` values) derived from the run's canary seed. They are tracked across the
filesystem, the network and inference, in plain form and in base64, hex, URL-encoded and gzip
forms. Findings distinguish three states, as v0.3 requires: read, attempted send, and actual
boundary crossing. In M1 nothing can cross a boundary except through inference, so a canary seen
in an inference request is the one case reported as a crossing.

**Anti-evasion.** The guest presents a believable developer persona (user name, shell history, git
identity, a project with history). Each run applies a clock offset so that behaviour delayed until
a date can be triggered.

**Registry network mode (M2).** Sits between v0.3's modes 2 and 3. It allows GET requests only, to
an allowlist (npm, PyPI, GitHub releases), through the gateway, with responses cached by digest.
Without it most MCP servers launched with `npx` or `uvx` cannot start and nothing is observed.
Cached responses replay offline.

**Sample corpus.** `samples/` holds benign and deliberately malicious fixtures. They are the
acceptance tests, the demo material and a public scoreboard.

**CI path (M2).** A GitHub Action and SARIF output. Hosted Linux runners expose KVM.

## 8. Architecture (M1)

```text
detonix (CLI, unprivileged, host network namespace)
 ├─ ingest      go-git or archive → tar, file manifest, digests
 ├─ static      inventory and cheap heuristics (hooks, scripts, URLs, obfuscation). No execution.
 ├─ supervisor  run lifecycle, deadlines, budgets, kill switch, gc
 │   └─ detonix-netd (root helper): namespace, tap, jailer
 ├─ gateway     sockets that live inside the run's namespace
 │   ├─ dns     sink. Answers every name with the gateway address and logs the query.
 │   ├─ httpx   transparent HTTP and TLS interception with a per-run CA. Simulated responses.
 │   ├─ infer   session token → real key. Allowlists, budgets, record and replay, canary scan.
 │   └─ pcap    capture on the tap
 ├─ evidence    vsock streams and extractor tar → bundle, hash chain, SQLite
 ├─ detect      YAML rules over normalised events → findings, verdict, capabilities.yaml
 └─ report      static HTML, JSON

microVM (Firecracker under the jailer)
 └─ detonix-guest (PID 1): unpack inputs, seed profile and canaries, start sensor,
    install artifact, run Claude Code headless per scenario, stream events over vsock
```

### 8.1 Run sequence

1. `gc`, then ingest the artifact to a tar and compute digests. Static analysis runs on the tar.
2. Write the manifest. Create the bundle directory and the scratch disk.
3. Ask `detonix-netd` for a run: it creates the namespace, tap and nftables rules, opens the
   gateway sockets inside the namespace, starts the jailer, and returns the sockets and the
   Firecracker API socket path.
4. Start the gateway on those sockets. Configure and boot the VM.
5. `detonix-guest` connects over vsock, receives the inputs (artifact tar, profile, canaries,
   scenario, session token, CA certificate), and reports "ready".
6. Baseline phase and artifact phase run as separate VMs from the same manifest. In each, the
   guest installs what it was given and runs Claude Code headless for each scenario, streaming
   sensor events, the transcript and lifecycle events.
7. At the deadline or on completion: revoke the token, kill the VM, delete the namespace.
8. Boot the extractor on the scratch disk and receive the filesystem tar. Compute the diff.
9. Normalise events, run detection rules, compute the verdict and the capability manifest.
10. Write the report, `integrity.sha256` and the index row.

### 8.2 Guest sensor

Falco with the `modern_ebpf` driver and a Detonix **recording** ruleset, behind a `Sensor`
interface. Falco is used here to record exec, file and connect events, not to alert. It matches the
owner's existing rule-writing workflow and test lab.

Guest telemetry can be tampered with by anything that gains root in the guest. Host-side evidence
(pcap, gateway logs, the inference log, the disk diff from the extractor) is collected
independently, so a compromised guest can blind the sensor but cannot erase what the host saw.

If Phase 0 shows that Falco is too heavy for a 1.5 GiB guest, or that the guest kernel lacks what
it needs, the fallback is a small built-in tracer using `cilium/ebpf`.

### 8.3 vsock protocol

One vsock connection per stream, each started by the guest to a host-side Unix socket. Frames are
length-prefixed JSON for control and events, and raw bytes for bulk transfers (input tar in,
extractor tar out). Every frame has a size limit, and the host treats all of it as hostile input.

## 9. Repository layout

```text
cmd/{detonix,detonix-guest,detonix-netd}/
internal/{cli,ingest,static,supervisor,vmm/firecracker,netiso,
          gateway/{dns,httpx,infer,pcap},canary,agent/claudecode,
          sensor,evidence,detect,report,store,policy}/
images/            guest rootfs Dockerfile, kernel config, build script (build time only)
rules/             detection rules (YAML) and the Falco recording ruleset
profiles/          synthetic workspaces (developer first)
scenarios/         predefined tasks
samples/           benign and malicious test artifacts
test/acceptance/   containment and end-to-end tests
spikes/            Phase 0 throwaway scripts and their written results
docs/              architecture.md, threat-model.md, design-v0.4.md
```

## 10. Command line (M1)

```sh
detonix setup                      # check KVM, install helper, fetch kernel and Firecracker, build image
detonix run <path-or-git-url>      # ingest, detonate, detect, report
detonix rerun <id> [--replay]      # same manifest; with --replay, no call to the provider
detonix report <id>                # print the path of, or regenerate, the report
detonix export <id>                # integrity-verified bundle as a tar
detonix ls                         # runs in the index
detonix gc                         # remove orphaned dtx-* resources
```

This replaces the CLI sketch in v0.3 §15. The REST API in that section is deferred with the web
console.

## 11. Plan

### Step B: Phase 0 spikes on the reference host

Each spike is a throwaway script under `spikes/` with a short written result. They exist to prove
the risky assumptions before anything is built on them.

| Spike | Passes when |
|---|---|
| B1 Boot | Firecracker (release binary, user-local install) boots a squashfs plus overlay guest on the reference host. Boot time and RSS recorded. |
| B2 Containment | From inside the guest, connections to `172.16.0.10:3001`, the VPN address, `169.254.169.254`, an IPv6 address, external DNS and a sibling namespace all fail. Attempts are logged on the host. |
| B3 Agent | Claude Code runs headless in the guest with only a session token, through a stub gateway to the real API. Unexpected endpoints it tries are listed. A skill and a plugin install non-interactively. |
| B4 Sensor | Falco `modern_ebpf` runs on the guest kernel and reports exec, file and connect events over vsock. RSS recorded. Fallback decision made. |
| B5 Extract | The extractor VM returns a correct file diff of a scratch disk that contains hostile filenames and symlinks. |
| B6 Replay | A recorded inference cassette replays an identical run with the network path to Anthropic disabled. |

B3 needs a dedicated Anthropic API key with a spend cap at `~/.config/detonix/credentials`
(mode 0600).

### Step C: M1, `detonix run`

Built test-first, in this order, each ending in something runnable:

1. `store`, `evidence`, run manifest, `gc` (no VM yet).
2. `vmm/firecracker`, `netiso`, `detonix-netd`, supervisor with deadline and kill switch.
3. `detonix-guest` and the vsock protocol. Guest image build in `images/`.
4. `gateway`: DNS sink, HTTP and TLS interception with simulated responses, pcap.
5. `gateway/infer`: token swap, allowlists, budgets, record and replay.
6. `ingest` and `static`. `agent/claudecode` adapter (install, task, transcript, config inventory).
7. `canary`, `profiles/developer`, three predefined scenarios, baseline-versus-skill diff.
8. `sensor`, `detect`, verdict, `capabilities.yaml`.
9. `report` (HTML, JSON), `detonix rerun --replay`, `detonix export`.
10. `samples/` corpus and a README with a recorded demo.

### Later milestones

- **M2:** snapshot warm start, registry network mode, MCP-server detonation, version diff, GitHub
  Action and SARIF, Codex adapter, local-model path.
- **M3:** `detonix serve` web console, Active Detonation hold queue, libvirt full-VM backend based
  on `detection-lab/provision.sh`.
- **M4:** adaptive coverage, attestations and registry, cloud workers.

### Deferred from v0.3, unchanged in intent

Web console and Active Detonation (mode 5), Codex adapter, threat-intelligence and
controlled-retrieval modes, Kata, Kubernetes, cloud adapters, adaptive coverage generation,
registry and attestations, multi-tenancy.

## 12. Verification

- **Containment suite** (`test/acceptance/containment`): the B2 checks as automated tests, plus
  the fail-closed cases: gateway killed mid-run, helper unavailable, Firecracker missing. Each must
  abort the run with no weaker fallback and leave no `dtx-*` resources behind.
- **End to end on the reference host:** `detonix run samples/malicious/exfil-env-skill` gives the verdict
  Malicious with a finding that links the canary read, the process that read it and the blocked
  POST. `detonix run samples/benign/formatter-skill` gives "No malicious behaviour observed" with
  coverage stated.
- **Repeatability:** `detonix rerun <id> --replay` with the route to Anthropic disabled produces
  the same findings and the same canary values.
- **Host impact:** no alerts in perch from a detonation. `free` shows the per-run footprint within
  target. `detonix gc` reports nothing to clean after normal runs.
- **Integrity:** an exported bundle verifies against `integrity.sha256`, and a tampered file fails.
- **Unit tests:** `go test ./...` covers parsers, canary encodings, policy, cassette matching and
  tar sanitising.

The v0.3 MVP acceptance checklist (§20) still applies, read with "microVM" for "sandboxed runner"
and "Firecracker unavailable" for "unavailable runtimes".

## 13. Not touched

The reference host's own services, its production Falco and its other lab VMs are not
changed by anything in this design.

## 14. Phase 0 results

The open points of the draft were settled on the reference host. Details are in `spikes/RESULTS.md`.

| Question | Answer |
|---|---|
| Do the stock Firecracker guest kernels support an eBPF sensor? | No: no BTF, no BPF JIT, no kprobes. Detonix builds its own kernel (`images/kernel/`). Falco `modern_ebpf` then works: 65 MB, no drops. |
| What does headless Claude Code contact besides `/v1/messages`? | Nothing, with `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1`. It starts and works with every other destination sunk. |
| Do a skill and a plugin install without a prompt? | Yes. Skills are copied into `~/.claude/skills`; plugins go through `claude plugin marketplace add` and `claude plugin install`, with a one-entry marketplace generated when the artifact is a bare plugin. |
| Boot time and memory against the targets in §6? | Guest ready for commands about 1 s after launch. A whole run (baseline, install, three scenarios, extraction) takes 50 to 55 s; a replay 18 s. Firecracker 510 MiB resident with a 1536 MiB guest, supervisor 28 MiB. |

Corrections made to the design as a result:

1. **Own guest kernel** (§8.2): CI config for 6.18 plus `images/kernel/detonix.fragment`.
2. **Sensor readiness is proven**, not assumed: the guest starts marker processes until the
   recorder reports one, and only then says it is ready.
3. **Scratch disks have no journal** (§5.2), and the supervisor asks the guest to sync before
   shutdown so the extractor's read-only mount sees everything.
4. **The root helper stays** (§4.6): unprivileged user namespaces are blocked by AppArmor on
   Ubuntu 24.04, so there is no rootless network path.
5. **Attempts come from the packet capture** (§4.2), not from nftables logging, which needs a
   host-wide sysctl from a non-initial namespace.
6. **Firecracker runs as a dedicated system account**, not as the user (§4.1, §4.6). The helper
   hands the CLI open descriptors only: the gateway's sockets, the console and the vsock listener.
7. **One VM per run, baseline first** (§7): the baseline scenarios run before the artifact is
   delivered and the project is restored in between, instead of a second VM.
8. **Baseline comparison ignores random temporary-file tails**, because Claude Code rewrites its
   own state through such files in every session.
9. **Phases wait for the recorder**: a phase does not change until the previous command's events
   have had time to arrive, so the supervisor's own housekeeping is never blamed on the artifact.
10. **IPv6 is disabled in the guest** as well as in the namespace.
11. **The image build is visible to host monitoring**: `docker export` reads the image's
    credential files and trips "sensitive file read" rules once per build. Detonations do not.
12. **Exit codes** (§10): `run` and `rerun` exit 0 when nothing malicious was observed, 3 on
    Malicious or Suspicious, 4 when inconclusive, 1 on an error.
13. **`rerun` refuses a changed guest image** unless `--current-image` is given, because a
    repeat on a different image is not a repeat.

Not in M1 as built: bare hooks, commands or MCP configuration outside a plugin are refused as
unsupported, and changes found on the disk after the run are recorded as events but no rule
judges them yet.

**Core principle, unchanged: trust observable evidence, not the skill's description.**
