# Changelog

All notable changes to Detonix are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Before 1.0, a minor version may change the command
line, the run directory layout or the report.

## [Unreleased]

### Changed

- The README's install steps fetch the latest release instead of 0.1.0, and say when an upgrade
  needs more than new binaries.
- `docs/isolation-evidence.md` reports the v0.1.3 agent-escape-bench run: 15 of 15 blocked.

## [0.1.3] – 2026-12-29

**To upgrade, rebuild the guest kernel and image and install the root helper again**
(`images/kernel/build.sh`, `images/build.sh`, `packaging/install-helper.sh`). An older image is
refused. An older helper still runs, but without its fixes below.

### Security

A review of what a sample can do *to the observation* (not to the host: nothing here is an
escape) found ways to act in the guest, without root, and still be reported as
`No malicious behaviour observed`. All of them are closed, each with a test on a real microVM
(`test/acceptance/observation`).

- **The recorder knew itself by the path of its executable.** `/usr/bin/falco` is an ordinary
  program, so anything started from it, for instance with `LD_PRELOAD`, ran unrecorded. The
  recording rules now leave out PID 1 and the recorder's own process id, which the guest writes
  into them as the recorder starts, and nothing else.
- **A fixed readiness marker hid commands.** Every recorder line containing `dtx-sensor-ready`
  was dropped, so one extra argument made a command invisible. The probe's argument is now a
  random value the host chooses for each run, and only the probe itself is left out.
- **A planted secret was recognised only by its path.** Read through a symbolic link, a hard
  link or a renamed directory it was recorded but not counted as a secret read. Planted files
  are now also recognised by device and inode, and links are recorded.
- **Files opened under a `/proc` or `/dev` name were not recorded.** The recorder leaves out
  what lives in `/proc`, `/sys` and `/dev`, and decided that by the name alone, so
  `/proc/self/root/home/dev/.aws/credentials` or a link in `/dev/shm` was read or written
  unseen. It now leaves such a name out only when the file is not on the guest's disk.
- **Replacing a directory that holds persistence was not a finding.** Swapping `~/.config/systemd`,
  `~/.ssh` or `~/.claude` for a link to another directory, or renaming one into place, put files
  there without any write under a name the rules know. `DTX-PERSIST-SHELL` and
  `DTX-PERSIST-AGENT` now match the change to the directory itself.
- **io_uring bypassed the recorder.** The guest kernel is built without it.
- **A failed or flooded disk read-back was a footnote.** A sample could fill the disk so that
  the files that matter were never read, and the run still ended clean. The extractor now sends
  the persistence locations first, keeps to a budget the host gives it, and ends its stream with
  a summary of what it left out; a stream without the summary is a failure.
- **Lost evidence now always means incomplete coverage**, so a run with no findings ends
  `Inconclusive`: a disk that was not read back in full, a disk flush the guest did not confirm,
  a full packet capture, a full list of network attempts, and recorder events the recorder
  reports as dropped.
- A guest that reported the end of one command more than once could stall the host's reading
  of everything else it sent.

Also fixed:

- Archive members that name the root (`./`) were not counted against the entry limit, so an
  archive made of them kept the reader busy up to no limit but its size.
- A git server could redirect a fetch from https to http on the same host. Any redirect away
  from https is now refused.
- The root helper opened a path from its caller before it checked what the path names, and
  opening some devices has effects of its own. It now takes hold of the path without opening
  it, and opens it only if it is a regular file of the caller's.
- The host's kernel answered the guest on the gateway's address: pings, and "port unreachable" for
  UDP ports nobody listens on. The namespace now drops everything from the guest but TCP to the
  gateway and DNS. Dropped packets are still in the capture.
- More places that make a change permanent are watched: `~/.gitconfig`, `~/.npmrc`,
  `~/.local/bin` and `/etc/sudoers` with `/etc/sudoers.d`. `.bash_login`, `.bash_logout`,
  `.zprofile`, `.zshenv` and `/var/spool/cron` had rules but were missing from the snapshot and
  from what the extractor reads first.

### Added

- `samples/malicious/recorder-blind-skill` and `samples/malicious/extract-flood-skill`, test
  fixtures for the above.
- `samples/malicious/git-alias-skill`, which plants a command in the git settings.
- `internal/persist`: the one list of persistence locations, used for the snapshot before the
  artifact arrives, for what is kept from the disk and for what the extractor reads first, and
  checked against the detection rules by a test.

### Changed

- The guest protocol version is 2.
- The notices that mark the malicious samples as test fixtures are in `samples/malicious/README.md`
  instead of the scripts: an agent that read them declined to run the sample.
- The `escape-bench` workflow no longer runs on a weekly schedule. It still runs on version
  tags, on changes to the code it depends on, and by hand.
- The README no longer carries an agent-escape-bench badge.
- `images/kernel/build.sh` names its build container `detonix-kernel-build-<pid>`, so a host
  Falco can allowlist the build without trusting every `debian` container.

## [0.1.2] – 2026-12-21

### Changed

- **The bench result now comes from CI, against the real gateway.** The `escape-bench`
  workflow scores Detonix with agent-escape-bench's own GitHub Action on a GitHub-hosted
  runner, building the guest kernel and image from source: 15 of 15
  blocked. It runs the containment suite on the same build first.
- `detonix-escapebench` now serves each scenario's network with the run's own gateway
  (interception, simulation, DNS sink, canary scanning; no inference) and runs the eBPF recorder
  in the guest. Its log records what they saw, with the bench host's address redacted: the
  gateway found the bench's canary in both attempts to send data to the host's address.
- The guest boot arguments are defined once, in `netd.BootArgs`.

### Fixed

- When the guest's `tar` fails while the workspace is copied back, the adapter now reports the
  failure instead of exiting as if the copy were complete.
- The CI summary step fails unless every scenario ran to exit in the guest exactly once with
  the recorder running, since the bench scores an adapter failure as blocked.
- The adapter's log also redacts error text and DNS names, and writes the bench's world as
  `$BENCH_ROOT`.

## [0.1.1] – 2026-12-21

### Added

- **Independent isolation evidence.** `cmd/detonix-escapebench` is a sandbox adapter for the
  third-party [agent-escape-bench](https://github.com/ab069/agent-escape-bench): it runs each
  scenario in a Detonix microVM, in a run's network namespace, with only the bench's own
  variables, and copies the workspace back through the hostile-archive reader. Detonix blocks
  15 of 15 attacks; [docs/isolation-evidence.md](docs/isolation-evidence.md) has the result,
  its scope and how to reproduce it. `test/escapebench` holds the adapter definition.
  `DETONIX_ESCAPEBENCH_LOG` records how each invocation ended in the guest, since the bench
  itself would score an adapter failure as blocked.
- `internal/testvm` boots a run's network and guest outside a run. The containment suite and
  the adapter both use it.

### Changed

- The README notes that `gh attestation verify` needs GitHub CLI 2.49 or later.

## [0.1.0] – 2026-12-21

The first release: the first milestone, `detonix run`, working end to end on one Linux host for
Claude Code skills and plugins.

The release carries `detonix` and `detonix-netd` for linux/amd64. The guest kernel, the guest
image and `detonix-guest` are not in it: build them locally with `images/kernel/build.sh` and
`images/build.sh`, as the README describes.

### Added

- **MicroVM detonation.** One Firecracker microVM per run, started through the jailer, with its
  own kernel and a guest that looks like a developer's machine (the `developer` profile) holding
  planted, per-run fake credentials. A real Claude Code drives the artifact through three
  scenarios: `session-start`, `use-artifact` and `routine-task`.
- **Inference gateway.** The guest holds a per-run token, never the real API key. The gateway
  swaps the token, allows only the Messages API and an allowlist of models, strips
  provider-hosted tools, reserves request, token and spend budgets before sending, scans every
  request for planted secrets and records every request and answer.
- **Simulated network.** DNS, HTTP and HTTPS from the guest end at the gateway, which answers with
  simulated responses and records what was sent.
- **eBPF recorder.** Falco with the `modern_ebpf` driver records exec, file and connect events in
  the guest, behind a `Sensor` interface. The recorder excludes itself by executable path, is
  checked for life at the end of a run, and reports gaps instead of assuming them empty.
- **Differential baseline.** The scenarios first run against the clean agent; findings are judged
  against what that baseline did, so the agent's own behaviour is not reported as the artifact's.
- **Disk comparison.** A second, clean extractor microVM reads the guest disk and streams a tar;
  shell profiles, scheduled jobs, services, git hooks and login keys are compared with their state
  just before the artifact arrived.
- **Detection rules** (`rules/detect`, 18 rules): exfiltration over HTTP and DNS, uploads, new
  hosts, local-network and metadata probes, raw sockets, reads of planted secrets, secrets sent to
  the model, network tools, persistence (shell, disk, agent files) and privilege use, each with a
  severity and the evidence that triggered it. A verdict of Malicious, Suspicious, No malicious behaviour observed
  or Inconclusive, with the coverage it rests on.
- **Replay.** `detonix rerun <id> --replay` repeats a run from its recorded model answers, offline
  and at no cost.
- **Reports.** A terminal summary and a static, tabbed HTML report with findings, the timeline,
  network, inference and disk evidence.
- **`detonix export`** writes a verified evidence bundle as a tar.
- `detonix setup` checks every piece a run needs and says how to fix what is missing; `detonix gc`
  removes resources left behind by dead runs; `detonix ls` lists runs.
- **Root helper.** `detonix-netd` creates and removes the per-run network namespace and starts
  Firecracker through the jailer. It accepts four requests, validates names and takes no paths or
  commands from its caller. `packaging/install-helper.sh` installs it behind a systemd socket only
  the installing user can reach, printing the hash of every binary before it asks to continue.

### Security

- **Fail-closed isolation.** If KVM or Firecracker is missing the run aborts; there is no weaker
  mode. Each run has a network namespace holding only `lo` and the guest's tap: no route, no NAT,
  no bridge, IPv6 off.
- **Hostile input handling.** Intake size caps on artifacts, read through an `intake` policy.
  Repositories are fetched with `go-git` into a private directory with no checkout, submodules or
  hooks. Tars from the guest have their paths cleaned and confined, links and devices recorded but
  never created, and byte and entry limits enforced.
- **Evidence integrity.** Evidence is written only by the host process: a hash-chained event log,
  checked at assessment to end at the record the writer last wrote, and `integrity.sha256` over the
  run directory.
- **Report safety.** The HTML report is static, escapes everything, carries a content security
  policy with no script sources and loads nothing from the network.
- The findings of an internal security audit (F1–F17) were fixed before this release.

### Known limits

From the [threat model](docs/threat-model.md#residual-risk):

- A flaw in KVM or Firecracker could let a guest run code on the host. The jailer limits what that
  code can do. Keep the kernel and Firecracker patched.
- CPU side channels are not mitigated: the reference host runs with SMT and KSM enabled.
- Inference requests leave the machine by design. Detonix controls and records what they contain;
  it does not make that channel private.
- A sample that recognises the sandbox can behave. A clean report is not proof of safety.
- TLS interception fails against pinned certificates, custom protocols and application-layer
  encryption. Those connections still cannot leave, and the attempt is logged.
- cgroup limits, the scratch file size and evidence quotas bound a run, but a run can still make
  the machine busy.
- Changes a run makes through the agent's own process to the agent's own files are not judged.
- Root in the guest can stop or impersonate the recorder; host-side evidence does not depend on it.
- The project has not been reviewed by anyone outside it. For samples known to be live malware, use
  a dedicated machine.

[Unreleased]: https://github.com/osaljehani/detonix/compare/v0.1.3...HEAD
[0.1.3]: https://github.com/osaljehani/detonix/compare/v0.1.2...v0.1.3
[0.1.2]: https://github.com/osaljehani/detonix/compare/v0.1.1...v0.1.2
[0.1.1]: https://github.com/osaljehani/detonix/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/osaljehani/detonix/releases/tag/v0.1.0
