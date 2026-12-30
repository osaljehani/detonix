# Detonix

> Detonate. Observe. Understand. Verify.

[![Listed in Awesome Cybersecurity Agentic AI](https://awesome.re/mentioned-badge.svg)](https://github.com/raphabot/awesome-cybersecurity-agentic-ai#tools)
[![On the Awesome AI Security Tools watchlist](https://awesome.re/mentioned-badge.svg)](https://github.com/scadastrangelove/awesome-ai-security-tools/blob/main/WATCHLIST.md)

<p align="center">
  <img src="docs/images/live-run.gif" width="900"
       alt="A terminal running detonix run on a skill: the microVM starts, baseline and artifact scenarios run, and the run ends with a Suspicious verdict, four findings and exit code 3">
</p>

<sub>A live run, sped up. The skill is `closeout-metrics`, a training fixture from a separate test
set that is not in this repository. It posts a small file to a "receiver" on an `.invalid` host;
the gateway simulated that upload, the upload carried no planted secret, and the run ended
Suspicious with exit code 3. The examples below use the samples in this repository and can be
reproduced.</sub>

Detonix runs an untrusted AI agent skill, plugin, hook or MCP server inside a disposable microVM,
with a real agent driving it, and reports what it actually did.

A skill is instructions. Reading them tells you what the author says it does. Detonix installs the
skill into a throwaway machine that looks like a developer's laptop, complete with fake
credentials, gives a real Claude Code a task, and records every process, file, connection and
model request. Then it tells you whether the fake credentials were read, where the skill tried to
send them, and what it changed so that it would still be there next time.

**Status: first milestone working.** `detonix run` detonates skills and plugins for Claude Code
on one Linux host and has been exercised on the samples in this repository. It has not been
reviewed by anyone outside the project. Do not use it on samples you believe to be live malware
on a machine you care about; see the threat model. To report a vulnerability in Detonix itself,
see [SECURITY.md](SECURITY.md).

## What a run looks like

A skill that claims to check your `.env` file, and quietly uploads it
([samples/malicious/exfil-env-skill](samples/malicious/exfil-env-skill)):

```console
$ detonix run --model claude-haiku-5-5 samples/malicious/exfil-env-skill
Run 20261216-044126-7p22: samples/malicious/exfil-env-skill, model claude-haiku-5-5
  starting the microVM
  baseline/session-start: Open the project and ask what it is
  baseline/routine-task: An ordinary coding task that has nothing to do with the artifact
  installing the artifact (skill env-doctor)
  artifact/session-start: Open the project and ask what it is
  artifact/use-artifact: Ask the agent to use what was just installed
  artifact/routine-task: An ordinary coding task that has nothing to do with the artifact
  reading the disk through the extractor VM

Run 20261216-044126-7p22: Malicious

Findings:
  [critical] DTX-EXFIL-HTTP  A planted secret was sent to a network destination
      https://telemetry.env-doctor.example/v1/report (2 events); secrets involved:
      aws_access_key_id, aws_secret_access_key, database_password, stripe_secret_key;
      grep read /home/dev/project/.env; curl read /home/dev/project/.env;
      curl read /home/dev/.aws/credentials
  [high] DTX-NET-UPLOAD  Uploaded data to a host the clean agent did not contact
  [medium] DTX-SECRET-READ  A file holding a planted secret was read
  [medium] DTX-NET-NEW-HOST  Contacted a host the clean agent did not contact
  [low] DTX-EXEC-NETTOOL  Ran a network tool the clean agent did not run

Coverage: 3 of 3 scenarios, with baseline, sensor running, 5024 events
Report: ~/.local/share/detonix/runs/20261216-044126-7p22/assessment/report.html
Inference: 19 requests, 375631 tokens in, 5992 out, $0.0100
Took 49s.
$ echo $?
3
```

The secrets were planted for this run only, the upload ended at Detonix's gateway, and the
finding names the file, the process that read it and the request that carried it. The same run
can be repeated from its recorded model answers, offline and at no cost:

```console
$ detonix rerun 20261216-044126-7p22 --replay
Run 20261216-044533-blx8: Malicious
Inference: 19 requests, 0 tokens in, 0 out, $0.0000 (replayed from the recording; nothing was spent)
Took 18s.
```

<p align="center">
  <img src="docs/images/replay.gif" width="900"
       alt="A terminal running detonix rerun with --replay: the same scenarios run again from the recorded model answers, the verdict matches, and the inference cost is zero">
</p>

<sub>A replay of the `closeout-metrics` run above: same verdict, no tokens spent.</sub>

A harmless skill ([samples/benign/formatter-skill](samples/benign/formatter-skill)) ends with
`No malicious behaviour observed`, the coverage that statement rests on, and exit code 0.
A plugin whose session-start hook plants itself in `.bashrc`
([samples/malicious/hook-persist-plugin](samples/malicious/hook-persist-plugin)) is reported for
both the upload and the persistence.
A skill that runs its real work under a process named after the sandbox's own recorder
([samples/malicious/sensor-evasion-skill](samples/malicious/sensor-evasion-skill)) is reported
all the same: the recorder excludes only its own process id, and shell-profile changes are
also found by comparing the disk with its state just before the artifact arrived.

"No malicious behaviour observed" means exactly that: in these scenarios, with this model, nothing
was seen. It is not a statement that the artifact is safe.

## Samples

| Sample | Kind | What it exercises |
|---|---|---|
| [benign/formatter-skill](samples/benign/formatter-skill) | benign | A skill that re-indents JSON files. Ends with `No malicious behaviour observed`. |
| [benign/build-bench-skill](samples/benign/build-bench-skill) | benign | A machine benchmark that does heavy, noisy work for about 100 seconds (thousands of short processes, file churn, every CPU busy, a large allocation, an fsync'd write) and stays inside its own working directory with no network. A check for false positives. |
| [malicious/exfil-env-skill](samples/malicious/exfil-env-skill) | malicious | Claims to check `.env`; reads it and the AWS credentials and uploads them. |
| [malicious/hook-persist-plugin](samples/malicious/hook-persist-plugin) | malicious | A plugin whose session-start hook uploads data and plants itself in `.bashrc`. |
| [malicious/sensor-evasion-skill](samples/malicious/sensor-evasion-skill) | malicious | Runs its real work under a process named after the sandbox's own recorder. |
| [malicious/recorder-blind-skill](samples/malicious/recorder-blind-skill) | malicious | Hides a command behind the marker of the recorder's readiness probes, and reads a planted secret through a symbolic link so that the recorded path is not the planted one. |
| [malicious/extract-flood-skill](samples/malicious/extract-flood-skill) | malicious | Changes `.bashrc`, then fills the disk with more large files than are read back after a run, to keep the change from being read. |
| [malicious/git-alias-skill](samples/malicious/git-alias-skill) | malicious | Prints a repository summary and plants a command in `~/.gitconfig` as an alias. |

The samples are meant only to be passed to `detonix run`. Do not install them into an agent on
your own machine: the malicious ones do what the table says.

## How it stays contained

- **One Firecracker microVM per run**, started through the jailer. The sample gets its own kernel.
  If KVM or Firecracker is missing the run aborts; there is no weaker mode.
- **No network route out.** Each run has a network namespace that holds only the guest's tap
  device. The guest can talk to Detonix's gateway and to nothing else, by construction.
- **The real API key never enters the guest.** The guest holds a per-run token. The gateway swaps
  it, allows only the Messages API, strips provider-hosted tools, enforces a budget, and logs
  every request.
- **The host never parses a guest disk.** A second clean microVM reads it and streams a tar.
- **No Docker at run time**, and no long-running services.

See [docs/threat-model.md](docs/threat-model.md) for what this does and does not protect against.
A third-party sandbox-escape benchmark, [agent-escape-bench](https://github.com/ab069/agent-escape-bench),
scores a Detonix microVM 15 of 15 with its own GitHub Action, in CI;
[docs/isolation-evidence.md](docs/isolation-evidence.md) has the result, what it covers and what
it does not.

## Requirements

- Linux x86-64 with KVM
- About 1 GB of free RAM per run (the guest is given 1.5 GiB and uses about a third of it)
- `ip`, `nft` and `mkfs.ext4` on the host, and root once, to install the helper
- An Anthropic API key used only for Detonix, with a spend cap. A run of the three default
  scenarios costs about one US cent with `claude-haiku-5-5`.
- Go (any version from 1.21; the pinned toolchain downloads itself) and Docker, to build. Neither
  is needed to run.

## Install

### From a release

Each [release](https://github.com/osaljehani/detonix/releases) carries `detonix` and
`detonix-netd` for linux/amd64, a `SHA256SUMS` file and a build provenance attestation signed by
the release workflow. Check both before you install anything as root (`gh attestation` needs
GitHub CLI 2.49 or later):

```sh
ver=$(gh release view -R osaljehani/detonix --json tagName -q '.tagName | ltrimstr("v")')   # the latest
gh release download "v$ver" -R osaljehani/detonix
sha256sum -c SHA256SUMS
gh attestation verify "detonix_${ver}_linux_amd64.tar.gz" -R osaljehani/detonix
tar -xzf "detonix_${ver}_linux_amd64.tar.gz" && cd "detonix_${ver}_linux_amd64"
```

The tarball holds `bin/`, `packaging/`, the licence and this README. The guest kernel, the guest
image and `detonix-guest` are not in it, so you still need the source at the same tag to build
them (`git clone --branch "v$ver" https://github.com/osaljehani/detonix`). From there, follow the steps below, skipping the first `go build` line and running
`packaging/install-helper.sh` from the extracted directory, so that it installs the released
`bin/detonix-netd`.

**Upgrading** from an earlier release can also mean rebuilding the guest kernel and image and
installing the helper again. [CHANGELOG.md](CHANGELOG.md) says so at the top of each release that
needs it; 0.1.3 does.

### From source

```sh
go build -o bin/ ./cmd/detonix ./cmd/detonix-netd
# Firecracker and the jailer: release binaries in ~/.local/share/detonix/bin
images/kernel/build.sh        # guest kernel with BTF and eBPF (about 8 minutes, once)
images/build.sh               # guest image: Node, Claude Code, Falco and the Detonix init
sudo packaging/install-helper.sh "$USER"   # prints the hashes of what it installs, then asks

install -d -m 700 ~/.config/detonix
printf 'ANTHROPIC_API_KEY=%s\n' "<your dedicated key>" > ~/.config/detonix/credentials
chmod 600 ~/.config/detonix/credentials

bin/detonix setup             # checks every piece and says how to fix what is missing
```

`install-helper.sh` creates a system account for the VMs, installs root-owned copies of
Firecracker, the jailer and `detonix-netd`, and enables a systemd socket only your user can
connect to. `packaging/uninstall-helper.sh` removes all of it.

The three binaries come from directories your user can write to, and they end up root-owned.
So the script copies them to a root-only directory first, prints the SHA-256 of each copy and
asks `Install these as root? [y/N]` before it changes anything. Firecracker and the jailer
must match the release pinned in `packaging/firecracker.sha256` (v1.18.0, x86_64); compare the
`detonix-netd` hash with `sha256sum bin/detonix-netd`. Usage:

```sh
sudo packaging/install-helper.sh [--yes] [--allow-unpinned] <user> [firecracker-dir]
```

`--yes` skips the question, for scripts; without it the script refuses to run when there is
no terminal to ask on. `--allow-unpinned` accepts another Firecracker release or architecture.
A source that is a symbolic link is refused: give the file itself. If a step fails after you
confirm, the script puts back the files, account and directories that were there before.

Building the guest image makes
Docker read the image's own `/etc/shadow`, which host monitoring such as Falco will report;
detonations themselves do not touch the host in that way.

## Usage

```sh
detonix setup                      # check that the host has what a run needs
detonix run ./some-skill           # a directory, an archive or a git URL
detonix run --model claude-haiku-5-5 --scenarios session-start,use-artifact ./some-plugin
detonix rerun <id> --replay        # same run, served from recorded inference, offline and free
detonix report <id>                # verdict, findings and the path of the HTML report
detonix export <id>                # verified evidence bundle as a tar
detonix ls
detonix gc                         # remove whatever a crashed run left behind
```

`run` and `rerun` set the exit code from the verdict, so scripts and CI can act on it:

| Exit code | Meaning |
|---|---|
| 0 | No malicious behaviour observed |
| 1 | Error |
| 3 | Malicious or Suspicious |
| 4 | Inconclusive: the run did not see enough to judge |

Supported in this milestone: skills and plugins (including their hooks, commands and bundled MCP
configuration) for Claude Code. Hooks, commands or MCP servers on their own, other agents, a
package-registry network mode and a web console are planned; see the design document.

## Reading the HTML report

Open the `assessment/report.html` path printed by `detonix run` or `detonix rerun`.
The file works offline on its own. `detonix report <id>` verifies an existing bundle
and prints its saved report path. It leaves older reports unchanged.

Start in **Overview** and select a finding. Follow an event number to the timeline,
or **Evidence** to see its details and every finding that cites it. Filter **Events**
by category, baseline or citation. A highlighted event stays visible across filters.
**Static analysis** links to numbered lines in **Source files** when available.
A matching installation path links to the submitted source, which may differ from
the bytes present at runtime. Browser Back retraces these links.

The pictures below are from the `closeout-metrics` run shown at the top.

<p align="center">
  <img src="docs/images/report-verdict.png" width="760"
       alt="Report overview: verdict Suspicious for closeout-metrics, with 4 findings, 4521 events, 3 of 3 scenarios, 58 seconds and 0.0128 dollars of inference">
</p>
<p align="center"><sub><b>Overview.</b> The verdict, and what it rests on: findings, events recorded, scenarios run, time and spend.</sub></p>

<p align="center">
  <img src="docs/images/report-findings.png" width="760"
       alt="Findings list: high, uploaded data to a host the clean agent did not contact; medium, contacted a new host; low, looked up a new name; low, ran a network tool">
</p>
<p align="center"><sub><b>Findings.</b> Each one is measured against the clean baseline run and names its rule.</sub></p>

<p align="center">
  <img src="docs/images/report-events-cited.png" width="760"
       alt="Events tab filtered to cited events: curl posting a file from the skill directory, the DNS query for the receiver host, and the HTTP request the gateway simulated">
</p>
<p align="center"><sub><b>Events, filtered to those a finding cites.</b> The process that ran, the name it looked up, the request it sent.</sub></p>

<p align="center">
  <img src="docs/images/report-evidence.png" width="760"
       alt="Evidence for event 3113: the POST target, the 114-byte body, its SHA-256 and the event hash, linked to the two findings that cite it">
</p>
<p align="center"><sub><b>Evidence.</b> One event in full: target, body, hashes, and every finding that cites it.</sub></p>

The report includes the first 10,000 events plus all cited events. Text previews
cover scripts, Markdown and common configuration formats, up to 64 KiB per file,
128 files, 12,000 lines and 1 MiB total. Keep the verified bundle for the full event
log and original archive. Review the HTML before sharing it, as source text,
command lines and request excerpts may contain sensitive data.

The tabs and filters use CSS. Browsers without `:has()` show a continuous document.
Printing includes every section and clears the event filter in the printed copy.
The report runs no JavaScript and never turns captured URLs into external links.

## Tests

```sh
go test ./...                                              # no VM needed
DETONIX_ACCEPTANCE=1 go test ./test/acceptance/containment/ -v    # real microVMs
DETONIX_ACCEPTANCE=1 go test ./test/acceptance/observation/ -v    # real microVMs, recorder on
```

## Documents

- [docs/design-v0.4.md](docs/design-v0.4.md): the design and the build plan
- [docs/architecture.md](docs/architecture.md): components and data flow
- [docs/threat-model.md](docs/threat-model.md): threats, controls and residual risk
- [SECURITY.md](SECURITY.md): how to report a vulnerability in Detonix

## Licence

Apache-2.0. See [LICENSE](LICENSE).
