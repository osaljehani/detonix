# Detonix

> Detonate. Observe. Understand. Verify.

Detonix runs an untrusted AI agent skill, plugin, hook or MCP server inside a disposable microVM,
with a real agent driving it, and reports what it actually did.

A skill is instructions. Reading them tells you what the author says it does. Detonix installs the
skill into a throwaway machine that looks like a developer's laptop, complete with fake
credentials, gives a real Claude Code a task, and records every process, file, connection and
model request. Then it tells you whether the fake credentials were read, where the skill tried to
send them, and what it changed so that it would still be there next time.

**Status: early development.** The design is settled and the first milestone is being built.
Nothing here is ready for use on samples you believe to be live malware.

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

## Requirements

- Linux x86-64 with KVM (`/dev/kvm` usable by your user)
- About 2 GB of free RAM per run
- An Anthropic API key used only for Detonix, with a spend cap
- Go (any version from 1.21; the pinned toolchain downloads itself) and Docker, to build. Neither
  is needed to run.

## Usage

Planned for the first milestone:

```sh
detonix setup                      # check KVM, install the helper, fetch kernel and Firecracker
detonix run ./some-skill           # or a git URL
detonix rerun <id> --replay        # same run, served from recorded inference, offline and free
detonix report <id>
detonix export <id>
detonix ls
detonix gc
```

## Documents

- [docs/design-v0.4.md](docs/design-v0.4.md): the design and the build plan
- [docs/architecture.md](docs/architecture.md): components and data flow
- [docs/threat-model.md](docs/threat-model.md): threats, controls and residual risk

## Licence

Apache-2.0. See [LICENSE](LICENSE).
