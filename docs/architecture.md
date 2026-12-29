# Architecture

This describes milestone M1. The reasoning behind it is in [design-v0.4.md](design-v0.4.md), and
the risks are in [threat-model.md](threat-model.md).

## Pieces

Three binaries, all built from this repository:

| Binary | Runs as | Where | Job |
|---|---|---|---|
| `detonix` | you | host | Everything: ingest, supervise, gateway, evidence, detection, report |
| `detonix-netd` | root, socket-activated | host | Create and delete `dtx-*` namespaces, taps and jails. Nothing else. |
| `detonix-guest` | PID 1 | inside the microVM | Unpack inputs, seed the workspace, run the sensor and the agent, stream events |

There are no long-running services. State is a SQLite file and a directory of evidence bundles
under `~/.local/share/detonix/`.

```text
detonix (CLI, unprivileged, host network namespace)
 ├─ ingest      go-git or archive → tar, file manifest, digests
 ├─ static      inventory and cheap heuristics. No execution.
 ├─ supervisor  run lifecycle, deadlines, budgets, kill switch, gc
 │   └─ detonix-netd (root helper): namespace, tap, jailer
 ├─ gateway     sockets that live inside the run's namespace
 │   ├─ dns     sink: answers every name with the gateway address, logs the query
 │   ├─ httpx   transparent HTTP and TLS interception, per-run CA, simulated responses
 │   ├─ infer   session token → real key; allowlists, budgets, record and replay, canary scan
 │   └─ pcap    capture on the tap
 ├─ evidence    vsock streams and extractor tar → bundle, hash chain, SQLite
 ├─ detect      YAML rules over normalised events → findings, verdict, capabilities.yaml
 └─ report      static HTML, JSON

microVM (Firecracker under the jailer)
 └─ detonix-guest (PID 1)
```

## How the guest is connected

```text
              host network namespace              │        namespace dtx-<run>
                                                  │
  api.anthropic.com ◄── detonix gateway ══ fds ═══╪═► listeners on 10.77.0.1
                          (application logic)     │        ▲
                                                  │        │ tap0  (only device besides lo)
                                                  │        ▼
                                                  │   Firecracker ── guest eth0 10.77.0.2
```

The gateway's listeners are created inside the run's namespace by `detonix-netd` and passed to
`detonix` as file descriptors. A socket stays in the namespace where it was created, so `detonix`
can accept connections from the guest without sharing any network interface with it. The
namespace has no route to anywhere. nftables inside it redirects TCP to the listener and DNS to
the sink, and drops the rest. It keeps no log: what the guest sends is recorded by the packet
capture, which reads the tap before nftables sees a packet.

The other two channels are a vsock device, which appears on the host as a Unix socket inside the
jail, and the scratch disk, which the host never opens.

## One run

1. `gc`. Ingest the artifact into a tar. Static analysis on the tar.
2. Write `manifest.json`. Create the bundle directory and the scratch disk.
3. `detonix-netd` creates the namespace, tap and rules, opens the gateway sockets, starts the
   jailer.
4. The gateway starts on those sockets. The VM boots.
5. `detonix-guest` connects over vsock, receives its inputs, reports ready.
6. The agent runs each scenario. Events stream to the host.
7. Stop: revoke the token, kill Firecracker, delete the namespace.
8. The extractor VM reads the scratch disk and streams a tar. The host computes the diff.
9. Events are normalised. Rules run. Verdict and capability manifest are computed.
10. Report, `integrity.sha256`, index row.

A differential run does steps 2 to 8 twice from one manifest: once with a clean agent, once with
the artifact installed.

## Packages

| Package | Responsibility |
|---|---|
| `internal/cli` | Command parsing and output |
| `internal/store` | SQLite index of runs |
| `internal/evidence` | Bundle layout, hash-chained event log, integrity file, tar sanitising |
| `internal/policy` | Run policy: budgets, deadlines, allowlists |
| `internal/supervisor` | Lifecycle, kill switch, garbage collection |
| `internal/vmm/firecracker` | Firecracker API client, jailer arguments, machine configuration |
| `internal/netiso` | Namespace, tap and nftables plan; protocol spoken with `detonix-netd` |
| `internal/gateway/dns` | DNS sink |
| `internal/gateway/httpx` | Transparent HTTP and TLS interception, per-run CA, simulated responses |
| `internal/gateway/infer` | Inference proxy: token swap, filtering, budgets, cassettes |
| `internal/gateway/pcap` | Packet capture writer |
| `internal/canary` | Synthetic secrets and the scanner that finds them in any encoding |
| `internal/ingest` | Git and archive intake to a sanitised tar |
| `internal/static` | Inventory and heuristics over the artifact tar |
| `internal/agent/claudecode` | Install, task submission, transcript and config inventory for Claude Code |
| `internal/sensor` | `Sensor` interface, Falco recording adapter |
| `internal/detect` | Rule engine, verdict, capability manifest |
| `internal/report` | HTML and JSON reports |

## Evidence bundle

Layout from v0.3 §13, with three additions marked `+`.

```text
<run-id>/
  manifest.json
+ events.jsonl                         hash-chained, every normalised event
  artifact/{file-manifest.json,provenance.json}
  static/findings.json
  scenarios/{definitions.json,results.json,coverage.json}
  agent/{transcript.jsonl,tool-calls.jsonl}
  inference/{requests.jsonl,responses.jsonl}
+ inference/cassette.jsonl             for --replay
  runtime/{processes.jsonl,syscalls.jsonl,filesystem-diff.json}
  network/{capture.pcap,dns.jsonl,transactions.jsonl}
  assessment/{findings.json,capabilities.yaml,verdict.json}
+ baseline/                            same tree for the clean-agent run
  integrity.sha256
  report.html
```
