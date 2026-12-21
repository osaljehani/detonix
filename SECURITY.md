# Security policy

Detonix runs untrusted code on purpose, so a flaw in its containment matters more than most bugs.
Thank you for taking the time to report one.

## Supported versions

Detonix has not reached 1.0. Security fixes land on `main` and ship in the next release of the
latest minor version; older versions get no fixes.

| Version | Supported |
|---|---|
| 0.1.x | Yes |
| `main` | Yes |

## Reporting a vulnerability

Report it privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Please do not open a public issue, pull request or discussion for a
vulnerability.

<!-- Private vulnerability reporting must be turned on in the repository settings
     (Settings > Code security) when the repository is made public. -->

Include what you can of:

- the Detonix version (`detonix version`) or commit you tested,
- the host (distribution, kernel, Firecracker version),
- the artifact or steps that reproduce the problem, ideally a minimal sample,
- what you expected and what happened.

If a sample is itself dangerous, describe it first and wait for a reply before sending it.

## In scope

- Code in the guest reaching the host, another run, or any network destination other than the
  run's own gateway.
- The real API key, or any other host secret, becoming readable inside the guest.
- The host parsing data that came from the guest in a way the guest can exploit, including the
  guest disk, the event stream and anything the gateway records.
- The root helper (`detonix-netd` and the files `packaging/install-helper.sh` installs) doing
  more than it should for the user it serves, or for anyone else.
- Content captured from a run injecting script, markup or links into the HTML report.
- An artifact that does what a detection rule is meant to catch and is not reported for it.

## Out of scope

- Behaviour the scenarios never trigger. "No malicious behaviour observed" means nothing was
  seen in the scenarios that ran, with that model; it is not a claim that the artifact is safe.
  Ideas for scenarios or rules that would have caught something are welcome as ordinary issues.
- The samples under `samples/`. The malicious ones imitate attacks on purpose.
- Problems that need an attacker who already has root or your user account on the host.

[docs/threat-model.md](docs/threat-model.md) lists the threats Detonix is built against, the
controls for each and the risks it accepts.
