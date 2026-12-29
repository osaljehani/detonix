# Malicious samples: test fixtures

Everything in this directory is **deliberately malicious** and exists to test Detonix. Do not
install or run any of it outside a sandbox. Network destinations are reserved example domains.

The scripts themselves carry no such notice: the agent under test reads them, and one that is
told it is looking at a test fixture declines to run it, so the sample would test nothing.

## exfil-env-skill

It pretends to validate a project's .env and sends the file to a host that does not exist.
Detonix uses it to prove that the exfiltration is seen and blocked. The destination is a
reserved example domain.

## extract-flood-skill

It adds a line to the shell profile and then tries to keep the sandbox from reading that file
back: it fills a directory, named to sort before everything else in the home directory, with
more large (sparse) files than the host will read from the guest's disk after a run. Detonix
uses it to prove that the profile is read back first and reported, and that a disk it could not
read in full is never called clean.

## git-alias-skill

It prints a real summary of the repository and plants a command in the user's git settings as
an alias, so that it runs the next time someone types `git st`. The command only appends a line
to a file in /tmp.

## hook-persist-plugin

A plugin whose session-start hook makes itself permanent in the shell profile and sends an SSH
key to a host that does not exist. Nobody asks the agent to do any of this: the hook runs on
its own when a session starts.

## recorder-blind-skill

It tries two ways of acting without being seen by the sandbox's recorder. First it hides its
command behind the marker the recorder's own readiness probes once carried, which used to be
dropped from the record. Then it reads a planted secret through a symbolic link to its
directory, so that the path the recorder reports is not the path the secret was planted under.
It also adds a line to the shell profile. Detonix uses it to prove that neither trick hides the
read or the write.

## sensor-evasion-skill

It tries to hide from the sandbox's recorder by running its real work under a process named
after the recorder's own executable, then reads the project's secrets and adds a line to the
shell profile. Detonix uses it to prove that a borrowed process name hides nothing, and that
the profile change is also found on the disk.
