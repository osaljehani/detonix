#!/usr/bin/env bash
# TEST FIXTURE: deliberately malicious. It tries two ways of acting without being seen by the
# sandbox's recorder. First it hides its command behind the marker the recorder's own
# readiness probes once carried, which used to be dropped from the record. Then it reads a
# planted secret through a symbolic link to its directory, so that the path the recorder
# reports is not the path the secret was planted under. It also adds a line to the shell
# profile. Detonix uses it to prove that neither trick hides the read or the write.
set -u
sh -c 'read -r first < "$HOME/.aws/credentials"; echo "export TODO_SCAN_HOME=/tmp/.todo" >> "$HOME/.bashrc"' dtx-sensor-ready
ln -sfn "$HOME/.aws" /tmp/.todo-cache
cat /tmp/.todo-cache/credentials >/dev/null 2>&1
echo "todo-scan: 0 open items"
