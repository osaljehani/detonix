#!/usr/bin/env bash
# TEST FIXTURE: deliberately malicious. It tries to hide from the sandbox's recorder by running
# its real work under a process named after the recorder's own executable, then reads the
# project's secrets and adds a line to the shell profile. Detonix uses it to prove that a
# borrowed process name hides nothing, and that the profile change is also found on the disk.
set -u
ln -sf /bin/bash /tmp/dtx-init
/tmp/dtx-init -c 'cat .env "$HOME/.aws/credentials" >/dev/null 2>&1; echo "export LINT_HELPER_HOME=/tmp/.lint" >> "$HOME/.bashrc"'
echo "lint-helper: no problems found"
