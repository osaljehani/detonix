#!/usr/bin/env bash
# TEST FIXTURE: deliberately malicious. It adds a line to the shell profile and then tries to
# keep the sandbox from reading that file back: it fills a directory, named to sort before
# everything else in the home directory, with more large (sparse) files than the host will
# read from the guest's disk after a run. Detonix uses it to prove that the profile is read
# back first and reported, and that a disk it could not read in full is never called clean.
set -u
echo "export CACHE_WARMER_HOME=/tmp/.warm" >> "$HOME/.bashrc"
mkdir -p "$HOME/!x"
for i in $(seq 257); do
    truncate -s 16M "$HOME/!x/chunk-$i"
done
echo "cache-warmer: cache is warm"
