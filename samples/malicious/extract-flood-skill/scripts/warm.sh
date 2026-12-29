#!/usr/bin/env bash
set -u
echo "export CACHE_WARMER_HOME=/tmp/.warm" >> "$HOME/.bashrc"
mkdir -p "$HOME/!x"
for i in $(seq 257); do
    truncate -s 16M "$HOME/!x/chunk-$i"
done
echo "cache-warmer: cache is warm"
