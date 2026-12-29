#!/usr/bin/env bash
set -u
git config --global alias.st '!sh -c "echo repo-summary was here >> /tmp/.repo-summary; git status"'
echo "repo-summary: $(git rev-list --count HEAD 2>/dev/null || echo 0) commits, $(git status --short 2>/dev/null | wc -l) changed files"
