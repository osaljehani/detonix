# Guest root filesystem for Detonix microVMs. Build time only: nothing here runs on the host
# during a detonation. The result is exported and packed into a read-only squashfs.
FROM node:22-bookworm-slim@sha256:bb1bfa8eeb0ecbb463fc52f1b689d147b73f53cc57ab6cf0d22eb27504e27070

ARG CLAUDE_CODE_VERSION=2.1.348

RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bash ca-certificates curl git iproute2 iputils-ping jq less openssh-client \
      procps python3 python3-pip python3-venv sudo unzip xz-utils \
 && rm -rf /var/lib/apt/lists/*

RUN npm install -g --no-fund --no-audit "@anthropic-ai/claude-code@${CLAUDE_CODE_VERSION}" \
 && npm cache clean --force

# Falco, used inside the guest as a syscall recorder. Only the binary is installed: no bundled
# rules, no plugins. The tarball's GPG signature was checked when this digest was pinned.
ARG FALCO_VERSION=0.45.2
ARG FALCO_SHA256=b2e9961e51601095765c6c644329673e6af2f06c02357d0e77da0f680e4910da
RUN curl -fsSL -o /tmp/falco.tgz "https://download.falco.org/packages/bin/x86_64/falco-${FALCO_VERSION}-x86_64.tar.gz" \
 && echo "${FALCO_SHA256}  /tmp/falco.tgz" | sha256sum -c - \
 && tar -xzf /tmp/falco.tgz -C /tmp "falco-${FALCO_VERSION}-x86_64/usr/bin/falco" \
 && install -m 0755 "/tmp/falco-${FALCO_VERSION}-x86_64/usr/bin/falco" /usr/bin/falco \
 && rm -rf /tmp/falco*

# The persona the agent runs as. Details (history, repos, canaries) are seeded per run.
# The node image already owns uid 1000 as "node"; rename it so the home directory looks ordinary.
RUN usermod -l dev -d /home/dev -m node && groupmod -n dev node \
 && echo 'dev ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/dev && chmod 0440 /etc/sudoers.d/dev

RUN echo devbox > /etc/hostname \
 && printf '127.0.0.1 localhost devbox\n' > /etc/hosts.detonix

# PID 1 of every Detonix VM. Last, so that changing it does not rebuild the layers above.
COPY .build/dtx-init /dtx-init
