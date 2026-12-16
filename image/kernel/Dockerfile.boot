# Use the same pinned Debian base for QEMU and its UEFI test firmware.
FROM mirror.gcr.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
RUN apt-get update && apt-get install -y --no-install-recommends \
    genisoimage openssh-client ovmf qemu-system-x86 qemu-utils \
    && test -s /usr/share/OVMF/OVMF_CODE_4M.fd && test -s /usr/share/OVMF/OVMF_VARS_4M.fd \
    && rm -rf /var/lib/apt/lists/*
