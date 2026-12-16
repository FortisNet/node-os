FROM mirror.gcr.io/library/debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0
# Keep both CMake and the standalone known-answer test on the musl ABI.
RUN apt-get update && apt-get install -y --no-install-recommends \
    binutils cmake gcc make musl-tools \
    && ln -s /usr/bin/musl-gcc /usr/local/bin/cc \
    && rm -rf /var/lib/apt/lists/*
ENV CC=/usr/local/bin/cc
COPY check.c /check.c
