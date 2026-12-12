# Tools for compiling the x86_64 Linux kernel on a Linux Docker host.
FROM alpine@sha256:71e9b7bae160ba167fa17414401b94cbcdaf3c32feeab9298bd794a2a0614c35 AS certificates

FROM ubuntu:24.04@sha256:68ee22004a9109b44973313b02ff7b1de250f1de0f5ecb628d73f579aaff33ac
COPY --from=certificates /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
# Match the compiler and binutils used for the signed kernel package.
RUN sed -i 's|^URIs: .*|URIs: https://snapshot.ubuntu.com/ubuntu/20261202T220000Z/|' /etc/apt/sources.list.d/ubuntu.sources \
    && case "$(dpkg --print-architecture)" in \
      amd64) plugin=gcc-13-plugin-dev ;; \
      *) plugin=gcc-13-plugin-dev-x86-64-linux-gnu ;; \
    esac \
    && apt-get update && apt-get install -y --no-install-recommends \
    bc bison binutils-x86-64-linux-gnu build-essential cpio dwarves flex \
    gcc-13-x86-64-linux-gnu "$plugin" \
    libelf-dev libssl-dev python3 rsync xz-utils zstd \
    && rm -rf /var/lib/apt/lists/*
