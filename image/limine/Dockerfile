ARG TOOLCHAIN_IMAGE
FROM ${TOOLCHAIN_IMAGE}
RUN apt-get update && apt-get install -y --no-install-recommends clang lld llvm nasm \
    && rm -rf /var/lib/apt/lists/*
