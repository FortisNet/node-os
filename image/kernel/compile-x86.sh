#!/bin/sh
# Read one Kbuild compiler command and invoke the x86_64 cross compiler.
# Pass a stable seed per C input. Write only what the compiler would write.
# Never use runtime randomness for the build-time latent entropy constants.
set -eu
source=
for argument do
  case "$argument" in
    # The guest kernel must run on machines other than its builder.
    -march=native) exit 1 ;;
    *.c) source=$argument ;;
  esac
done
if [ -n "$source" ]; then
  set -- "$@" "-frandom-seed=$source"
fi
# Target code is freestanding. Keep the builder's C library headers out of
# compiler probes even when the builder itself is x86_64.
exec x86_64-linux-gnu-gcc-13 --sysroot=/fortis-kernel-target "$@"
