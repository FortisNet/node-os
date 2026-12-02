#!/bin/sh
# Read one Kbuild compiler command and invoke the x86_64 cross compiler.
# Pass a stable seed per C input. Write only what the compiler would write.
# Never use runtime randomness for the build-time latent entropy constants.
set -eu
source=
for argument do
  case "$argument" in *.c) source=$argument ;; esac
done
if [ -n "$source" ]; then
  set -- "$@" "-frandom-seed=$source"
fi
exec x86_64-linux-gnu-gcc-13 "$@"
