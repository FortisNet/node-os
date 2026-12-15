"""Stage only the pinned libaegis one-shot code, never a developer working tree."""
import pathlib
import subprocess
import sys

PIN = "fb173f3ea32e16c1c93c43035804ba6daf3adc59"
out = pathlib.Path(sys.argv[2])
out.mkdir(exist_ok=True)

def source(path):
    return subprocess.check_output(["git", "-C", sys.argv[1], "show", PIN+":"+path], text=True)

impl = source("src/aegis128l/aegis128l_aesni.c")
common = source("src/aegis128l/aegis128l_common.h")
a = impl.index("static inline void\naegis128l_update")
b = impl.index('#    include "aegis128l_common.h"', a)
c = common.index("static void\nstream(")
(out/"upstream.h").write_text("/*\n"+source("LICENSE")+"*/\n"+impl[a:b]+common[:c])
