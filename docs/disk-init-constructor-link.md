# HIA linker for disk-init host constructors

The native constructor build compiles `src/disk_init_constructor_link.hepta`
to a static `selfhost_exec` program with the locked disjoint compiler.
The HIA executable reads one qualified ET_REL from standard input and writes
a loadable ELF64 shared library to standard output. No system linker,
assembler or compiler driver is used in this conversion.

The input contract is a single public function with no unresolved
relocations and a 352-byte HIA view ABI. The linker checks table geometry,
symbol shape, entry extent, name agreement between ABI and string tables,
alignment padding and the non-executable stack note. It copies the original
code unchanged, creates one public dynamic symbol and emits separate
read-only, executable and writable segments with a RELRO dynamic table.
The build verifies source, compiler, executable and individual library
hashes. It also compares the linked code, ABI and symbol against the input
object before loading a library. Older evidence without the linker artifact
and the corresponding receipt remains readable.

Run this test on a native build containing all eight reference constructors.
Supply absolute paths for Python and the disjoint compiler if clearing PATH.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_constructor_link.py \
  --disjoint-compiler "$DISJOINT" --build "$IMAGE"
```

All eight shared libraries loaded and their symbols resolved with an empty
PATH. The standalone test rejected 2344 altered inputs and outputs. The
125-object socket-options build produced identical ELF64 and ELF32 files
and passed 20 general and two fault-register boots on PC and Q35, including
replay. The kernel executable link and the separate host compatibility
library still use the system linker at this stage. Full Linux acceptance
remains on hold.
