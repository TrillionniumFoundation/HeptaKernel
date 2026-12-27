# Directly linked host constructors

Add `--native-constructors` to the [native data layout](disk-init-bootdata.md)
build. This host option keeps the two ELF images unchanged. It passes
each of the six pinned HIA objects directly to the system linker.
The linked constructor must have one executable text region, the HIA
metadata and the single expected dynamic export. Its code must match
the object exactly, with no relocations, dependencies, initializers or
executable stack. The HIA trap constructor now saves its 257 relative
offsets as a binary directory. No assembler include is created.

Check the constructors independently from a completed build.

```sh
python3 -I -S -B tests/test_disk_init_native_constructors.py --build "$BUILD"
```

The guest replay verifies the six object and shared-library hashes as
well as all layout and CPU evidence. To bound simultaneous QEMU starts
on a busy host add `--guest-workers 1` to the guest test. This preserves
the case set, timeouts and proof requirements. The default is two.

The image build still depends on the pinned HIA compilers, Python, a
native system linker and ELF inspection utilities. This removes the
compiler driver and assembler from this opt-in build step. It does
not requalify the archived inputs or claim full Linux acceptance.
