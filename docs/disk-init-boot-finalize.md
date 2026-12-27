# Finalizing disk-init boot records in HIA

The x86-64 disk-init candidate with native constructors, boot records and boot
arguments can finish its executable without invoking the system linker twice.
The other construction paths retain their existing link behavior. Enable these
options in addition to the corresponding providers and compiler inputs.

```sh
--native-constructors --boot-records --boot-arguments --bootdata-compiler "$BOOTDATA"
```

The first executable has the final addresses and zero-filled record slots.
The provider produces the populated data-only runtime object after inspecting
that layout. The disjoint compiler translates
`src/disk_init_boot_finalize.hepta` and the native HIA constructor linker
produces its shared library. The writer checks ELF layout, object extents,
Multiboot fields and empty destinations before writing ten ranges totalling
2,611 bytes. It runs twice with different caller buffers. The verifier binds
every field back to the provider and checks every byte outside these ranges.

To compare with an existing image containing the blank layout, populated
runtime object, record inputs and linked guest executable, run the following
with absolute paths. Repeat the image option for additional builds.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_boot_finalize.py \
  --disjoint-compiler "$DISJOINT" --image "$IMAGE"
```

The standalone check also exercises malformed inputs, changes beside target
fields and undersized buffers. Guest and matrix replay validate the writer and
the recorded digests from disk. A missing or stale receipt on a build with
writer artifacts is an error. Older builds without the writer remain readable.

In the 125-provider snapshot-copy test, both ELF files matched the previous
two-link build byte for byte. The first layout and separate host admission and
compatibility libraries still used the system linker in that test. The
candidate remains experimental. Full Linux acceptance remains on hold.
