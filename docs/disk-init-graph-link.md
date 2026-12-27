# Native linking of disk-init provider libraries

The HIA provider linker targets the x86-64 disk-init admission groups and
the complete compatibility library. It shares the disk-init executable
linker's object directory, section processing, text alignment, relocation
iteration, ABI grouping and byte access helpers. The shared code supplies 20 functions. Twelve additional HIA functions
handle the provider-specific layout. The provider-specific
source lives in `src/disk_init_graph_link.inc.hepta`. The host driver
assembles the named HIA functions in a fixed order and checks the expanded
program before compiling it twice.

The linker exports all defined provider functions through the dynamic
symbol table. The compatibility builder may insert late providers in a different order.
The linker checks their exact digest set and uses the kernel's recorded
ordering for placement. It resolves calls inside the sealed object set, groups ABI
payloads and emits a read-only hash and symbol segment, an executable text
segment and a dynamic table. The generated library uses direct bindings.
It needs no lazy call trampolines and offers no symbol interposition
between providers. This scope covers the isolated host compatibility
harness.

## Functional reproduction

With absolute paths, use an existing kernel-link compatibility build.

```sh
PATH="" "$PYTHON" -ISB tests/test_disk_init_graph_link.py \
  --image "$BUILD/image" --disjoint-compiler "$DISJOINT"
```

The test replays ordered objects from the HIA admission bundles. It checks
all group text bytes and exported function positions against the existing
linked group, loads each library, resolves every export and compares the
complete loaded code. For the combined host library the reference is the
provider region in the actual guest executable. This accounts for direct
call displacements using the same physical provider order as the kernel.
A build that already uses the HIA provider linker must also reproduce every
shared library file byte for byte.

The 125-provider snapshot-copy comparison loaded 155 exports. Its 216
provider relocations yielded 2,580,843 text bytes identical to the guest
provider region. The nine group libraries covered 77 object uses and 78
relocations, including the group with no calls.

## Build scope

The opt-in kernel-link path records the HIA compiler, source expansion and
actual writer alongside all group bindings. The ordinary builder still
supports older images and the earlier construction path. This work does
not remove the pinned compiler, ELF inspection or virtual machine
dependencies. Full Linux acceptance remains on hold.
