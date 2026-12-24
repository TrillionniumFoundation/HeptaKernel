# Original PMM explicit opt-in build closure

The default Makefile includes a separate fragment defining opt-in targets only.
The original `all` and `foundation` dry-run commands had exit zero before and
after and were byte-identical. The default dependencies and production
selection are not changed.

```sh
make check-default-pmm-serialized-owner-v1-source \
     build-default-pmm-serialized-owner-v1 \
     test-default-pmm-serialized-owner-v1 \
     test-default-pmm-serialized-owner-v1-controls \
 DEFAULT_PMM_OWNER_CORE_COMPILER=/path/to/qualified/core \
 DEFAULT_PMM_OWNER_KERNEL_COMPILER_DIR=/path/to/qualified/kernel \
 DEFAULT_PMM_OWNER_OUTPUT=/path/to/new-external-build \
 DEFAULT_PMM_OWNER_CONTROL_OUTPUT=/path/to/new-external-controls
```

The versioned [build lock](../compatibility/native-default-pmm-serialized-v1-build-lock.json)
pins 13 source inputs and eight exact native/linked outputs. Build requires
the individually qualified compiler binaries, validates the full existing
kernel compiler qualification, compiles both HIA sources twice with empty
PATH, rejects relocations and undefined native symbols, preserves the exact
original machine code, and verifies the three actual relative wrapper calls.
It writes a new private external output directory and refuses reuse. The
byte-identical expected output lock is intentionally strict; a different
linker or compiler emitting different bytes is not silently accepted.
This source/output lock is version-controlled integrity evidence, not a
cryptographic signature or proof of where a saved manifest originated.

The actual [Make entry receipt](evidence/default-pmm-serialized-build-actual.json)
records the build, independent verification, native boundary tests and ten
actual refusals plus a separate valid copied-source positive. Wrong ordinary
and kernel compiler files are rejected before output creation. Existing
output, missing object, changed native text, changed linked call opcode, extra
file, missing manifest, changed source and missing source all refuse. The
positive build and original source are checked again after controls.

Actual boundary tests use two independent original arena states. Either
arena's held token forces BUSY without writing the other's reply or state; a
release with the wrong arena address fails unchanged. After exact release,
retry on the other arena succeeds with the original query status/value and
both full state images unchanged. The actual final representable generation
supports CPU tag 255, releases once, refuses generation wrap, and rejects
stale release. Six opaque pointer/extent pairs including zero and maximum
64-bit words are admitted and released only when exact; neither invalid
address nor oversized capability is dereferenced or passed to the original
borrowed-memory allocator. This tests serialization binding, not memory
capability validation.

The earlier actual foundation, SMP and IRQ guest qualifications remain
separate evidence. Passing this explicit host build closure does not assert
that production, default physical SMP, Linux page allocator or full Linux
acceptance has switched. Those gates remain HOLD.
