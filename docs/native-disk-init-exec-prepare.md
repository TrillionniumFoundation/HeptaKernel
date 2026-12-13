# Native ELF preparation for disk-init

The fixed disk-init boot path uses `native_disk_init_exec_prepare` to coordinate
ELF metadata admission and the existing fixed-layout policy. The coordinator
owns phase 7, the load counter, provider order, failure mapping, and publication
of the admitted entry address. Boot assembly supplies three views and checks
the complete 64-bit return value before continuing to page preparation.

This is a bounded boot-path replacement. It does not implement `execve`, a
general Linux process loader, dynamic linking, scheduling, or full Linux
compatibility. Full Linux acceptance remains **HOLD**.

## Roots and outputs

The export has the ordinary ABI
`(readbuf image, mutbuf runtime, mutbuf startup) -> u64` and uses the existing
`hepta.hia.program.disjoint.v1` compiler profile. All three roots must be
resident, physically disjoint, and stable during this exclusive one-BSP call.
The immutable image is the file acquired by the preceding native init-fetch
coordinator; its length must match the runtime record at byte 160.

| Root or region | Extent | Purpose |
| --- | --- | --- |
| Image | At most 65,536 bytes | Same immutable bytes for both providers |
| Runtime | Exactly 512 bytes | Existing observations and init-fetch work |
| Startup | Exactly 152 bytes | Aggregate of the existing adjacent outputs |
| Startup `[0,32)` | 32 bytes | Loader admission metadata |
| Startup `[32,72)` | 40 bytes | Complete initial-stack request |
| Startup `[72,88)` | 16 bytes | Existing stack receipt, preserved |
| Startup `[88,152)` | 64 bytes | Original loader scratch, preserved |

The physical addresses and the 88-byte startup prefix used by the later
user-context provider do not change. The aggregate root replaces two adjacent
root inventory entries; image verification proves the exact subregion offsets,
aggregate end, disjointness, and the unchanged user-context prefix.

## Ordering and publication

Shape or acquired-size mismatch returns the full 64-bit encoding of `-EINVAL`
before writing any root. For an admitted shape, the coordinator sets phase 7
and increments the load counter at byte 72 with the existing unsigned 64-bit
wrap behavior. It then calls the original metadata loader over the image,
metadata output, and scratch subview.

| Provider result | Coordinator result | Published state |
| --- | --- | --- |
| Loader refusal | Complete original `u32`, zero-extended to `u64` | Phase and count only |
| Loader success, layout refusal | Full 64-bit `-ENOEXEC` | Phase, count, and original loader metadata |
| Both succeed | Zero | Also complete stack request and runtime entry at byte 168 |

The coordinator calls the layout provider only after loader success. It
publishes the entry only after both providers succeed. Stack receipt, scratch,
immutable image, and unrelated runtime bytes are preserved. The original
provider contracts remain responsible for their metadata and fixed-layout
semantics; their complete object bytes are retained.

## Native composition and executable proof

The new ordinary graph contains three objects: the coordinator and the two
existing providers. The existing gate sees five ABI records, two external call
relocations, and its unchanged capacity of 24 objects. The runtime appends one
object to the exact 78-object init-fetch/FIONREAD predecessor, yielding 79
unique objects. The predecessor verifier retains its exact 78-object check;
only the current outer runtime and its entry tests require 79.

`disk_init_exec_prepare_runtime_build_support.py` verifies the complete
predecessor, admits the three-object graph, seals all linker inputs, and
reconstructs both external-call relocations in the final ELF64 and ELF32
images. It binds every byte of the new object's loaded text as well as the
78 original objects. `build_disk_init_runtime.py` separately binds exact
assembly argument bytes, the 64-bit status guard, and phase 8 after success.
The existing image-bound synchronous stack proof is rerun over the extended
call graph with its unchanged three-times-bound plus 4,096-byte margin rule.

## Qualification

`tests/test_disk_init_exec_prepare.py` executes the actual caller machine code
with both original provider objects. An independent ELF admission oracle and
struct-based fixed-layout check compare every byte of all roots and guard
regions. Cases cover valid sizes, boundary sizes, malformed headers, provider
refusals, acquired-size mismatch, root shape mismatch, and counter wrap.

A separate link of the same caller object with controlled providers checks
call order, exact subview addresses and lengths, observations before calls,
every high-bit `u32` diagnostic class, layout error mapping, and entry
publication boundaries. These controls receive no real-provider or guest
execution credit. The report distinguishes coordinator calls, expected real
provider entries, and instrumented controlled-provider entries.

The host suite retains complete before/after root traces, compiler outputs,
source snapshots, tool identities, linked text checks, and report hashes. It
does not grant runtime qualification. Guest qualification uses the independent
disk runtime suite, including successful execution, metadata refusal, and
fixed-layout refusal on PC and Q35, against one unchanged runtime image.

```sh
make test-native-disk-init-exec-prepare
make test-disk-init-boot-stack test-disk-init-runtime
```

The standalone native component can also be built against a retained runtime
report with `tests/disk_init_exec_prepare_build_support.py`. It independently
compiles both original providers twice and requires their complete bytes to
match the selected predecessor objects before admitting the graph.

The [completed checkpoint](../validation/native-disk-init-exec-prepare-20261213/README.md)
records 208 native coordinator calls and 20 PC/Q35 boots with 520 completed
syscall returns on one exact 79-object image. Of the host calls, 118 use the
real preserved providers and 90 use controlled providers. All 78 predecessor
objects remain byte-identical, and the unchanged stack proof requires 64,192
bytes within the 65,536-byte reservation. These finite results leave full
Linux acceptance at **HOLD**.
