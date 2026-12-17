# Native HIA boot storage preparation

This component replaces the concrete storage preparation sequence between
`pic_mask_guard_return` and the original `native_vfs_snapshot` arguments in
`arch/x86_64/disk_init_boot.S`. It uses the existing disjoint HIA compiler and
contains no imported providers, privileged instructions or device I/O.

## Exact operation and ABI

`native_disk_init_storage_prepare(context: mutbuf, runtime: mutbuf) -> u64`
uses four native register words: context pointer and length, followed by runtime
pointer and length. The only admitted shapes are 256 and 512 bytes. Shape checks
compare full `usize` lengths and precede every payload load and store. A wrong
shape returns unsigned -22 and preserves both complete roots.

On success, the original publication order is retained:

1. Clear all 256 context bytes.
2. Write little-endian u64 1 at runtime offset 144.
3. Write little-endian u64 phase 3 at runtime offset 16.
4. Increment the little-endian u64 snapshot counter at offset 48, wrapping modulo
   2^64, and return zero.

The runtime intervals (offset, length) (0, 16), (24, 24), (56, 88), and (152, 360)
remain unchanged: 488 bytes in total. The context is entirely cleared. No
snapshot, import, filesystem, descriptor, process or VM operation is performed
by this component. The original snapshot provider and its arguments remain in
the actual boot flow after its zero-status guard.

## Caller and runtime obligations

The two writable roots must be pairwise disjoint, exclusively owned and
nonreentrant for the duration of the call. Integration uses the original
one-BSP boot path with interrupts disabled and DF clear. Native memory admission,
paging publication and PIC masking must already have succeeded.

The context lives at physical 0x5f0000 inside the admitted device-context
reservation [0x5ef000, 0x5f1000). It is separate from kernel PT_LOAD storage;
requiring this root to belong to an ELF resident segment would be incorrect.
The second root is the original 512-byte `exec_fetch_context` starting at
`runtime_state`. The runtime binding must prove these exact locations and their
disjointness, bind the complete emitted caller and ABI, preserve predecessor
objects, and include the added call and all internal helpers in the complete
boot stack proof. The component adds no compiler profile.

The source fixes publication order, but the standalone host campaign observes
terminal bytes. It does not claim atomic word stores, observation of intermediate
publication order, physical provenance, device I/O, actual guest startup, or full
Linux acceptance. Standalone compilation and stack measurement alone do not
qualify the complete boot runtime.

## Native qualification

The builder compiles the unchanged HIA source twice with the locked original
disjoint compiler and an empty PATH. It checks identical object bytes, the one
export ABI (two mutbuf parameters, u64 result, four register words), one-object
native admission with no external relocations, and the complete linked text and
metadata. It measures the entire native internal call graph using the existing
stack analyzer. The 65536-byte standalone budget, three-times multiplier and
4096-byte reserve are retained.

The host oracle builds expected byte arrays from independent initial roots; it
does not execute a translated HIA model. Its 800 ordinary campaign cases include
all combinations of 16 counter boundaries and four prior phase/marker values,
192 single-bit word cases, 256 separately positioned context bytes, 64 seeded
random cases, three whole-root patterns, 16 same-allocation repeats, and 13
wrong-shape cases. Every declared ordinary buffer extent is allocated, and every
payload byte and both 64-byte guards around each root are compared.

Thirty-two separately compiled source variants cover omitted clearing,
first/last/alternating context bytes, incorrect fill values, omitted or incorrect
publications, preserved-region corruption, wrong status, counter truncation,
byte extraction/publication errors, and wrong shape admission. Each has an
unmodified witness using the same inputs, and each variant must return normally
while differing from the independent oracle. There are 832 unmodified ordinary
entries, including 815 admitted shapes and 17 refusals, plus 32 normally returning
variant entries: 864 ordinary native entries.

A separate isolated process makes 16 wrong-shape raw-ABI probes against wholly
PROT_NONE mappings. All declared virtual extents are reserved, including three
length combinations above 2^32 whose low words equal admitted lengths. These
instrumented mappings deliberately deny payload permission; they are explicitly
not ordinary writable mutbuf entries. All 16 must return -22 without a payload
access. A separately compiled early-payload-read variant must fault in its own
process before a returned journal entry. That control demonstrates that the
protection assay detects an early load. It is the only deliberately faulting
source variant; machine code is never patched.

The combined campaign has 881 native function entries: 864 ordinary normal
returns, 16 protected refusals, and one isolated early-read fault. Reports retain
these categories separately. No provider stub, privileged operation or guest is
used.

## Reproduction and retained evidence

From the repository root, with the locked qualified compiler paths:

```sh
python3 -B tests/disk_init_storage_prepare_build_support.py \
  --core-compiler /path/to/native-compiler \
  --disjoint-compiler-dir /path/to/link-disjoint-compiler \
  --output build/disk-init-storage-prepare-native

python3 -B tests/test_disk_init_storage_prepare.py \
  --native-report build/disk-init-storage-prepare-native/report.json \
  --output build/disk-init-storage-prepare-host
```

Keep both complete output directories. The native report binds all source inputs,
compiler qualification, both generations of each object, gate input/output,
linked image, original text and ABI, and stack analysis. The host output retains
the seed, exact case inventory, complete guarded before/after roots, attempt and
return journal, all 33 source variants and compiler outputs, protected mappings
and child outcomes, native libraries, command stdout/stderr, and a per-file
identity manifest. Saved ordinary traces are independently replayed against the
seeded inventory and byte oracle without adding native calls.

A PASS report describes the campaign that actually ran. Source-only publication,
a planned runtime integration, or a standalone stack result must not be described
as complete guest or Linux qualification.
