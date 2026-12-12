# VM zero-reader repair and refreshed source qualification

The anonymous-page zero owner now reads ordinary bytes through aligned
32-bit loads and reads packed 64-bit metadata fields through eight byte
loads. Its two metadata views have a fixed backing capacity of 4096 bytes;
the request separately carries the logical used length. The exact VM-view
compiler was rebuilt and qualified against these corrected terminal
sources without changing its executable, import allowlist, effects,
metadata format, compiler limits, or old-profile admissions.

The new evidence is recorded in
[`validation/native-vm-views-zero-readers-20261212.json`](../validation/native-vm-views-zero-readers-20261212.json).
The previous
[`native-vm-views-toolchain-20261212.json`](../validation/native-vm-views-toolchain-20261212.json)
receipt remains immutable and describes its original source binding.
This update qualifies the read helpers and the compiler dependency refresh.
Actual page zeroing, anonymous syscalls, and the complete default runtime
need their separate integration evidence. Full Linux acceptance remains
**HOLD**.

## Reader and capacity contract

The byte reader computes the aligned word offset as `index & ~3`, reads
one 32-bit word, shifts by `8 * (index - aligned_offset)`, and masks the
low byte. The previous offset calculation could pass an unaligned address
to the guarded 32-bit load. The corrected calculation always supplies a
four-byte aligned address when the admitted base is aligned.

PMM arena records are packed. A later arena header can begin at offset
105, for example, so fixing bitmap-byte access alone is insufficient.
The zero owner's `av_load64` now combines eight `av_byte` results in little
endian order. It supports every valid eight-byte offset, including packed
headers with no padding. The publisher retains its existing aligned
two-word reader; its table and request fields do not use packed offsets.

The terminal import still has the same three read-only view types and six
scalar pointer/length words. Its semantic extent contract has changed:

| Argument or field | Current contract |
| --- | --- |
| Request view | Exactly 64 bytes, base aligned to 8 bytes |
| Before-metadata view | Exactly 4096 bytes, base aligned to 8 bytes |
| After-metadata view | Exactly 4096 bytes, base aligned to 8 bytes |
| Request word at offset 32 | Logical metadata length, 105–4096 bytes |
| Metadata admission and transition comparison | The logical used prefix |
| Aligned read backing | The complete admitted capacity |

The geometry checks admit the full roots before the request and metadata
loads. The request's logical length is then checked separately and passed
to the existing state and transition checks. A final aligned load may
share its word with unused capacity bytes; only the requested byte
contributes to the returned value. The capacity tail is backing storage,
not additional logical allocator metadata.

This is a semantic contract change. Callers that previously passed views
of only the logical used prefix must pass both complete 4096-byte views.
The unchanged compiler signature does not establish compatibility with
that earlier terminal contract. The coordinator continues to supply the
logical used value in its request and must bind the full storage roots
through its own source and integration checks.

## Ordinary-array native qualification

[`tests/test_disk_init_anon_zero_readers.py`](../tests/test_disk_init_anon_zero_readers.py)
extracts the exact `av_byte` and `av_load64` bodies from the production
source. It adds one scalar test dispatcher and compiles this separate
three-function object with the unchanged, qualified kernel compiler. The
only x86 operation in this source is `x86.mmio.read32`, used to load
ordinary host-owned byte arrays. The object is linked from sealed inputs;
its complete text is compared before and after loading and execution.

The complete production zero owner is also compiled twice with identical
output. That object is never loaded or called by the test. The loaded
helper library has no zero-owner entry, control-register operation, MSR
access, page-table walk, physical mapping, or memory store.

Two deterministic byte patterns are checked with both 64-byte and
4096-byte backing capacities. Every byte offset and every valid aligned
or unaligned eight-byte offset is compared with Python's independent
byte and little-endian integer interpretation. For the metadata capacity,
each logical endpoint from 105 through 4096 is checked again with the last
byte and the last complete eight-byte field. Before each call, the test
independently verifies that all aligned words touched fit the backing
capacity. After each call it compares the complete original backing and
both surrounding 32-byte canaries.

| Reader observation | Result |
| --- | ---: |
| Native test-dispatcher calls | 32,580 |
| Byte-returning calls | 16,304 |
| Word-returning calls | 16,276 |
| Calls checking logical endpoints | 15,968 |
| Distinct logical endpoints | 3,992 |
| Complete backing bytes compared across calls | 132,471,936 |
| Canary bytes compared across calls | 2,085,120 |
| Complete zero-owner entry executions | 0 |
| Physical page-zero operations | 0 |
| Guest executions | 0 |

The counted calls enter the exported test dispatcher; nested byte-helper
calls inside a word read are not added as extra test cases. Byte totals
count repeated complete-root comparisons after individual calls, not
distinct storage. The logical endpoints are test coverage over ordinary
arrays, not native length arguments or execution of full terminal
admission. An initial test wrapper with duplicate local names was refused
by the compiler before execution; the retained successful run uses unique
names and the unchanged exact production reader bodies.

Reproduce the reader qualification with a qualified kernel compiler and a
fresh output directory:

```sh
python3 -B tests/test_disk_init_anon_zero_readers.py \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --output /tmp/heptakernel-anon-zero-readers
```

## Full compiler dependency refresh

The same VM profile's candidate workflow ran from the existing qualified
kernel, view, subview, and disjoint producers. It generated a proposed
lock in a fresh output directory. After that complete candidate passed,
the exact proposed lock was installed and a separate normal release run
reproduced it. `validate_compiler()` then reread all 48 canonical source
inputs and 553 retained artifacts successfully.

Exactly two profile inputs changed: the zero-owner source and its terminal
ABI. The old and new source manifests are retained in the new receipt.
The compiler, compiler source, bridge, fourteen preserved profile locks,
old-profile object identities, probe, arithmetic transport observations,
ordinary native-gate observations, private layout, and instruction limits
remain identical. The current lock is
[`compatibility/hia-vm-views-toolchain-lock.json`](../compatibility/hia-vm-views-toolchain-lock.json).

The fresh qualification again includes 94 source refusals, 17 capacity
cases with 9 refusals, 3 byte-identical effect-order permutations, 43
rejected copies of altered metadata, 8 identical old-profile objects, and
the identical old disjoint self-rebuild. Its transport probe makes 14
native calls to arithmetic-only terminal doubles, yielding 28 double
calls, 117,095 compared root bytes, and 2,688 guard bytes. Candidate and
release runs reproduce this same coverage; their counts are not added.

The transport probe's dynamic-prefix cases qualify generic argument
transport with arithmetic doubles. They do not establish that a short
prefix satisfies the real zeroer's new capacity contract. The actual
publisher and corrected zeroer are separately compiled and statically
linked for full text binding; that privileged linked image is never
loaded or executed by this compiler qualification.

| Identity | SHA-256 |
| --- | --- |
| Compiler, 885,855 bytes | `e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b` |
| Current profile lock | `485dd8295dcdbda2c5b39bf19bfb38e8c9500c5e9caad05ee315d0fcbd731ae8` |
| Previous profile lock | `b1524db73de23feffe25fdd4d101eac6d04a838dc7a46553616cbbbd65e70314` |
| New stable qualification | `302381f9cc15647163b2f4cdc9f889cce5e5dec98b4534fd4ac99ce77a799b51` |
| New release report | `358e3ceace71311d3f72d29c84e5aa3d3b341b4dbda9627a005b3b75d0798da7` |
| Reader report | `e503628c567ee101abbe8f5829b7eba0b8f0ab6df750e5a1c760ee81d7b9a1a7` |

Use the ordinary reproduction command and APIs in
[the profile documentation](native-hia-vm-views.md#reproduce-and-consume-the-release).
The fresh local released directory is
`/dev/shm/heptakernel-f6856c2d6dc6/vm-views-zero-reader-release-r1`.
Consumers must validate that complete directory before using its
`compiler-rebuilt-2`; an executable copied by itself is not a qualified
compiler directory.

The complete candidate, release, and reader artifacts were compressed and
read back under `build/evidence-recovery/anon-zero-reader-refresh`, with
separate copies of the reports, previous lock, immutable previous receipt,
new lock, compiler source, and compiler executable. The receipt records
their hashes. These are fresh reconstructions after loss of the earlier
temporary directories, not a claim that the original transient evidence
survived. The old tracked receipt is preserved byte for byte.
