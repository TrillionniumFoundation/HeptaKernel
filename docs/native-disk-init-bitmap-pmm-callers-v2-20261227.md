# Native disk-init callers for the Linux bitmap PMM

The accepted r3 host campaign executes the complete six-object
`native_disk_init_memory_start` closure and compares its actual returns with the
old five-object native closure and the existing independent Python models.
It records **774 paired cases, 1548 ordinary native calls, and one call to a
compiled incorrect caller**. The complete new memory-start path requires
**63088 bytes under the unchanged 65536-byte stack rule**.

This is an ordinary host-buffer qualification. No guest boot or physical page
access is credited here. The host boot fixtures do not establish firmware or
physical-memory provenance. The default runtime remains unchanged, anonymous
VM-view integration is not qualified by this campaign, and full Linux
acceptance remains `HOLD`. Any real QEMU boot integration has its own evidence.

## Production graph and preserved callers

The new closed graph contains these exact source roles:

| Object | Source | Compiler profile |
| --- | --- | --- |
| Memory-start composition | `src/disk_init_memory_start.hepta` | Disjoint |
| Boot PMM caller | `src/disk_init_arena_pmm_linux_bitmap_v2.hepta` | Disjoint |
| Six-page claim caller | `src/disk_init_user_memory_claim_linux_bitmap_v2.hepta` | Disjoint |
| Existing arena discovery provider | `src/pmm_multi_init.hepta` | Borrowed views |
| Multi-arena bitmap adapter | `src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta` | Disjoint |
| Contiguous Linux bitmap leaf | `src/pmm_contiguous_linux_bitmap_v2.hepta` | Disjoint |

The discovery provider uses the original build helper's reversible header,
export, and first-function-name adaptation. The remaining production sources
are compiled verbatim. Every object is compiled twice by the locked native HIA
compiler with empty `PATH`; both complete ELF outputs must match. The native
24-object prelink gate admits the new graph with six objects, twelve ABI records,
and six declared `rel32` relocations. The old graph has five objects, ten ABI
records, and five relocations.

`tools/author_disk_init_bitmap_pmm_callers_v2.py` checks an exact inverse back to
each pinned original caller. The new callers redirect the old PMM import to
the adapter and give it a private 64-byte I/O area. Before invocation they copy
the old reply into that area; afterwards they publish its first 24 bytes back
to the original reply location. The eight-byte gap is preserved. The translated
leaf request occupies the final 32 bytes.

| Caller work root | Old reply | Private I/O | Preserved gap |
| --- | --- | --- | --- |
| Boot PMM, 12288 bytes | `[4384, 4408)` | `[8512, 8576)` | `[8536, 8544)` |
| Six-page claim, 12288 bytes | `[288, 312)` | `[8768, 8832)` | `[8792, 8800)` |

The unchanged memory-start owner places these work roots at offsets 36864 and
49216 in its 61504-byte memory root. The host comparison permits differences
only in the two corresponding private I/O areas. The official metadata, old
replies, published receipts, counters, and all other bytes must match the old
native graph exactly. Each gap must also match its original input bytes.

The anonymous coordinator candidate has a separate 64-byte area at offset 768.
Its source inverse is checked by the common caller author, but it is not
compiled or executed by this host campaign. It requires the separately
qualified VM-view compiler and its ordinary/privileged provider contracts.

## Actual case coverage

| Paired case category | Cases | Actual old/new calls |
| --- | ---: | ---: |
| Boot admission and pool construction | 214 | 428 |
| Six-page claim, repeated claim, stale metadata, and admission refusal | 281 | 562 |
| Complete memory-start composition | 225 | 450 |
| Boot private invocation boundary | 27 | 54 |
| Claim private invocation boundary | 27 | 54 |
| Total paired cases | 774 | 1548 |

The campaign reuses the existing firmware interval/module cases, independent
boot metadata model, six-page ownership model, set allocator, and memory-start
counter/composition model. It covers ordinary memory sizes, clipped and
fragmented arenas, module exclusions, maximum arena and input counts, invalid
root shapes, busy receipts, stale metadata, shortages, repeated publication,
allocation alignment, invalid operations, and corruption in later arenas.

The complete memory-start cases check the original `u64` results and counter
updates, including counter wraparound, skipping claim after a PMM refusal,
preserving prior claim observations, and refusals before any write. The second
stage consumes the actual new first-stage pool, whose public bytes have already
been checked against both references.

All inputs passed as `readbuf` use read-only host mappings. Every root ends at
a `PROT_NONE` page, and the complete accessible mapping is compared, including
the prefix canary. The saved trace retains each call's status, complete before
and after roots, mapping observations, and actual root addresses. The paired
comparison covers 32967936 root bytes after excluding only the declared private
I/O areas. Existing model-permitted scratch variation on late boot refusal is
not treated as an independently predicted complete work root; those bytes are
still compared between the two real native graphs outside the new private I/O.

## Early invocation refusal and compiled incorrect control

The original claim invocation helper can reject malformed arena counts or
logical state lengths before entering the PMM provider. That path returns four
and leaves the old reply unchanged. Eight cases check this preservation with
distinctive preexisting reply and scratch bytes.

The compiler does not emit internal function names as callable ELF symbols.
Separate test-only objects therefore add the original invocation helper to the
export declaration. Their function bodies remain byte-identical to the parent
or candidate source. Production caller qualification uses the original export
sets; these additional helper objects are kept in separately admitted graphs.

One further caller is compiled with its private-reply seed operation replaced
by a constant. Its actual invocation returns four but publishes unrelated
scratch bytes into the old reply. The campaign requires that precise wrong
reply, unchanged metadata, unchanged guards, and the expected status before
counting the control as detected. No source-only mutation is counted as native
execution.

Across production, helper, and incorrect-control roles, the build retains
fourteen objects, twenty-eight subject compiler process records, five native
prelink executions, and five linked libraries. Every loaded library's complete
text is checked against the exact linked file before and after the calls.

## Complete stack result

| New production entry | Reconstructed body bytes | Required stack bytes |
| --- | ---: | ---: |
| `native_disk_init_memory_start` | 19656 | 63088 |
| `native_disk_init_pmm` | 16584 | 53872 |
| `native_disk_init_user_memory_claim` | 18056 | 58288 |
| `native_disk_init_pmm_discover` | 9944 | 33952 |
| `native_disk_init_pmm_pages_linux_bitmap_v2` | 11592 | 38896 |
| `pmm_contiguous` | 9880 | 33760 |

The analyzer follows the complete linked call graph from each public entry,
including the memory-start owner, caller, adapter, and leaf. It uses the existing
capacity multiplier and reserve. No stack capacity or policy parameter changed.
The memory-start entry has 2448 bytes of policy headroom. A guest observer still
needs its own complete image/entry stack proof.

The accepted r3 run independently rebuilds and measures this complete path.
An earlier host environment reset before its evidence could be packaged. Its
execution receipts are not reconstructed or credited in the accepted archive.
The preserved earlier test-source bytes are labelled as source history only.

## Saved verification and reproduction

The reader validates the fixed build graph, exact source and artifact paths,
both compiler outputs and process records, pinned prelink receipts and complete
gate text, sealed link inputs, full relocated object text, loaded text receipts,
and stack bounds. The runtime trace is then replayed through the same independent
case constructors without compiling, loading, or calling a subject. Native
construction and `ctypes.CDLL` are disabled during saved replay.

The builder and main reader require a literal inventory of 218 source inputs
and 418 build artifacts. Adding optional files in a full checkout cannot expand
this set; deleting required files cannot shrink it. This fixes the earlier
checkout-dependent recursive import discovery. The main replay suite rejects
24 changed-evidence controls. A separate qualifier independently repeats the
fixed inventory and rejects another 18 manifest/prelink changes, including
emptied maps, deleted members, foreign keys, key/path substitution, and removal
of every gate artifact with its receipt.

Run from the repository root with fresh output directories on x86-64 Linux:

```sh
make -f tools/disk_init_bitmap_pmm_callers_v2.mk test-bitmap-pmm-callers \
  HIA_BITMAP_CALLER_TOOLS=/tmp/bitmap-pmm-caller-tools \
  HIA_BITMAP_CALLER_OUTPUT=/tmp/bitmap-pmm-callers-native \
  HIA_BITMAP_CALLER_RECEIPTS=/tmp/bitmap-pmm-callers-replay
```

The restore target validates the existing pinned compiler capsule. A saved run
can be rechecked with `replay-native-bitmap-pmm-callers` and the same output and
receipt variables, without restoring tools or making new subject calls.

The accepted artifacts are in
`validation/native-disk-init-bitmap-pmm-callers-v2-20261227/`. Its raw archive
includes complete source dependencies, qualified tool dependencies, compiler
and linker records, all five linked graphs, the full compressed call trace,
native process receipt, and the independent replay/qualification receipts.
The manifest records original paths, byte lengths, modes, and SHA-256 values;
the archive verification receipt checks every retained member. Reports preserve
their recorded absolute paths. Inspect the archive in a separate directory;
use a fresh campaign for portable reproduction.
