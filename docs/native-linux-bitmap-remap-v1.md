# Native qualification of whole-bitmap remapping

This additive component implements a bounded LE64 HIA entry for the original Linux `bitmap_remap` operation. It clears complete destination words and maps each selected source bit through the ordinal relationship between two readonly bitmaps. A separate native driver compiles the complete HIA graph, executes the pinned original C implementation, preserves physical readonly aliases and verifies complete owner state. Saved replay has an explicit execution audit.

Source/model checks and original-C preparation do not establish HIA native qualification. Only a terminal `COMPILED` build, terminal `PASS` native campaign and separately audited `PASS` saved replay establish the component result recorded by a validation receipt. The default runtime is unchanged and full Linux acceptance remains **HOLD**.

## Bounded contract and original public ABI

| Property | Contract |
| --- | --- |
| Export | `native_linux_bitmap_remap64_v1` |
| Parameter kinds | `[7, 6, 1, 1]` |
| Effects | 14: read, write, trap |
| Logical arguments | Destination mutbuf, readonly pool, raw nbits u64, packed offsets u64 |
| Physical ABI | Six words: destination pointer/length, pool pointer/length, full nbits and packed-offset carriers |
| Destination capture limit | 4,096 bytes |
| Readonly pool capture limit | 12,288 bytes |
| Scalar conversion | Unsigned low32 of the complete nbits carrier |
| Bit-count limit | Normalized nbits at most 32,768 |
| Packed fields | Source offset in bits 0–15, old offset in 16–31, new offset in 32–47; high 16 bits must be zero |
| Required extent | `8 * ceil(nbits / 64)` bytes in destination and each readonly subview |
| HIA alignment | One byte |
| Original C alignment | Destination and all three effective readonly pointers are eight-byte aligned |
| Successful HIA status | Zero |
| Metadata refusal | Unsigned u64 representation of `-EINVAL`; every byte unchanged |
| Original C result | Actual void, preserved as Python `None` |
| Ownership | Mutable destination and readonly pool are complete disjoint owners |
| Readonly sharing | Source, old and new use the same pool and may overlap arbitrarily |
| In-place destination/source | Excluded |

Admission checks destination and pool caps, reserved packed bits, normalized nbits, the complete destination extent, then each readonly offset/range in order. Each offset must be at most the captured pool length before subtraction; the required extent must fit within the remaining pool. These checks prevent offset/extent arithmetic from wrapping and precede any store.

A normalized zero count still checks every cap, reserved bit and offset. It then returns zero without memory access or construction of derived pointers. Nonzero calls create three readonly subviews of exactly the required extent, invoke the private coordinator, end all three loans and return. All loans stay within this one call block; none crosses a block edge or survives the call.

On success, every complete rounded destination word is zeroed. For each source bit below the logical count, its rank among old's selected bits is mapped modulo new's logical weight to a selected bit of new. A source bit outside old, or any source bit when new is empty, retains its position. Multiple source bits may map to one output bit. Destination padding bits in the last complete word are zero, while bytes outside the required destination extent and the entire readonly pool remain unchanged.

The destination requires exclusive access. Concurrent/atomic HIA equivalence, native access-order equivalence, other word widths and in-place remapping are outside this qualification.

## Complete composition and retained rejected design

The complete module has eleven functions: the public six-word capture wrapper, a private remap coordinator and nine complete functions retained from the bitmap bit-remap, bulk-zero and range-set providers. Parent source identities and copied function bytes are checked by the author. The private coordinator receives four views through the internal calling convention; it is not a nine-word public export.

The coordinator clears destination words through the complete zero provider, scans logical source bits, invokes the complete single-bit remapper and sets output through the complete range provider. The correct graph and seven declared incorrect modules keep their complete source modules. The original tool, native prelink gate, ELF checks and complete linked-stack policy are unchanged.

The first design exposed four views plus a scalar, requiring nine physical public words. The original locked tool permits at most six. Its first actual correct-module compilation returned exit 2 with empty stdout/stderr and no ELF; no HIA target was loaded or called. That failed `r1` source, ABI, driver, documentation, workflow, preflight, complete source snapshot and actual process records are retained. The old build's zero completed-module counter does not mean zero attempts: exactly one subject-compiler attempt occurred. Static diagnosis is labeled as inference from the bound compiler contract because the compiler emitted no textual diagnostic.

The revised public interface remains within the original six-word rule and preserves readonly alias geometry in one pool. The driver now checks the locked public-word limit before compilation and records a separate actual compiler-attempt journal. A fresh `r2` preflight/build/campaign is required; no `r1` model or transport result is relabeled as proof of the revised interface.

The implementation reuses the single-bit remapper for every selected source bit. Its repeated weight/rank work differs from the original whole-bitmap routine, which computes new's weight once. This qualification checks bounded results and state, not equivalent performance or instruction access order. Dense maximum-size inputs remain in the catalog.

## Original C reference

`tests/linux_bitmap_remap_v1_reference.py` builds a reference from complete pinned original files and unchanged selected regions at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. The dedicated source lock binds 41 original files, 110 exact regions and 30 original functions. The five newly retained complete headers and the original dependency chain are included in the source closure.

The selected profile is GNU little-endian LP64 with 32-bit unsigned int, generic find/hweight operations and original x86 bit operations. The real instrumented `set_bit` wrapper and x86 `arch_set_bit` implementation, including the original `CONFIG_SMP=1` lock prefix, remain in the extracted source. Configuration branches and unchanged instrumentation definitions are recorded explicitly. This original atomic implementation does not confer a concurrent-use claim on the HIA subject.

The single thin exported wrapper delegates to unchanged `bitmap_remap`:

```c
void oracle_bitmap_remap(unsigned long *destination,
                        const unsigned long *source,
                        const unsigned long *old,
                        const unsigned long *new,
                        unsigned int nbits);
```

The native bridge sets four `ctypes.c_void_p` arguments, one `ctypes.c_uint32` and a `None` restype. It compares complete output words and preserved state; it never invents a numeric C return to compare with the HIA status.

Each campaign builds its own fresh pair of C shared objects, checks both actual dependency sets, exact exports, no undefined imports or `DT_NEEDED`, compiler/linker identities, recorded environment and byte-identical results. Separately retained preliminary C builds and file-only provenance verification are distinguished from that final pair. Model or provenance tests make no HIA-native claim.

## Two complete owners and one real shared readonly pool

Every allocated case has two physical roots: destination root zero and readonly pool root one. Each capture has a recorded offset and length within its complete owner. The three packed readonly offsets are relative to the pool capture. The driver records the exact six public HIA argument words and the original C's five arguments; the internal HIA-derived pointer values are not presented as separately observed FFI arguments.

HIA and original C have separate complete sets of owners. Both owners and both sides must have disjoint complete physical spans, including inaccessible guard pages in protected mode. Full before/after memory includes each root's address, allocation generation, capture offset, accessible bytes, canaries and alignment padding.

The C destination and pool are each projected once with up to seven padding bytes. The pool projection incorporates the capture offset and the source subview offset. Source, old and new offsets must have the same value modulo eight to admit a C call. Otherwise HIA still executes while C is explicitly skipped. The driver never replaces the shared pool with three independent copies. Every actual C pointer difference must equal the corresponding packed offset difference.

Metadata refusals and incompatible alignment phases retain both real C owners unchanged with `called=false`, `argv=null` and `value=null`, and no C attempt/return events. Raw NULL cases omit C entirely. Protected destination mappings are writable and the complete pool mapping is read-only. Required C view ends at a physical guard are recorded separately for destination, source, old and new; all four are counted together only when their actual geometry satisfies that condition. A padding byte or an earlier subview boundary is not a guard.

Exact and partial alias counts describe overlap of required readonly ranges. All admitted inputs share one pool, including zero-length calls whose empty ranges do not overlap an accessed byte. Every unused pool byte, gap, prefix and tail remains part of full-state verification. Synthetic raw extents describe metadata and are never claimed to be resident arrays.

## Cases and retained state

The revised declarative catalog currently plans 6,497 ordinary, 78 protected allocated, 2,486 raw metadata, twelve retained and seven deliberately incorrect cases. The corresponding planned totals are 9,080 HIA and 6,122 original C calls: 6,516/6,099 in the ordinary process and 2,564/23 in the protected child. These are plan counts; actual qualification requires terminal attempt/return journals.

The 4,096-case full four-bit domain covers every source, old and new value; 1,280 byte cases cover every source byte with five old/new patterns. Other cases retain word boundaries, complete clearing, logical padding, collisions, empty new/source, maximum-size sparse and dense maps, capture offsets and caps, all reserved high packed bits, each independent readonly offset/range, exact and partial aliases and incompatible C phases.

Raw calls pass two NULL captures and the exact complete destination length, pool length, nbits and packed-offset words. An independent admission calculation permits only metadata refusal or normalized zero count with valid packed metadata. HIA's zero path constructs no derived pointer; potentially accessed cases are rejected by the raw transport before invocation. The raw side never calls original C.

Twelve retained calls reuse the same two HIA and two C owners across eleven transitions. Seven explicit caller byte assignments change pool data and a destination-tail byte. One call uses incompatible readonly phases while remaining HIA-admitted, so HIA writes and C remains unchanged. Later calls overwrite only the first destination word or make zero accesses. The resulting tails therefore continue from genuinely different HIA and C histories.

Replay tracks each destination independently, applying exact caller changes between previous-after and next-before memory. Only the words actually overwritten by a called original C operation are replaced in its expected state. Complete pool bytes and destination tails are retained across skipped and called operations; a new owner with matching contents does not satisfy lifetime identity.

## Real incorrect subjects and saved corruption controls

Seven separate modules deliberately:

- Skip initial destination clearing.
- Preserve identity instead of applying the remap.
- Exchange old and new.
- Retain high nbits carrier bits.
- Scan padding beyond the logical bit count.
- Return one instead of the success status.
- Shift the source position before remapping.

Each wrong module is compiled by the original tool and called on a bounded nontrapping witness. The original C baseline uses the correct case. The driver requires the actual wrong status/state to match its declared wrong outcome and to differ from the correct result.

Saved verification separately changes real saved observations. Thirty-four ordinary controls cover both owners, unused pool bytes, cleared padding, destination tails, original void returns, alignment, full scalar/packed words, shared aliases, skipped-C arguments, complete cross-side spans, sealed text and retained state. Four change the actual FFI journal's export, void return, full nbits or packed-offset carrier. Eight raw controls change each of two pointers, each of two extents, both scalar carriers and admitted/refused statuses. Each modified record must be rejected without running a target.

## Build, actual execution and saved replay

The build writes a complete source snapshot before compilation. It explicitly rejects public signatures exceeding the original six-word rule. A scoped subprocess audit observer records each attempted invocation of the original subject and gate compilers before the process request; the existing completed-module counter is separately labeled. Failed attempts remain in their own journal and are never reported as zero merely because no module completed. Each of eight modules receives two subject compilations and one native-gate compilation, followed by one actual gate call. The expected totals are 24 HIA compiler processes and eight native prelink calls. Every complete linked export must satisfy the original 65,536-byte stack policy, and exact source/tool/artifact bindings are rechecked before a target library is loaded.

Sealed memfd libraries retain complete file and executable-text identities. Each native entry has a journaled attempt followed by an actual return; complete allocation bytes and sealed text are checked around every call. The ordinary process loads all eight HIA modules and the original C library. A separately captured protected child loads the correct HIA module and C library. Child command, exit, timeout, stdout and stderr are retained, including on failure.

Saved replay uses the unchanged `linux_ucs2_v1_replay_audit.py` boundary. It validates the campaign-local reports and exact shared build/reference identities, complete source closure, original C provenance, every allocation and event, retained state and all changed-observation controls. Only the exact original full-text static decoder subprocess shape is allowed. Eight libraries verified at campaign and both part levels produce exactly 24 permitted decoder attempts. The receipt requires zero rejected attempts and a completed inactive guard.

Replay denies target library loads and native entry paths before live-memory inspection. It permits no new subject call, original-C call, compiler, library load or guest execution. Re-running static decoding is explicitly recorded; replay is not described as having zero subprocesses. Original C verification is pure file/ELF readback.

## Source closure and CI trigger

The source closure includes the coordinator, all complete HIA parents, author, ABI, model/catalog, independent model tests, C reference, provenance tests, original full files and locks, this driver, documentation, workflow, imported verification code, non-Python prelink source and stack policy. It includes every declared original-tool input. Unrelated worktree files and later components are not scanned into the closure.

Both push and pull-request workflow filters contain the sorted exact complete `source_paths()` set and one additional original compiler capsule glob. The driver independently reconstructs that set and rejects missing, extra or duplicate paths. README/coverage changes and unrelated components do not start this campaign, while any real frozen dependency change does. The workflow retains the entire success or failure output tree and does not cancel an earlier run.

The original ordinary tools can be restored from the pinned public ext2 capsule using the existing restoration helper. All outputs must use fresh directories:

```sh
/usr/bin/python3 -I -S -B tools/author_linux_bitmap_remap_v1.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_remap_v1_cases.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_remap_v1_reference.py
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_remap_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_remap_v1_native.py --run BUILD/report.json --output NATIVE
/usr/bin/python3 -I -S -B tests/test_linux_bitmap_remap_v1_native.py --replay NATIVE/report.json --output REPLAY
```

Retained validation must include complete build, final C pair, native observations/events, protected-child evidence, replay audit, source snapshots, preflights, failed attempts and original-tool restoration inputs. An archive is complete retained evidence; external Python, GNU compiler/linker/decoder and runtime identities remain dependencies unless a separate fresh-location restoration demonstrates otherwise. This component does not change the default runtime or close whole-Linux acceptance.
