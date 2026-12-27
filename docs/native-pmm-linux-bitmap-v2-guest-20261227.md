# Linux bitmap PMM v2: actual guest qualification

The r4 campaign executes the ordinary native HIA allocator from
`src/pmm_contiguous_linux_bitmap_v2.hepta` inside eighteen QEMU guests. Nine
images each run on PC with 32 MiB and Q35 with 64 MiB, using TCG, `qemu64`, and
one virtual CPU. The four positive boots complete 460 allocator calls, 506 page
writes, 506 page verifications, and 254 page reuses. All fourteen deliberately
incorrect guest boots reach their specified semantic failure. Independent saved
replay passes and rejects 37 changed-evidence controls.

This qualifies a **single-core, isolated physical-page arena**. It does not
install this allocator as the default kernel allocator. `default_kernel_installed`
is `false`, and `full_linux_acceptance` remains `HOLD` in both the build and guest
reports. The new workflow is a reproducible campaign definition; the recorded
r4 result came from the retained desktop QEMU execution, not a completed GitHub
Actions run.

## What actually executes

The locked HIA disjoint compiler compiles the complete allocator twice and the
build checks byte identity. The native object exports `pmm_contiguous` with
request, reply, and bitmap-state roots. A separately compiled E820 admission
object checks the physical arena before any allocator call. The guest observer
records each actual status, request, reply, complete bitmap state, and guard
bytes. It writes generation-specific values into every claimed physical page
and verifies them at release, retaining final generation and live-page maps.

The arena starts at `0x601000`, contains 129 pages of 4096 bytes, and reserves
the first three pages. Allocation and release decisions belong to the compiled
HIA object. Assembly performs boot setup, transports the calls, writes and
compares physical memory, and exports the observations. The Python reference
is used to check those returned bytes; it is not the guest allocator.

The positive native catalog includes reserved-page release refusal, invalid
operations and arguments, alignment against absolute physical page numbers,
mixed contiguous allocations, exhaustion, alternating release, fragmented
free space, reuse, complete release, a full usable-arena allocation, and double
release refusal. A second positive image supplies invalid bitmap tail bits and
requires all three requests to refuse without changing the state.

| Positive image, per machine | Actual calls | Written pages | Verified pages | Reused pages |
| --- | ---: | ---: | ---: | ---: |
| `native` | 227 | 253 | 253 | 127 |
| `invalid-state-refused` | 3 | 0 | 0 | 0 |
| Both machines combined | 460 | 506 | 506 | 254 |

Both native boots finish with zero live pages, restore their initial bitmap
state, and observe page generations up to three. Positive page totals exclude
the intentionally failing boots.

## Compiled and observer controls

Four incorrect HIA allocator implementations are compiled, admitted, and
linked through the same build path. Three further images change the guest
observer's physical action or reply transport. Each runs on both machines,
yielding fourteen negative boots.

| Image | Expected detected defect | Zero-based failure index | Stage |
| --- | --- | ---: | ---: |
| `inverted-bitmap-detected` | First allocation changes the bitmap in the wrong direction | 5 | 50, complete-state mismatch |
| `relative-pfn-alignment-detected` | First claimed address uses relative instead of absolute PFN alignment | 5 | 40, reply mismatch |
| `skips-interval-validation-detected` | Fragmented space is falsely accepted as a contiguous allocation, with returned status zero | 166 | 20, status mismatch |
| `reserved-release-detected` | A reserved-page release is accepted | 0 | 20, status mismatch |
| `physical-corruption-detected` | A physical page's stored contents are corrupted before release | 223 | 91, page-content comparison |
| `stale-reply-detected` | A deliberately unpublished reply remains at its per-call poison value | 4 | 40, reply mismatch |
| `reuse-skipped-fill-detected` | Reused pages retain the preceding generation's contents | 221 | 91, page-content comparison |

For the physical controls, stage 90 is a geometry or live-page check and does
not qualify as a page-content detection. The reader requires stage 91 at the
independently reconstructed page lifetime. Exceptions at stage 250 also fail
qualification. The stale-reply control retains five observation records but
makes four allocator calls; the reader preserves that distinction.

Positive images exit QEMU through `isa-debug-exit` with return code 33. The
seven negative variants must exit with 35 and their specific binary failure
trailer. Empty stderr, complete streams, exact command arguments, the QEMU
binary identity, and image hashes are retained for all eighteen runs.

## Object, stack, and evidence binding

The build retains five native module builds: the correct allocator and four
compiled mutants. Each requires the fixed eighteen artifact paths, including
all prelink gate inputs and outputs, compiler stdout and stderr, object source,
object, linked library, and link process record. The prelink receipt is checked
against the unchanged lock, including exact object and complete-text hashes,
24-object capacity, 1024 ABI records, a 256-byte output, and a 65536-byte
workspace. Empty or truncated artifact inventories cannot qualify.

All nine images preserve the exact complete allocator and E820 `.text` ranges
at disjoint locations. The ELF64 linked image and ELF32 QEMU wrapper must have
identical text and entry addresses. The long-mode observer has exactly the
expected E820 and allocator call sites, no stack-mutating push/pop/return
sequence, and only its initial stack-pointer assignment. The original 65536-byte
stack policy is unchanged. The correct allocator's reconstructed requirement
is 33760 bytes and E820's is 23344 bytes. The fixture reserves a 131072-byte
physical stack; this does not raise the qualification limit.

The build reader requires all 34 source inputs and exactly 451 build artifacts,
with each key bound to its canonical path and exact bytes. It reconstructs all
57 external build commands, compares both E820 compilation outputs, and checks
all nine image catalogs and payload members. Five module builds separately
retain their allocator compiler and linker records.

The execution reader requires the exact eighteen ordered variant/machine rows,
their command records, their complete stdout and empty stderr, and the QEMU
version streams. It recomputes calls, physical operations, generation maps,
failure attribution, and totals from binary guest returns. JSON duplicate keys
and non-finite numbers are refused. The independent replay disables native
compilation and native subject loading; it reports zero new guest boots,
subject compiles, and subject calls.

The 37 refusal controls cover missing source or artifact inventories, missing
prelink evidence, missing and duplicate guest runs, changed commands and
identities, aliased stdout, fabricated or boolean counts, unsupported default
adoption, malformed and reordered return streams, changed status/request/reply/
state/guards, incorrect control attribution, and incorrect physical lifetimes.

## Retained r4 evidence

The directory
`validation/native-pmm-linux-bitmap-v2-guest-20261227/` contains the original
build and execution reports, the independent replay result and process receipt,
the desktop runtime receipts, a complete compressed raw archive, and its
per-file manifest and verification receipt. Its README records exact archive
and report hashes.

The raw archive preserves all build artifacts and source inputs; the compiler
qualification reports, binaries, candidate sources, and their lock/source
dependencies; all nine linked guest images and payload copies; all 57 build
command records and streams; all eighteen guest command records and complete
streams; the original compressed desktop evidence transfer; launch/runtime
receipts; and the independent replay's stdout, stderr, and process record.
The packaging script itself is included. Each member records its original
absolute path, size, mode, and SHA-256. Every member is reread from the finished
archive and compared with the original bytes before publication.

The archive uses relative member names under `original/` and retains recorded
absolute paths inside reports. Do not extract it directly over a working
system. Inspect it in a separate directory. Exact saved replay requires the
recorded source/tool/build paths in an isolated environment; the fresh-run
commands below provide the portable reproduction path. The remote QEMU
executable is identified by its receipt and version, not bundled as a locally
executed tool.

## Reproduce with fresh directories

Run from the repository root on an x86-64 Linux host with Python 3, GNU Make,
GCC, binutils, and `qemu-system-x86_64`. No KVM access is required because the
runner explicitly uses TCG. Output directories must be fresh. The dedicated
Makefile restores the already qualified pinned HIA tools from the existing
repository capsule, compiles fresh images, executes all eighteen guests, and
then replays the saved observations and refusal controls:

```sh
make -f tools/pmm_linux_bitmap_v2.mk test-pmm-linux-bitmap-v2 \
  HIA_PMM_TOOLS=/tmp/pmm-v2-tools \
  HIA_PMM_BUILD=/tmp/pmm-v2-build \
  HIA_PMM_EXECUTION=/tmp/pmm-v2-execution \
  HIA_PMM_REPLAY=/tmp/pmm-v2-replay.json
```

With an existing qualified build and execution directory, replay requires no
new guest execution:

```sh
make -f tools/pmm_linux_bitmap_v2.mk replay-pmm-linux-bitmap-v2-guests \
  HIA_PMM_BUILD=/tmp/pmm-v2-build \
  HIA_PMM_EXECUTION=/tmp/pmm-v2-execution \
  HIA_PMM_REPLAY=/tmp/pmm-v2-replay.json
```

For split build/execution hosts, transfer `payload.tar.gz`, extract it into a
fresh directory, and execute the included
`tools/run_pmm_linux_bitmap_v2_guest.py --bundle <payload> --output <fresh-output>`.
Return the entire execution directory for replay against the unchanged local
build. The `.github/workflows/pmm-linux-bitmap-v2.yml` workflow expresses the
same fresh pipeline and retains build, tool, execution, and replay artifacts.

## Remaining integration work

The existing default allocator is unchanged. This result does not establish
multi-core exclusion, arbitrary system-memory admission, all allocation
contexts, page ownership across device and address-space lifetimes, or default
boot-path adoption. Those require their own integration changes and retained
end-to-end evidence. It also does not establish Linux syscall, driver,
scheduler, filesystem, networking, or application compatibility. Full Linux
acceptance remains `HOLD`.
