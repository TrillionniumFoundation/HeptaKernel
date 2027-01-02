# Directory FD calls under actual 327-page leases

The version-one composition executes the original directory FD providers in the
same guest that admitted, claimed, mapped and activated the 327-page owner.
The directory context resides at physical and virtual address 0x620000. A
successful lease check against the executing CR3 precedes every directory
provider call.

This closes the isolated ordinary-call ownership connection. Actual CPL3
entry/return and default runtime adoption remain separate work.

## Executed composition

The image links the unchanged thirteen ordinary and three privileged objects
from the owner-v2 adoption graph, plus the five original ordinary directory
objects. The original thirteen-object gate and five-object gate remain active.
A third original cap24 gate independently admits their eighteen-object union:
45 public ABI records and 18 rel32 import edges. Privileged subject objects are
never loaded into a host library.

All 21 complete object texts are bound to the linked image. Only the declared
rel32 sites may change. All original metadata sections are concatenated without
extra records or padding. Both transport objects and the final image are built
twice with byte-identical results.

The image first runs the entire original lease fixture: 50 public HIA calls,
29 lease calls, the boot-derived two-owner graph, 327-page zeroing and pattern
checks, retired scratch aliases, 16 actual hardware page faults, and twelve
physical task-frame captures. Its original C transport and boot assembly remain
unchanged. The derived boot adds one explicit stack switch and one subsequent
call after the original entry returns.

The next phase performs these operations:

1. Capture the complete original pattern and free lease token 16.
2. Acquire token 19 under root 1, initialize the original directory context,
   open inode 2, emit 80 dirent bytes and observe EOF.
3. Refuse token 19 under root 0 with the full-width result -11. No directory
   provider runs on this refused check.
4. Release under root 1 and acquire token 21 under root 0. Observe the same
   retained EOF cursor, seek to zero, and emit the same 80 bytes.
5. Release to token 24 and return to root 1.

The seven actual directory-provider returns are 0, 0, 80, 0, 0, 0, 80. Twelve
additional actual lease calls surround this sequence. The independently
authored 128 KiB raw-format ext2 input contains two logical directory blocks
with tombstones and three live names. It is linked as immutable input. This
fixture does not count it as a native device read or a mounted Linux filesystem.

## Complete observations and original gates

Each of 21 new trace records retains its complete 1,339,392-byte workspace,
4,096-byte output, both 256-byte lease states, actual CR3 and machine-control
registers. The independent lease model checks every new lease transition; the
existing independent directory model checks every complete owner/output
transition. The last 3,200 bytes remain the original pattern throughout.

The original lease observer is copied with exactly three checked substitutions:
its function accepts the new phase-boundary inputs, its final lease-state
comparison uses the captured pre-directory state, and its final workspace
comparison uses the independently predicted directory payload. Full-source
comparison enforces that no other original relation changes. The original
fifty-event log, tables, reservations, zeroing observations, page-fault records,
loaded text/rodata and twelve task frames are still checked.

The unchanged native analyzer and unchanged C transport analyzer prove both
complete call graphs. The original 65,536-byte stack remains subject to its
original three-times-bound plus 4,096-byte reserve. The directory phase uses the
existing directory fixture's 262,144-byte stack allocation in a separate
supervisor-only mapped region. The observed bounds were:

| Phase | Complete caller bytes | Three times bound plus reserve | Allocated bytes |
| --- | ---: | ---: | ---: |
| Original lease | 20,080 | 64,336 | 65,536 |
| Directory calls | 18,464 | 59,488 | 262,144 |

The complete native analysis visits 494 functions. The resident interval ends
at 0x5d4000, below the unchanged 0x5de000 fence.

## Actual local qualification

The ROG execution retained in directory-fd-guest-r6 passed on both PC and Q35
using the restored original compilers and QEMU 10.0.13. The independent saved
replay also passed, including fresh execution of the original five-object and
eighteen-object native ordinary gates. Saved replay executes no guest and calls
no directory or privileged subject on the host.

| Observation | Actual result |
| --- | ---: |
| Guest boots | 2 |
| Public HIA calls in the two guests | 138 |
| Directory-provider calls | 14 |
| Original hardware page faults | 32 |
| Original physical task frames captured | 24 |
| New complete trace records | 42 |
| Bytes in each board's new trace | 28,228,032 |
| Saved-trace mutation controls rejected | 9 |

The PC and Q35 directory traces have SHA-256
8efe8e9eda861f0e3d908290ab750a0c2a2e5ed961233c711494ed7e323af6db.
Their physical captures are independently retained and differ in platform boot
state. The successful report's SHA-256 is
729e028ba6d4ddfbc25da4bf5920ddd92f53786a961f6a1f3086e9bc73b7831e.

The final rerun reused the original adoption-r2 report and the campaign's
`tmp-directory` as `TMPDIR`. Its complete r6 archive passed readback of all 549
members, including the original `0700` modes of the guest executables and native
gates. The 3,434,420-byte archive has SHA-256
9ecd8ef01fd77bf80c4e9ffac62b0dbb185d2a60e9aebf224567bc66e7086f57.

The nine controls change the initial owner, expected lease token, actual CR3,
full-width result, actual lease token, retained directory cursor, final tail
byte, emitted dirent byte, or trace length. These controls validate rejection of
changed saved bytes; they are not new native fault-injection executions.

The dedicated GitHub workflow additionally runs the original standalone lease
guest and its incorrect-implementation controls, then runs this composition,
saved replay and final compiler/QEMU readback. It packages the complete evidence
with the existing mode-preserving archiver and uploads the `.tar.gz` plus its
`.tar.gz.index.json` only after full archive readback. The embedded manifest
retains every original file's size, SHA-256 and mode, including executable
compiler, QEMU and native-gate files. Original stage outcomes remain authoritative.
If archive verification fails, a separately named raw diagnostics artifact
preserves available failure evidence; it does not claim restorable original modes.

## Hosted integration follow-up — 2027-01-02

The first combined hosted run,
[53267086633](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53267086633),
completed the original sixteen-object build and then stopped before its first
guest at the strict transport prologue check. The standalone lease driver had
left the freestanding C transport's CET option to the host compiler. Its
reproduced failing ELF starts with `endbr64`; the original stack model requires
the explicit `push rbp; mov rbp,rsp` entry. The driver now supplies
`-fcf-protection=none`, as the FD composition already does. The HIA sources,
native stack analyzer, call alignment, frame model and capacity policy remain
the same.

The independently triggered standalone workflow,
[53267085165](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53267085165),
stopped earlier because its sparse checkout omitted a required original
workflow source. Adding `.github` covers all 264 required adoption source paths.
No source-preservation check was skipped. The standalone workflow now also uses
the existing complete mode-preserving archiver, with the readback index and a
separately named diagnostic fallback.

The local correction was executed in directory-original-ci-repro-r2 and
directory-ci-integration-r7. Both original PC/Q35 guests, their saved replay,
four actual guests running two incorrect HIA implementations, and ten changed
capture controls passed their respective acceptance or rejection conditions.
The FD composition was then rebuilt and executed on both boards with the final
source bytes: 138 public HIA calls, 14 directory calls, nine saved-trace
rejection controls, and independent saved replay passed. The complete original
and FD archives passed all-member mode, size and hash readback for 757 and 549
members respectively. The two failed hosted runs remain part of the observed
history; these local results do not relabel them as successful hosted runs.

## Reproduction

First restore the existing production compiler and QEMU capsules and build the
original adoption report with
tests/directory_workspace327_owner_v2_adoption_build.py. Then run:

    python3 -I -S -B tests/test_directory_workspace327_fd_guest_v1.py --build-report /absolute/adoption/report.json --qemu /absolute/qemu/runtime/run-qemu --output /absolute/new-directory

Replay the complete retained result with:

    python3 -I -S -B tests/test_directory_workspace327_fd_guest_v1.py --verify-report /absolute/new-directory/report.json

The original source files, compiler qualifications, generated boot source,
immutable inputs, all build outputs, loaded native texts and complete captures
must still match. No optimized Python mode is admitted.

## Remaining integration boundary

The new directory phase invokes the ordinary FD API from supervisor transport.
Its request uses syscall number 217, but it does not enter through CPL3 or the
whole-call dispatcher. Its CPL3-entry and native-device-read counts are both
zero. Opening inode 2 is an explicit fixture input, not pathname resolution.

The next same-image connection is the existing real CPL3 whole-call dispatcher
with these actual owner-v2 domains and leases. Device-produced snapshots,
concurrent runtime ownership, and the default production boot path also need
their own observed integration. This result makes no default-runtime or full
Linux replacement claim. Full Linux acceptance remains **HOLD**.
