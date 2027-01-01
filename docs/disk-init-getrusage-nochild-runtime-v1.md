# Runtime108 empty-child getrusage path

## Scope

This optional production composition connects Linux x86-64 syscall 98,
`getrusage(RUSAGE_CHILDREN, destination)`, to the HIA owned-frame path in the
complete runtime105 kernel. It retains all 105 original objects, in their
original order, and appends three complete native objects. It does not qualify
general child creation, a scheduler, or CPU-accounting producers.

The empty-child premise is specific to this closed image. The initial user
entry is the existing single-entry lifecycle; the reachable clone, fork,
vfork, and clone3 requests follow the real legacy dispatch to `-ENOSYS`.
An independent bounded source interpreter keeps all six creation arguments
and all user/VFS state arbitrary, follows the actual branches, and rejects
unknown control flow. Its result is bound to all 617 original source inputs,
the full 105-object prefix, the three appended objects, and the resolved
native callback graph. It is not inferred from exported symbol names.

The finite source path is selector → usercopy frame → VM frame → VFS frame
→ resident body → open packet → stage in → Linux VFS dispatch unsupported
block → stage out. The resident body is an internal function in the complete
frame object; it is not the unused resident export wrapper. The capability
checker independently binds that internal machine-code path in both images.

SELF and THREAD retain the existing legacy behavior. The handler does not
convert timer interrupts into process CPU time. Full Linux acceptance and
default-runtime adoption remain **HOLD** until their separate gates close.

## ABI and dispatch

| Export | Parameters | Result and role |
| --- | --- | --- |
| `native_disk_init_getrusage_nochild_select_v1` | read-only raw frame, 160 bytes | Full-width u64: 0 selects the old bridge, 1 selects the new handler |
| `native_disk_init_getrusage_nochild_frame_v1` | mutable raw frame 160, read-only owners 65600, mutable scratch 5344 | Full-width component status; Linux return is written into raw RAX |

The selector uses the existing Linux low-32-bit syscall-number and selector
conventions. Only syscall 98 with a selector other than SELF or THREAD reaches
the new handler. That includes invalid selectors, which the existing owned
path rejects with the appropriate Linux result before usercopy.

Assembly transports explicit roots and lengths. It accepts exactly 0 or 1
from the selector and exactly zero from the handler using 64-bit checks.
Unknown status values terminate through the existing fatal path. This matters
because the legacy callback dispatcher accepts a u32 component status:
`2^32` and `2^32+16` must never be truncated into normal completion or exit.

The handler retains the complete existing owned-frame body and helpers,
initializes its private records, and invokes the actual values, planning, and
owned usercopy providers. It writes the full 144-byte rusage through that
provider. Null pointers, read-only mappings, noncanonical/high addresses,
and partial-page copies therefore pass through the existing ownership checks.

The three complete appended objects contain 10 ABI records, six exports, and
four external relocations. The route has both selector and handler exports
and all three imports; the values step and rusage providers retain every
original export and complete text. No single-export extraction or replacement
of original metadata is accepted.

## Physical ownership and stack limits

The separate workspace is appended after the original kernel end; none of the
original 122880-byte system context, its children, or reserved padding is
repurposed. The first formal build records these concrete addresses:

| Region | Start | Exclusive end / size |
| --- | --- | --- |
| Existing system context | `0x401000` | `0x41f000`; 122880 bytes |
| Existing PML4 | `0x41f000` | unchanged |
| Existing boot stack | `0x42d000` | unchanged |
| New owned scratch | `0x4d2000` | `0x4d34e0`; 5344 bytes |
| New padding | `0x4d34e0` | `0x4d4000`; 2848 bytes |
| New kernel end | `0x4d4000` | two added 4096-byte pages |

Both final ELF classes bind the entire workspace to writable NOBITS storage
in the actual load segment and check initial zeros. All 105 original writable
symbol addresses remain unchanged. The original 184240-byte boot admission
is a startup borrow, not a reservation of the new pages.

The cold memory commit receives the new `__kernel_end` as its actual argument.
The new tail remains below `0x5df000`, which remains below `0xc01000`.
The PMM excludes the prefix below `0xc01000`; user claims and anonymous
allocation use `[0xc01000, 0x4000000)`. The reservation checker binds the
original initialization, allocation-validation, configuration, and publishing
bodies that enforce those intervals. Merely changing a length constant or a
PT_LOAD flag is insufficient.

Low-address PML4 and PDPT parents retain U/S=1; the 2 MiB kernel leaf has U/S=0.
The relevant property is effective U/S=0 across the walk. The existing paging
publisher's exact writes exclude this kernel leaf. Actual guest validation
must additionally walk the observed CR3 and reject CPL3 reads of each new page;
static ELF flags alone are not described as a supervisor-permission proof.

All four complete 108-object stack analyses retain the original policy,
including the existing reserve formula and refusal of unresolved calls,
recursive calls, and unmodeled stack mutations:

| Path | Required bytes | Existing capacity |
| --- | ---: | ---: |
| Boot | 64912 | 65536 |
| Fault | 16048 | 16384 |
| Syscall | 172672 | 262144 |
| Callback | 172672 | 262144 |

The existing analyzer did not model two arithmetic encodings present in the
rusage object. An independent subclass copies the complete original function
and verifies inverse equality, adding only `48 f7 f1` (`div rcx`) and
`48 f7 d0` (`not rax`). Neither instruction changes tracked stack state;
the original domain tracks RSP, RBP, and R12, not RAX/RDX value facts.
Other widths, operands, encodings, memory forms, and signed division remain
rejected. The original analyzer is not modified. Two exact positive cases
and nine refusal controls exercise this extension.

## Execution evidence and limits

Qualification status: the complete **24 + 4 + 3 execution matrix is PASS**.
The retained 24-case campaign records 696 actual syscalls and 696 returns.
Four new production guests record 34 syscalls, 34 returns, and two actual CPL3
workspace protection faults. Three separate control guests record 15 syscalls,
12 returns, and three required full-width failure stops. The kernel objects,
formal build, and execution clock are unchanged by the consumer corrections.
Both new campaigns also pass fresh-process saved replay with zero new guest,
native-target, or compiler execution. Earlier failed attempts retain FAIL status.

| Evidence | Actual qualified state |
| --- | --- |
| Three native source pairs and compiler gate | Compiled and read back |
| Complete runtime108 production image | BUILT |
| Strict production/original-image execution clock | BOUND |
| Three complete full-width control images | CONTROL_BUILT; six HIA compiler invocations |
| Original 24-case retained matrix | PASS; 24 boots, 696 syscalls and returns, complete saved replay |
| Four new production guest cases | PASS; 34 syscalls / 34 returns, two actual user protection faults, eight creation refusals |
| Three controlled guest cases | PASS; 15 syscalls / 12 returns, three full-width failure stops |
| Fresh-process saved replay of both new campaigns | PASS; all original inputs read-only; zero new guest, native-target or compiler execution |

The formal runtime-r2 build completed with status BUILT, 108 objects, and no
guest credit. It took 1140.4047 seconds, including strict baseline readback,
complete final-image binding, and the full stack checks. Its report contains
687 source inputs and is 11437735 bytes with SHA-256
`34120c899cfac1e1e7ed5cf1f7e2b3693d0b4e24bbc447f16ed4cc43c77fc404`.

The three-object component was actually compiled twice per source, plus the
compiler gate, before composition. Composition reuses those qualified
objects and the unchanged original 105 objects; it reports zero new HIA
compiler invocations rather than claiming their earlier compilation again.

The strict execution-clock step completed in 1068.2723 seconds. The three
controlled images completed in 1184.5720 seconds, retaining all 107 other
objects in each image. These steps grant no guest execution credit.

A complete static capsule has been packed and every member read back:
2964 files, 139959499 uncompressed bytes, 9135348 compressed bytes, SHA-256
`7f15e44e383769cc9ebe259a3b891b1ec5d6916a80400f60a91bd9d2d95e718c`.
It retains actual source closures, new native objects, both ELF classes,
complete build reports, the three control graphs, execution-clock records,
commands, and the failed first composition attempt. The permanent originals
under `validation/runtime108-getrusage-nochild-build-20270101/` are
`static-build-originals.tar.xz`, `static-build-originals.index.json`, and
`static-build-independent-readback.json`. The independent publication reader
also checked every member's bytes, mode, and digest. Small process receipts
remain in the same directory. The capsule is static evidence; raw guest
captures are a separate deliverable.

The retained campaign's actual completion report separately records PASS
after 2258.2084 seconds, including final strict provider readback and semantic
replay with new execution forbidden. Its complete report is 454474 bytes,
SHA-256 `30c14f19e45aac229e1eb6642d7cabce28b17fcbe1cef266fa31956587b8911a`.
The retained capsule contains 4679 members and 480090433 uncompressed bytes;
all 4668 entries of the runner's original artifact manifest were rechecked
before packing. The 15513252-byte archive has SHA-256
`0b41cda6addc4f442045b4afcd201d25cde731dd823f3daa99852c57cd60160f`.
Its report and process originals are published under
`validation/runtime108-getrusage-nochild-retained-20270101/`, together with
`retained24-originals.tar.xz`, `retained24-originals.index.json`, and
`independent-readback.json`. The independent publication reader also checked
all 4679 members, totaling 480090433 bytes.

The successful fresh new-production campaign completed in 1123.254356937
seconds; its 733649-byte report has SHA-256
`e48d76a3f2d3af0fdaa11205f6599721e188fc0361023d3d3ee2e468a5fde72c`.
The successful three-control campaign completed in 924.341311549 seconds;
its 697613-byte report has SHA-256
`004cb9cc60f4d36d9c17432ab90482032edcf781346fa8dcedd892b0723dc431`.
Both durable processes exited zero with empty stderr. Separate saved readers
then passed in 11.089021135 and 3.970435938 seconds with all original inputs
mounted read-only. The production reader retained all eleven saved-data
consistency checks.

Complete new-guest and fresh-replay originals are published under
`validation/runtime108-getrusage-nochild-qualified-20270101/`. The
7430564-byte `qualified-new-guests-and-replays.tar.xz` has SHA-256
`4a5f650f46eebce0536637f1d29b1051c008d700ba634935cd1863da1238ba2e`.
Its 2407 members contain 197788286 original bytes; independent readers on
the execution and publication hosts checked every member's bytes, mode and
digest. `matrix-summary.json` binds the retained and new campaigns to the
same production image and records the three separate control images.

The earlier failed guests and diagnosis attempts are also preserved in full:
`original-failed-guests-and-diagnostics.tar.xz` in the consumer-correction
evidence directory contains 1621 members and 83442224 original bytes. Its
3939528-byte archive has SHA-256
`39cf83eac09233d1a957fa56e749024358c786a131a6a1cc613ba7d7031fa395`.
Both original failed campaign reports keep their original status. The seven
successful fresh guests are recorded separately and do not rewrite history.

### Initial consumer ABI failures

The first new PC guest executed 17 real syscalls and completed 17 user
returns, but its initial oracle rejected the final raw-frame comparison.
The first handler-high-zero control executed five real syscalls and four user
returns and also stopped in the consumer oracle. Both original campaign
reports retain FAIL status. The remaining production and control cases were
not executed in those attempts, and no protection-case PASS is inferred.

The kernel's fixed syscall-capture ABI puts RBP at raw offset 64, RDI at 72,
and RSI at 80. The new user program's separate observation records deliberately
store RSI at 64, RDI at 72, and RBP at 80. Comparing these representations
without an explicit field mapping was an oracle error. The correction maps
all 20 named fields when predicting the kernel raw frame; it preserves the
complete user-owned records, the fault-record ordering, and the kernel ABI.

Saved-data diagnosis then reached a second incorrect oracle assumption:
the old fixture explicitly loads GS with selector `0x3b`, whereas the new
user program does not write GS and its captured CPU state has selector zero.
The exact expectation for this new program is therefore GS=0; accepting
either value would hide the discrepancy. CS, SS, RSP, and the other original
checks remain independently enforced.

These are consumer corrections. They do not change any of the 687 frozen
composition sources, HIA objects, linked images, formal R2 build report, or
execution clock. The original failing captures and intermediate failed
diagnostic reports remain evidence; they are not relabeled as successful
guest qualifications.

The corrected consumer oracle is 23603 bytes, SHA-256
`0147926a3c1935a7bd0bfd9be05f3e3cd85ac8ece370781fb5e61ace084eee24`.
A separate saved-observation check has status SEMANTIC_DIAGNOSTIC_PASS:
the already captured PC case's 17 syscalls / 17 returns and handler case's
five syscalls / four returns pass the complete corrected byte observer.
That check forbids subprocess creation and records zero new compiles, native
subject calls, and guest executions. The original campaigns still have FAIL
status; this diagnostic does not promote them to completed campaigns.
The production runner and its existing stimulus set remain unchanged.

The r3 source overlay preserves the same schema and 70 composition-source
plus 12 consumer-source structure (82 files). Only the oracle's consumer
identity changes; the r2 overlay and static capsule retain their original
bytes as historical build evidence. The original 24-case qualification and
its strict binding do not depend on this separate new-guest oracle.

### Guest campaigns

The retained runner derives the complete original 24-case runner and observer
by exact reversible source transformation. Original rejection conditions
and old routes are retained. The separate runtime105 image is strictly bound
as a clock subject; this does not add any runtime105 guest execution credit. It additionally
requires the new 8192-byte workspace to remain zero in retained cases.

The new production runner has two normal-board cases and two independent
CPL3 protection cases. Each normal program executes 17 actual SYSCALL
instructions: the four creation requests first, CHILDREN results, retained
SELF/THREAD behavior, selector-ordering and pointer failures, a 64-byte
partial prefix, low-32-bit selector/number conventions, and repeated CHILDREN.
It observes all six user pages, complete returned register frames, output
guards, and the entire new workspace. The independent oracle predicts bytes
without calling the HIA implementation.

The protection programs read the first byte of each new page from CPL3.
The oracle compares actual page tables, CR2, the kernel fault record, and
QEMU's independent interrupt trace. A supervisor fault cannot be substituted
by a host-side rejection or a synthetic test exit.

Three explicit non-production control images preserve all 107 other objects
and replace only the complete route object with a twice-compiled, reversibly
derived source variant:

| Control | Injected value | Required transition |
| --- | ---: | --- |
| Selector, CHILDREN branch only | 4294967297 | First four syscalls return; fifth is fatal before handler/copy |
| Handler after real owned copy | 4294967296 | First four return; fifth copies then terminates without user return |
| Handler after real owned copy | 4294967312 | Same full-width refusal, never mistaken for legacy exit |

Control reports have their own schema, CONTROL_BUILT status, complete image
and stack rebinding, explicit production-verifier rejection, and separate
guest runner. They cannot be passed to the production CLI. The parent's
capability proof is labeled as production provenance rather than a proof of
the changed control image. No control inherits an old execution clock.

## Reproduction

Restore the complete runtime105 capsule from
`validation/runtime105-restored-guest-complete-20261231-a10c/`.
The publication manifest and sixteen archive parts reassemble the original
work archive with SHA-256
`ca840073748bf7498adbe526173cb4b09c681ee72e80f7ddde1e6f0393f891ff`.
Keep its original absolute source and object paths and all original source
bytes. The baseline report inside the inner build archive is
`entry/runtime105/report.json`, with SHA-256
`f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47`.
No expired Actions artifact or private machine path is part of this contract.

Use separate writable output directories and the qualified compiler and
QEMU paths from that restored baseline. The local execution-clock producer
strictly verifies both images and records the current monotonic clock domain,
source/provider/checker identities, and complete view digests. It does not
compare an old machine's monotonic timestamps with the new machine's epoch.

```sh
python3 -I -S -B tests/disk_init_getrusage_nochild_v1_build_support.py \
  --core-compiler "$CORE" --disjoint-compiler-dir "$DISJOINT" \
  --user-views-compiler-dir "$USER_VIEWS" --output "$NATIVE"

python3 -I -S -B tools/build_disk_init_getrusage_nochild_runtime_v1.py \
  --baseline-report "$BASELINE105" --candidate-report "$NATIVE/report.json" \
  --output "$RUNTIME108"

python3 -I -S -B tools/freeze_disk_init_getrusage_nochild_execution_v1.py \
  --build-report "$RUNTIME108/report.json" --output "$EXECUTION_CLOCK"

python3 -I -S -B tools/run_disk_init_getrusage_nochild_retained_v1.py \
  --build-report "$RUNTIME108/report.json" --execution-clock "$EXECUTION_CLOCK" \
  --qemu "$QEMU" --qemu-binary "$QEMU_BINARY" --suite all --output "$RETAINED"

python3 -I -S -B tools/run_disk_init_getrusage_nochild_runtime_v1.py \
  --build-report "$RUNTIME108/report.json" --execution-clock "$EXECUTION_CLOCK" \
  --qemu "$QEMU" --qemu-binary "$QEMU_BINARY" --suite all --output "$GETRUSAGE"
```

```sh
python3 -I -S -B tools/build_disk_init_getrusage_nochild_controls_v1.py \
  --production-report "$RUNTIME108/report.json" --output "$CONTROLS"

python3 -I -S -B tools/run_disk_init_getrusage_nochild_controls_v1.py \
  --control-manifest "$CONTROLS/manifest.json" --qemu "$QEMU" \
  --qemu-binary "$QEMU_BINARY" --output "$CONTROL_GUESTS"
```

The control builder also accepts `--verify-only manifest.json`. The two new
guest runners accept `--replay report.json` for semantic verification of
saved raw observations without starting subprocesses or granting new guest
credit. The retained runner preserves the original aggregation protocol.

## Remaining production work

This slice supplies a correct empty-child result for the closed initial-task
image. Nonempty CHILDREN requires a connected lifecycle and reap producer
that publishes accounting once, together with current-task ownership. SELF
and THREAD require genuine execution-time and resource producers. Those
requirements are not satisfied by a passing component oracle or by setting
an accounting record to zero.

A default-selector change requires the complete retained and added guest
campaigns, full-width controls, saved-data checks, physical protection and
allocation exclusion, and stack gates. The optional entry can be reviewed
and reproduced independently before that decision. This document records
the implemented boundary; it makes no full-kernel completion claim.
