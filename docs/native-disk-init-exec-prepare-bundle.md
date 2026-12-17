# Private preparation for a disk-init exec attempt

`native_disk_init_exec_prepare_bundle` composes pathname and descriptor admission,
ELF preparation, and argv/envp capture into one HIA unit. Its output contains the
complete candidate, complete executable-image plan, and initial stack. This is
an inactive source checkpoint. It has not been compiled or connected to the
default syscall-59 route.

## Interface and state

| Root | Type | Exact bytes |
| --- | --- | ---: |
| Captured raw frame, directory, canonical FD/file state | readbuf | 9,280 |
| Current usercopy ownership root | readbuf | 65,600 |
| Private work and output | mutbuf | 231,288 |

The result is a full-width u64. Three views use six machine argument words.
The work root must be 16-byte aligned; the original ownership root must retain
its original 4-KiB alignment and physical authority. All roots must be resident,
stable and pairwise disjoint for the complete synchronous call.

The 9,280-byte input is the existing candidate contract: raw frame at
[0,160), directory at [160,256), and complete 9,024-byte canonical state at
[256,9280). It retains the bounded two-file namespace and fixed ELF layout of
its providers. It does not extend pathname walking or ELF coverage.

## Ordered preparation

The entry checks all root lengths and the complete captured u64 syscall number
before changing any work byte. Only syscall 59 is admitted. It then clears
private work beyond the public prefix and performs these stages in order:

1. Run the complete retained pathname/FD candidate operation.
2. Prepare the complete executable-image plan from the candidate's 9,072-byte input.
3. Construct the vector request from the captured argv/envp and admitted image coordinates.
4. Run the complete retained argv/envp capture and stack construction.
5. Recompute and compare the entire 43,752-byte image plan using the original validator and separate scratch.
6. Copy the candidate, image plan, and stack into the public prefix; write the header and final ready word.

Each stage returns its complete nonzero u64 diagnostic without remapping.
No public-prefix store occurs before all four fallible component operations
have returned zero. Once publication starts, only fixed-bound copies and
header stores remain. There is no fallible external call in publication.

A failed invocation preserves the entire 61,600-byte public prefix, including
any old ready word. Only **this invocation's return value of zero** permits
consumption. An old ready word is not freshness, a lock, or authority to
publish a process.

## Layout

| Region | Start | Bytes |
| --- | ---: | ---: |
| Public output | 0 | 61,600 |
| Candidate scratch | 61,600 | 61,216 |
| Image-plan scratch | 122,816 | 43,752 |
| Vector request | 166,568 | 96 |
| Alignment padding | 166,664 | 8 |
| Vector scratch | 166,672 | 20,864 |
| Independent image-validation scratch | 187,536 | 43,752 |

The 8-byte padding preserves the original vector component's 16-byte work
alignment. The output contains a 128-byte header, the 13,552-byte candidate,
the 43,752-byte image plan, the 4,160-byte stack and receipt, and an 8-byte zero
tail. The ABI file specifies every field and offset.

## Source composition and compiler boundary

All nine original vector functions and all ten original candidate functions
are retained as complete, byte-identical HIA bodies. Eight new functions
coordinate them. The new unit therefore has 27 functions and 140 blocks.
The two prior public entry bodies are internal functions in this new unit;
only the bundle entry is exported.

The original userview profile and import rules remain unchanged. The only
privileged import is the original `native_disk_init_usercopy`. Ordinary
imports are the usercopy planner, pathname provider, FD planner, image prepare,
and image validate. The image validator's internal complete recomputation
remains present.

The source-level graph expectation is 12 objects and 19 external relocation
sites, including five page-fill sites. The ten ordinary objects supply
20 ABI records; the new caller supplies seven userview records. These are
static expectations, not measured compiled-object results. Both the new
derived caller and the complete provider graph require native binding.
Retaining original function bodies does not make the new caller ELF identical
to either original caller.

## Recorded checks and remaining qualification

The exact author reconstructed the HIA and ABI successfully, and refused
execution with assertions disabled. Independent source review checked all
19 retained bodies, nine pinned source/contract inputs, private-view
nonoverlap, alignment, request-field sources, failure paths and publication
order. Evidence is under
`validation/exec-prepare-bundle-20261217/`.

This checkpoint has no new native builder, independent bundle oracle, or host
campaign. No bundle compiler execution, linked bundle, machine-stack
measurement, host call or guest execution has been observed. The existing
100/101 CI remains separately identified and does not qualify this bundle.

The bundle preserves the original single-BSP, exclusive and stable ownership
preconditions. It does not allocate or release physical pages, alter live
PTEs, publish CLOEXEC or executable-pin state, change TLS, construct a
committed return frame, or replace a running image. A live transaction must
establish current ownership and identity, stage and validate replacement
pages, publish mappings and canonical state, reconcile all page owners, and
return through the actual capture path. Those obligations remain open.
`runtime_qualified` is false and full Linux acceptance remains HOLD.
