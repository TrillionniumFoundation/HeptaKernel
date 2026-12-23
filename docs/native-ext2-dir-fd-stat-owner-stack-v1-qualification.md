# Directory stat owner stack split: native qualification

The pure full-u64 dispatch predicate now has a complete six-object native graph
and a successful 509-call ordinary host campaign. The complete graph includes
the stack-separated enumeration caller, the new stat-owner dispatch candidate,
and the four unchanged directory providers. Every declared export is analyzed
with the original 65,536-byte policy, three-times multiplier and 4,096-byte
reserve.

The largest required capacity is **64,048 bytes** for replay, compared with
65,536 bytes for the previously qualified graph. Probe requires **63,760
bytes**, compared with 65,248 bytes. Both changes save 1,488 policy bytes
(496 bytes of complete call-chain depth); the unchanged policy leaves 1,488
bytes of headroom at the maximum. This is a measured native call-graph result.

## Native behavior and original evidence

The recovered native graph made thirteen actual HIA compiler processes
(two compilations per object, plus the original Core admission gate) and one
gate call. All nine complete exports pass stack analysis. The host campaign
added 509 actual returned calls:

| Entry | Actual calls |
| --- | ---: |
| Directory FD dispatch | 276 |
| Directory FD init | 11 |
| Directory FD open | 33 |
| Retained enumeration probe | 98 |
| Retained enumeration replay | 91 |

The eleven retained four-buffer lifecycles account for 401 calls. The original
enumeration fixture and protocol cases account for 52 and 56 calls. Every
complete image, owner, system, output and guard is compared against the
unchanged independent reference. Descriptor duplication, shared and independent
cursors, fstat interleaving, close and reuse retain their original checks.

A separate saved replay verifies all 509 original observations with zero new
subject calls and zero library loads. The two existing loader controls and
twelve synthetic observation controls remain separately identified. The first
host attempt stopped before loading a library because an explicit private
temporary directory was missing; its failed report is retained with zero calls.
The corrected attempt supplies a dedicated mode-0700 directory.

The [complete evidence capsule](../validation/native-ext2-dir-fd-stat-stack-v1-20261222/README.md)
retains the original objects, compiler qualifications, full host observations,
saved replay and failed setup report, with byte-for-byte archive readback.

The frozen source graph belongs to the original
`ext2-dir-fd-stat-owner-stack-enumeration-v1-r1` work. This continuation
reuses its exact objects and independently executes the full host campaign.
Original compiler counts are not counted again as new host executions.

## Reproduction

The new targets are included by the root Makefile. All output directories must
be fresh, outside the checkout. Supply the original qualified compiler paths,
or restore them from the existing pinned public compiler capsule:

```sh
make check-ext2-dir-fd-stat-stack-v1-source \
  DIRFD_STAT_STACK_V1_WORK=/fresh/stack-source
make restore-ext2-dir-fd-stat-stack-v1-tools \
  DIRFD_STAT_STACK_V1_WORK=/fresh/stack-run
make build-ext2-dir-fd-stat-stack-v1-native \
  DIRFD_STAT_STACK_V1_WORK=/fresh/stack-run \
  DIRFD_STAT_STACK_V1_CORE_COMPILER=/fresh/stack-run/tools/qualified-tools/core/native-compiler-rebuilt-2 \
  DIRFD_STAT_STACK_V1_VIEWS_COMPILER_DIR=/fresh/stack-run/tools/qualified-tools/views \
  DIRFD_STAT_STACK_V1_DISJOINT_COMPILER_DIR=/fresh/stack-run/tools/qualified-tools/disjoint
make test-ext2-dir-fd-stat-stack-v1 \
  DIRFD_STAT_STACK_V1_WORK=/fresh/stack-run
make verify-ext2-dir-fd-stat-stack-v1-saved \
  DIRFD_STAT_STACK_V1_WORK=/fresh/stack-run
```

The original source derivation remains in
[the predicate candidate contract](native-ext2-dir-fd-stat-owner-stack-v1.md).
The new build support preserves the seven whole static verifier functions,
all public signatures and errno order. It performs no compiler modification
and grants no extra stack capacity.

This ordinary graph has no usercopy terminal calls, no guest boots, no physical
workspace claim and no default-image adoption. It removes one measured stack
obstacle for subsequent composition. Default syscall routing, live FD/image
lifetime and complete Linux acceptance retain their separate requirements.
