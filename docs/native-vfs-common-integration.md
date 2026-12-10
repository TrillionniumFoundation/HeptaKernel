# Positional-v2 native VFS composition qualification

This records the candidate built from `793531d8bbd27faa3dd3d9f87320ccc3fb6c9fb7`
and the exact source hashes in
[`summary.json`](../validation/native-vfs-common-integration-20261210/summary.json).
It is a fresh execution of the common VFS source and guest harnesses. Earlier
December 9 campaign archives retain their historical source scope.

The later [FIONREAD integration](native-vfs-fionread-integration.md) adds one
provider and repeats the prior guest and host campaigns. Object counts below
describe this positional-v2 checkpoint before that additional provider.

## Changes

The common builder and final guest linker now select the separately locked
24-object or 32-object native HIA admission profile from the actual bundle
size. Each stage checks the exact profile identity, complete sealed input and
complete output. The original 16- and 24-object gates and locks remain intact.
The common VFS contains 22 objects; native packet construction and user staging
bring production guests to 24. Retained router and staging controls use 25
objects and therefore exercise the 32-object consumer in real guest links.

The preadv2/pwritev2 guest is now an ordinary reproducible target. Its existing
HIA adapter receives flags from R9 and the full offset from R10. Wrong result,
half-page scatter and wrong-register controls replace one original adapter;
all other objects, including the production router, remain unchanged. Legacy
vector controls use the same one-object replacement discipline.

Isolated guest workers copy every frozen source dependency, including the RWF
owner patch outside the usual source directories. Eight older launchers now
resolve QEMU before changing the worker's working directory. Tests use an
independent source snapshot so concurrent repository edits cannot silently
change or invalidate their source bindings.

## Current execution results

| Campaign | Completed observations |
|---|---:|
| Independent native object/state models | 29,028 calls |
| Actual Linux syscall comparisons | 2,622 calls |
| Complete recorded native calls | 31,650 records |
| Protected-memory cases | 52 calls, counted separately |
| Compiled incorrect implementations | 17 calls, all detected, counted separately |
| PC/Q35 guests across 11 suites | 68 runs |

The guest total consists of **22 normal passes, 40 detected implementation
controls and 6 required refusals**. Every guest campaign's worker returned zero
and its outer original-source reread passed. The v2 pair alone produced 146 raw
captures, 132 common routes and 46 vector syscalls, including 40 v2 calls.

Guest suites cover positional-v2, prior positional and sequential vectors,
unified routing, direct user writes, dense seeking, legacy open, description
queries, close_range, descriptor replacement and shared status flags. Their
reports retain all original commands, toolchain identities, compiled source,
objects, ELF images, captured registers, complete memory records and controls.

The observed Linux host was **6.18.64**. This is not execution of the pinned
Linux 7.3.4 baseline. The host report preserves **216 bounded-profile
exclusions**; they are not successful Linux comparisons. General faultable
user copying, arbitrary address spaces, concurrent VFS ownership, persistent
storage and full Linux syscall semantics remain open. Bootstrap and observation
still include assembly. Full Linux acceptance remains **HOLD**.

## Evidence and reproduction

The [evidence directory](../validation/native-vfs-common-integration-20261210/README.md)
stores one content-addressed archive for all twelve campaigns. Identical bytes
are stored once; every original path, size and mode is retained in the manifest.
The exact native-call gzip recording remains unchanged. Archive parts are
bounded at 2 MiB and have independent and whole-archive SHA-256 commitments.

Use the repository's pinned compiler bootstrap and QEMU setup, then run
`make test-linux-vfs-preadv2-dispatch test-guest-native-vfs-preadv2` and the guest
targets named in the evidence summary. The matching workflow includes all eleven
guest suites. Verify retained bytes independently with:

```sh
python3 validation/native-vfs-common-integration-20261210/verify_evidence.py
```

Before these frozen reruns, an inner eight-case v2 run passed but its outer
source reread rejected concurrent edits. Another guest launcher failed on a
relative QEMU path. An executor reset removed those temporary raw artifacts;
the summary records that loss explicitly. Those attempts receive no acceptance
credit. The current successful campaigns are fully retained and independently
read back from the archive.
