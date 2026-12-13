# Init fetch and ELF preparation coordinator

This candidate moves the ordinary fetch-to-ELF sequence into
`native_disk_init_exec_start`. It leaves the five existing native provider
objects intact. The standalone graph contains the new caller, init fetch,
the retained ext2 parser, ELF preparation, metadata admission and fixed
layout admission. Its required ordinary gate shape is six objects, eleven
ABI records and six rel32 import calls, using the existing capacity of 24.

The caller accepts a read-only 4 MiB disk, a mutable 512-byte runtime record
and a mutable 66,792-byte late boot region. The late region starts at
`startup`: the existing 152-byte preparation view is followed by an
untouched 1,104-byte gap and the existing 65,536-byte image. No request or
other storage is relocated. In an integrated image the aggregate must be
proved disjoint from all active stacks and the other two roots; it is a
contained view over existing storage, not an additional overlapping root
in the physical-root inventory.

All three exact extents are checked before an imported call or write.
Fetch failure copies the complete diagnostic at runtime offset 304 to the
failure word at offset 24. A separate u32 result class preserves refusal
when that diagnostic is zero. Successful fetch passes only the declared
bounded image prefix to the original preparation owner. Preparation
failure preserves its complete u64 result. Neither failure rolls back
provider publication, and success preserves the previous failure word.
Phases, wrapping counters, file size and entry publication remain owned
by the retained providers. The complete gap and startup receipt/scratch
tail must remain unchanged.

The host harness compares every byte of all three roots, retains their
guards in content-addressed blobs, and separately labels real provider
execution and controlled import execution. It composes independent fetch
and preparation predictions from expected intermediate values, never
from native result bytes. The attempt journal distinguishes a call that
was about to start, an observed return, and a validated trace row.

The builder recompiles all six objects twice with the qualified profiles,
requires full byte identity for the five retained objects, seals the
actual link inputs, and compares every linked text byte after only the
declared call relocations. It measures the actual completed graph under
the unchanged stack policy: three times the measured boot call depth plus
4,096 bytes must fit the fixed 65,536-byte stack. The separate
[runtime qualification](disk-init-exec-start-runtime.md) supplies the complete
loaded-image stack proof and guest campaign for default-boot adoption.

## Recovery provenance and scope

This source generation was reconstructed after transient storage loss.
The HIA tail and unexecuted host/C fixtures were retained in conversation
state; the missing entry prefix, ABI document and build helper were
reconstructed. This is a new source identity and requires fresh native
and host qualification. The old component's measurements do not qualify
this generation. Current reports, rather than this document, state the
completed checks. Default runtime integration and general `execve` or
full Linux acceptance are not claimed by this standalone component.


## Fresh standalone qualification

The reconstructed generation passed a fresh native build and host campaign.
The six admitted objects contain eleven ABI records and six declared import
calls. The five complete predecessor objects remain byte-identical. The new
caller has 5,346 text bytes. Both compiler passes ran with an empty PATH;
the source and tool snapshots, sealed link inputs and complete loaded text
were reread after qualification.

The host campaign made 54 calls through the actual five-provider graph and
114 separately labelled calls through controlled imports. The real graph
returned ten successes, three outer shape refusals, thirteen fetch refusals
and twenty-eight preparation refusals. The controlled graph covered full
u32 fetch statuses, independent full u64 diagnostics, full u64 preparation
statuses, zero diagnostics, overlarge declared image prefixes and exact
subview boundaries. All 168 calls compared 715,950,144 complete root bytes,
32,256 guard bytes and 185,472 protected-gap bytes. Every guard was retained
with its root; the saved readback checked all 168 trace rows and 658 unique
guarded-root blobs, plus 23 separate model-payload blobs. The attempt journal preserves before-call and observed
return records separately.

The completed machine-code graph measured 20,312 bytes from the exported
entry. One surrounding boot call yields 20,320 bytes; the existing
three-times-depth plus 4,096-byte reserve policy requires 65,056 bytes of
the fixed 65,536-byte stack, leaving 480 bytes. That standalone campaign has
zero guest boots. The later 82-object runtime separately qualifies the exact
integrated image and 22 PC/Q35 boots; its counts are recorded in the runtime
checkpoint and are not added to the 168 standalone calls.

One earlier host driver attempt stopped before any coordinator call because
its command metadata contained an unserializable path object. Its original
outputs and excluded diagnostic were retained. The successful campaign
stringifies only the recorded linker argument list; it did not alter
native code, inputs, oracle or acceptance checks.

Compact source, object, trace and report hashes are recorded in
[the standalone summary](../validation/disk-init-exec-start-standalone-summary.json).
The compact public summary excludes complete original observations, which
are retained separately for the private execution evidence checkpoint.

An earlier successful source revision labelled all retained blobs as guarded
roots. Only the saved-reader metadata was corrected, and the 168-call
campaign was freshly frozen and rerun. The earlier raw campaign remains
retained; it is not added to the published campaign total.
