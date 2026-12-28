# Native HIA bitmap-to-anonymous-memory phase transfer

The cold boot and compact memory owner use a 77,920-byte state root. The anonymous
coordinator requires its context at state + 12,288 so that its allocator metadata
remains at exactly state + 16,384. This deliberately reuses the last 4,096 bytes of
the completed cold-boot workspace. The transfer must retire that workspace before
the anonymous coordinator starts.

`src/disk_init_bitmap_anon_handoff_v1.hepta` implements this transfer in HIA. Its
export is `native_disk_init_bitmap_anon_handoff(state:mutbuf, phase:mutbuf,
cold_status:u64) -> u64`, with five scalar register words and no imports. The
state root is exactly 77,920 bytes; the separate, disjoint phase root is exactly
eight bytes and initially zero.

## Entry and ownership rules

The caller passes the result of the just-completed cold/memory owner for the same
state. Calls run on one BSP without concurrent access to either mutable root;
both roots remain mapped and writable. The following order is part of the ABI:

1. Validate both exact buffer lengths.
2. Reject any nonzero 64-bit phase value with `-EBUSY`.
3. Return any nonzero cold-owner status unchanged, including all high bits.
4. Require the four 64-bit words at state + 77,888 to equal `[1, 0, 1, 0]`.
5. Clear exactly state `[12288,16384)` and `[20480,53248)`.
6. Store phase value one after both clear operations, then return zero.

Every refusal leaves both complete roots unchanged. The successful operation
clears 36,864 bytes and preserves all remaining state bytes, including the
allocator metadata, original pool/claim records and all four counter words.

| State interval | Transfer behavior | Lifetime after transfer |
| --- | --- | --- |
| `[0,12288)` | Preserve | Retained cold evidence |
| `[12288,16384)` | Clear | Anonymous context head |
| `[16384,20480)` | Preserve at the same address | Live physical allocator metadata |
| `[20480,53248)` | Clear | Anonymous context work and staging |
| `[53248,77920)` | Preserve | Pool, claim, intervening work and counters |

After success, the caller permanently retires the cold boot and memory-start
entry points for this state lifetime. It initializes the anonymous context at
state + 12,288 without copying the allocator metadata. The separate phase root
prevents another call to this transfer from clearing live anonymous state.
This is a single-BSP phase protocol; a concurrent multiprocessor ownership
protocol requires separate implementation.

## Executed validation

The native host gate compiled the production HIA and six intentionally incorrect
HIA variants twice each with an empty PATH. Seven complete single-object graphs
passed the native prelink and were linked with exact input-object identities.
The test loaded and checked the complete linked text before and after execution.

The production graph passed **702 actual native calls**:

- Eight successful transfers across four complete-state patterns and both
  protected-page orientations.
- Eight repeat calls on those same live mappings, all returning `-EBUSY`.
- 686 other refusals covering shape boundaries, each of the 64 phase bits,
  each bit of all four receipt words, eight full-width cold statuses and
  admission-order combinations.

All six compiled incorrect variants were detected by their returned values or
complete state bytes: clearing allocator metadata, leaving a retired boot byte,
accepting a repeated transfer, ignoring cold failure, truncating a counter to
32 bits, and committing an incorrect phase value. None relied on a process crash
to count as a successful negative control.

The independent saved replay checked **108,573,708 complete before/after bytes**,
canonical input fixtures, complete accessible mapping hashes and canaries,
the exact case inventory, all native results and all six controls. It made
zero new compiler, subject or guest calls. The captured cold-owner results in
this host gate are fixtures; a complete real boot/VM graph is the subsequent
integration gate.

## Reproduction

From the repository root, with fresh output paths:

```sh
make -f tools/disk_init_bitmap_anon_handoff_v1.mk test-bitmap-anon-handoff
```

The default target checks the source and ABI, restores the existing pinned
compiler capsule, executes the real HIA subject and incorrect variants, and
replays the saved states. The four individual Make targets also support
explicit source, tool, native-output and replay-output paths.

The raw executed host evidence is stored under
`validation/native-disk-init-bitmap-anon-handoff-v1-20261227/`. Its standalone
capsule verifier checks every archived byte without extracting or executing a
subject. The saved semantic replay receipt refers to the original execution
directory; capsule integrity verification does not count as a new semantic run.

This component has no privileged instructions and did not boot a guest.
The default runtime and full Linux acceptance remain unchanged. The combined
anonymous-memory guest must bind this object, its actual caller and the final
stack layout before adoption.
