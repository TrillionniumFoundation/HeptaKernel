# Native initial user-entry state publication

`src/disk_init_user_entry_v1.hepta` owns the remaining phase and invocation
counter stores immediately around the first `native_enter_user` call. The
ordinary component accepts one exclusively owned 512-byte runtime view and a
full-width `u64` stage selector. Its three machine words fit the existing
disjoint HIA calling convention.

| Stage | Ordered memory effects | Return |
| --- | --- | --- |
| 0: entering | Write phase 11 at bytes 16–23, then read and increment the complete 64-bit entry counter at bytes 104–111 with unsigned wrapping | 0 |
| 1: unexpected terminal return | Write phase 14 at bytes 16–23; preserve the counter and every other byte | 1 |
| Any other stage or any non-512 view length | No buffer read or write | Full-width encoded `-22` |

The component preserves all bytes outside these declared fields, including the
private exec-fetch work in the second half of the root. It retains the original
assembly's acceptance of every old phase and counter value. Repeated stage-0
calls increment the retained counter; stage 1 does not reset or increment it.

The physical caller must retain the original exclusive runtime allocation,
keep interrupts disabled through publication, and pass the original initial
frame to the existing architectural terminal. The ordinary function itself
performs no architectural transition. Phase publication uses eight ordered byte
stores; this is appropriate for the stated single-BSP, IF-clear lifetime and
does not establish atomic concurrent publication.

## Component qualification

Use the pinned Core and disjoint compiler profiles with the system Python:

```sh
/usr/bin/python3 -I -S -B tests/test_disk_init_user_entry_v1.py \
  --core-compiler /absolute/core/native-compiler-rebuilt-2 \
  --disjoint-compiler-dir /absolute/profiles/disjoint \
  --output /absolute/user-entry-native
/usr/bin/python3 -I -S -B tests/test_disk_init_user_entry_v1.py \
  --verify-only /absolute/user-entry-native/report.json
```

The host campaign retains each complete 512-byte root and surrounding guards,
full-width results, persistent-allocation histories, malformed-length and stage
refusals, actual protected-page refusals, and compiled incorrect variants. Two
identical empty-PATH compilations, the original native prelink gate, linked
native text binding and the existing fixed stack policy precede execution.
Saved replay consumes those original observations without new HIA calls.

## Caller migration

`tools/author_disk_init_user_entry_boot_v1.py` derives the opt-in runtime105
bootstrap from the unchanged runtime104 source. It replaces both phase stores
and the entry counter increment with two calls to the HIA component, preserving
the original initial-frame terminal, failure destination and all data bytes.
The derivation has a complete byte-for-byte inverse. The final linked image
must separately prove call arguments, target text, physical runtime/frame
geometry and all original stack capacities before guest qualification.

This additive component and caller source leave the default entry selection
unchanged. Runtime construction, the complete guest matrix, selected default
adoption and whole-Linux acceptance retain separate results. Full acceptance
remains `HOLD`.
