# Native multi-arena Linux bitmap PMM adapter v1

The new adapter preserves the existing `HKMA0001` multi-arena allocator behavior
while executing the unchanged `pmm_contiguous_linux_bitmap_v2` native leaf for
single-page allocation and release. This qualification covers the adapter and
its linked allocator. Default runtime integration and guest execution are
separate obligations; this report records **zero guest executions** and keeps
full Linux acceptance **HOLD**.

## Interface and implementation

`src/pmm_multi_arena_linux_bitmap_adapter_v1.hepta` exports
`native_disk_init_pmm_pages_linux_bitmap_v2(readbuf,mutbuf,mutbuf)->u32` under the
existing disjoint borrowed-view profile. The three roots are the original
32-byte request, a new exact 64-byte I/O buffer, and the original exact-used
multi-arena state. Effects remain `read,write,trap`.

| I/O region | Obligation |
| --- | --- |
| `[0,24)` | Original legacy reply: status, address/free count, arena index/sentinel |
| `[24,32)` | Preserved byte for byte on every path |
| `[32,64)` | Private translated leaf request |

An incorrectly sized I/O root returns status 1 without changing any root. The
legacy request validation and error precedence remain unchanged after that
check. Request bytes are read-only. Successful COUNT and all preflight refusals
preserve the private request tail. A valid allocation or release that passes
the full preflight prepares the tail even if no arena contains a release
address; the tail is scratch space rather than a caller-visible legacy reply.

| Operation | Legacy request | Leaf request / result |
| --- | --- | --- |
| Allocate one page | `[0,alignment,0,0]` | `[0,1,alignment,0]`; first fitting arena in table order |
| Release one page | `[1,address,0,0]` | `[1,address,1,0]`; only the containing arena |
| Count free pages | `[2,0,0,0]` | Original whole-state validator sums free pages; no leaf call |

Successful allocate/release replies replace the leaf's page-count field with
the original arena index. COUNT returns `[0,total_free,UINT64_MAX]`. Failures
return `[legacy_status,0,UINT64_MAX]`. Legacy statuses remain 1 for I/O shape,
2 for request shape, 3 for unknown operation, 4 for state, 5 for exhaustion,
6 for arguments, and 7 for invalid release.

The authoring script copies eleven original function bodies byte for byte:
`validate_state`, `validate_zone`, `validate_bitmap`, `disjoint_prior`,
`bitmap_used`, `arena_offset`, `read_req`, `read_state`, `write_word`,
`fail_reply`, and `write_reply`. It derives request-preflight control flow from
the original entry. Every arena, offset, bitmap, reserved prefix, free count,
padding byte and physical non-overlap condition is validated before entering
the leaf. A late damaged arena therefore prevents mutation of an earlier
otherwise usable arena. Legacy bitmap mutation helpers are not retained.

Preparation and arena selection helpers return before the leaf call. This
keeps their temporary frames off the leaf's active call chain. The adapter
borrows disjoint request/reply ranges and the selected child arena; it ends
all three loans before accessing the parent buffers again.

## Native result

The accepted execution is
`/home/agent/heptakernel-72bd-pmm-adapter-native-r3/report.json`.

| Evidence | Observed result |
| --- | ---: |
| Actual adapter entry calls | 2,658 |
| Complete root observations | 7,974 |
| Complete accessible mapping bytes checked per postimage | 32,686,080 |
| Read-only request calls | 2,658 |
| Exact logical-end guard-page roots | 7,974 |
| Entry/return journal records | 5,316 |
| Original directed cases | 156 |
| Late-arena corruption refusals | 24 |
| Random lifecycle calls across eight chains | 2,434 |
| Evidence refusal controls | 16 |
| New subject compiles/calls during saved replay | 0 / 0 |

Additional cases cover exact I/O shape, legacy error precedence, 1/7/8/9/63/64/65/
65,536 page boundaries and the maximum 32 arenas. Each lifecycle passes the
previous actual native state into its next call, tracks live returned pages,
drains all remaining allocations, and restores the entire original state.
The fixed catalog contains 2,121 successful calls and 537 expected refusals,
including 280 exhausted allocation requests.

The build runs the qualified disjoint compiler twice for each of the adapter
and the unchanged leaf. Both pairs are byte-identical. A freshly compiled,
locked native prelink gate admits exactly two objects, three typed ABI records,
one import edge and one external call site. GNU ld consumes the same sealed
object snapshots. The saved build binds 56 source inputs, 84 mandatory artifacts
and seven exact native compile/link commands.

Every byte of both input `.text` sections is matched to the linked library;
only the adapter's declared call displacement changes. The linked library
contains 48,497 text bytes, including the unchanged 23,217-byte leaf and
validated alignment padding. The complete loaded text is checked before and
after execution. The native prelink gate's object and complete text are
independently pinned by the existing gate lock.

| Export in the two-object closure | Derived body bytes | Existing policy requirement |
| --- | ---: | ---: |
| `native_disk_init_pmm_pages_linux_bitmap_v2` | 11,592 | 38,896 |
| `pmm_contiguous` | 9,880 | 33,760 |

The policy remains `3 * (body_bytes + 8) + 4096 <= 65536`. Downstream callers
must include their own frames in this analysis; the adapter-only result is not
a qualification of a complete runtime entry.

## Saved replay and refusal coverage

The trace retains the complete accessible mapping before and after every
call, including all prefix canaries, the exact logical roots and the eight
reserved I/O bytes. Each return is paired with an entry journal and the exact
canonical observation digest. Saved replay reconstructs all 2,658 obligations
from the pinned original legacy model and checks each status, mapping, guard,
chain edge, journal record, count and final catalog digest. A trace's own
expected values or hashes cannot replace the reconstructed comparisons.

Eight refusal controls alter or omit call evidence: final-call omission,
duplicate call, wrong status, request mutation, reserved I/O mutation, state
postimage mutation, prefix canary mutation and lifecycle-link mutation.
Another eight exercise build obligations: cleared artifact manifest, cleared
source manifest, forged call count, forged tool identity, deleting both a
required file and its manifest entry, changing a compiler argument, changing
the prelink answer, and changing a linked leaf byte. All sixteen are rejected.
The file-based controls update the corresponding artifact identities so that
the deeper obligation checks are exercised.

`model_expected_leaf_calls` is an oracle-derived catalog diagnostic, not an
observed native-call counter. Actual-call credit is confined to the 2,658
completed adapter entries. No physical guest page touch, SMP behavior, general
kernel allocation workload or full Linux compatibility is claimed here.

## Reproduction

From the repository root, with the qualified compiler paths supplied:

```sh
python tools/author_pmm_multi_arena_linux_bitmap_adapter_v1.py --check
python tests/test_pmm_multi_arena_linux_bitmap_adapter_v1_native.py \
  --output /home/agent/pmm-adapter-new-run \
  --core /path/to/qualified/core/native-compiler-rebuilt-2 \
  --compiler-dir /path/to/qualified/disjoint
python tests/test_pmm_multi_arena_linux_bitmap_adapter_v1_native.py \
  --replay /home/agent/pmm-adapter-new-run/report.json
python tests/test_pmm_multi_arena_linux_bitmap_adapter_v1_replay.py \
  --report /home/agent/pmm-adapter-new-run/report.json \
  --output /home/agent/pmm-adapter-new-controls
```

Output directories must be new. The first qualification attempt preserved a
FAIL report because the receipt checker initially expected a list instead of
the snapshot helper's shared seal mask `15`; no native worker calls from that
attempt are credited. The accepted r3 reran the whole build and execution after
that checker correction and explicit binding of the reported linker, decoder
and Python interpreter to the required local tools. The HIA subject remained
frozen throughout.

The publication directory
`validation/native-pmm-multi-arena-linux-bitmap-adapter-v1-20261227/` retains
the original build, execution, replay and refusal summaries plus the complete
raw evidence archive. Reports preserve original absolute paths. Exact saved
replay needs those paths and the recorded tool identities in an isolated
environment; the commands above provide fresh-path reproduction.
