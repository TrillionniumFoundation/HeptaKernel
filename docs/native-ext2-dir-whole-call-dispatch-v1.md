# Native HIA dispatch for the complete directory call

`src/ext2_dir_whole_call_dispatch_v1.hepta` moves the whole-call directory
stage decision loop from the isolated CPL3 assembly callback into one HIA
entry. It retains all 44 complete function bodies of the qualified predecessor
`src/ext2_dir_whole_call.hepta` byte for byte, adds four short borrowing helpers
and one dispatcher, and keeps the existing compiler profiles and stack limits.
The original sources, fixtures and qualifications remain independently usable.

## Six-word interface and retained roots

The single export is:

```text
native_ext2_dir_whole_call_dispatch_v1(
    image:readbuf, context:mutbuf, owner:mutbuf
) -> u64
```

Its flattened ABI uses six register words, User-view contract 4, and effect
mask 30. The owner remains exactly 1,336,192 bytes. The new context is exactly
123,040 bytes with two disjoint, constant-offset mutable siblings:

| Context interval | Original object |
| --- | --- |
| `[0, 122880)` | Unchanged 122,880-byte system root |
| `[122880, 123040)` | Complete 160-byte captured raw register frame |

The caller copies the actual Capture frame into the trailing raw sibling before
entry. On COMPLETE it copies the final 160 bytes back to Capture's real frame.
The original saved128 and raw160 snapshots inside the system region keep their
original offsets. The new raw sibling is outside that complete system region;
no part of the original state or authority backup is repurposed.

Each helper ends every loan before returning. The begin/copy helpers pass the
two exact disjoint siblings and unchanged owner to the original functions.
The probe/replay helpers pass the immutable image, unchanged owner and exact
system sibling to the original enumeration providers. The context itself is
never passed alongside one of its active children.

The original privileged begin/copy functions remain private functions in the
new object. This avoids introducing new privileged imports: the only
privileged import is the already supported `native_disk_init_usercopy` terminal.
The other imports are the original field planner, usercopy planner, and the
ordinary `native_ext2_dir_owned_probe` and `native_ext2_dir_owned_replay` entries.
There are five external call sites and six metadata records, including the
new export. The successor graph replaces the predecessor copyout object.

## Exact dispatch decisions

The new entry checks context and owner lengths before any provider call. It
then executes the original loop's ordering:

1. Begin must request a probe with action 1.
2. Probe may return only 0 or 1 before copy executes.
3. Copy action 0 completes; action 3 stops as fatal; action 2 requests replay.
4. Replay must return exactly 0 before the finalizing copy executes.
5. Finalizing copy action 1 starts the next probe. Action 0 completes, and
   action 3 stops as fatal.

The existing limit of 1,024 probes per public invocation is retained. The
1,024th probe can complete successfully. If it requests another iteration,
the dispatcher refuses before a 1,025th probe and returns full-width
`-EOVERFLOW`. This is the retained bounded transport profile, not an assertion
that all possible Linux directory requests fit this limit.

| Dispatcher return | Meaning for the caller |
| --- | --- |
| `0` | The original coordinator completed and published its raw result |
| `3` | Preserve original fatal diagnostics and effects; do not return to user |
| Full-width `-EINVAL` | Context or owner shape refusal |
| Full-width negative begin result | Original begin refusal, preserved exactly |
| Full-width `-EIO` | A provider returned an action forbidden at that phase |
| Full-width `-EOVERFLOW` | The 1,024-probe dispatch budget was exhausted |

A nonnegative unexpected begin response, including zero, becomes `-EIO`;
it can never masquerade as completion. All unexpected probe, copy, replay and
finalize responses likewise stop without another stage. Dispatch refusal does
not roll back effects already committed by original providers and does not
write a synthetic raw RAX. Only the original coordinator performs Linux result
publication and the final directory-cookie write. In particular, a continuation
is never treated as a public return.

## Source controls and qualification

The deterministic author pins the complete predecessor source, predecessor
ABI and enumeration source. It verifies all 44 retained function bodies,
the complete declared import/call inventory, the generated source bytes and
the generated ABI. It emits HIA source, not executable bytes.

The source suite executes the actual five new HIA function bodies with an
independent bounded walker and scripted original-provider responses. Its
15 tests cover stage ordering and each refusal class, full-width begin errors,
length refusal before calls, retained original raw bytes across multiple
stages, one final provider publication, exact 1,024-probe completion and
exhaustion, mutable sibling geometry and loan termination, complete original
function retention, three pinned-input mutations, and seven incorrect source
controls. Whole backing buffers and canaries are checked. The scripted
providers do not establish the original filesystem or usercopy behavior.

```sh
python3 -I -S -B tools/author_ext2_dir_whole_call_dispatch_v1.py --check
python3 -I -S -B tests/test_ext2_dir_whole_call_dispatch_v1_source.py -v
```

The initial source suite passed all 15 tests. Actual compilation, linked stack
admission, complete native graph execution and real CPL3 PC/Q35 qualification
have separate receipts. This source document assigns no new guest or native
behavior credit. The original whole-call guest remains the independent
predecessor baseline; its observed return counts cannot be reused for the new
single-call dispatch graph.

The physical caller must retain exclusive image, owner, complete context and
user-mapping lifetimes throughout the call. Capture/return transport, physical
327-page workspace activation and lease, default runtime adoption, concurrency
and full Linux acceptance keep their existing integration requirements.
