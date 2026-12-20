# HIA getrusage from an admitted captured syscall frame

`native_task_getrusage_frame(raw, context, page)` composes the existing disk
syscall frame adapter with the existing mapped `getrusage` coordinator. It
obtains syscall number, selector and destination from the captured register
frame, constructs the mapped request inside private context scratch, performs
the 144-byte mapped copyout, and publishes the syscall result into the original
frame's RAX through the unchanged adapter.

This adds the ordinary frame-to-copyout path. The source has no new privileged
instruction, scheduler sampler or default-runtime routing change. The caller
must supply coherent current-task accounting and an admitted writable mapping.
The original adapter body changes only by deterministic private function-name
substitution; the mapped selector, copyout and value-provider objects remain
byte-identical.

## Exact roots and context layout

The disjoint profile uses six machine argument words for three mutable roots:

| Argument | Exact bytes | Role |
| --- | ---: | --- |
| `raw` | 160 | Original disk-runtime captured integer/return frame |
| `context` | 1,008 | Immutable accounting prefix and private composition scratch |
| `page` | 4,096 | Already admitted writable mapped page |

All root lengths are checked at their full width before any payload access.
The context prefix `[0,280)` is never a destination of this implementation.

| Context range | Meaning |
| --- | --- |
| `[0,8)` | Version, exactly u64 1 |
| `[8,16)` | Caller-authenticated virtual base of the supplied page |
| `[16,104)` | Original SELF raw88 accounting record |
| `[104,192)` | Original reaped-CHILDREN raw88 accounting record |
| `[192,280)` | Original THREAD raw88 accounting record |
| `[280,576)` | Complete mapped-copyout request296, reconstructed on each selected call |
| `[576,864)` | Unchanged mapped-provider work288 |
| `[864,880)` | Original frame-adapter operation/result request16 |
| `[880,1008)` | Original captured register snapshot128 |

The caller owns context scratch exclusively. Scratch may change on an
unhandled call and never authorizes a result by itself. The source copies all
264 accounting bytes into the mapped request, while the unchanged value
provider interprets only the record selected by `who`. An invalid unselected
record therefore cannot change the selected result.

## Exact captured-register mapping

The frame layout is the disk-runtime adapter's original order, distinct from
the separate task-pair PIT fixture. Its established admission checks cover
CS `0x43`, SS `0x3b`, numerical RIP/RSP bounds, required/permitted flags, and
the RCX/RIP and R11/flags relations. These checks are ordinary data admission;
they do not independently authenticate that the hardware captured the frame.

| Meaning | Raw-frame byte offset | Saved-snapshot byte offset |
| --- | ---: | ---: |
| Incoming RAX / syscall number | 112 | 0 |
| RDI / `who` | 72 | 24 |
| RSI / user destination | 80 | 32 |
| Published syscall result RAX | 112 | Incoming snapshot remains unchanged |

The handler uses the captured syscall number's low 32 bits and selects native
x86-64 number 98. The existing mapper and selector retain the low32 `int who`
conversion and invalid-selector precedence. Upper syscall-number bits remain
present in the saved input snapshot. x32's distinct syscall-number bit does
not match 98 and is unhandled here.

## Call sequence and two result channels

After shape and version checks, HIA writes adapter operation0 and result0 into
the private 16-byte request. The original adapter validates the complete frame
and writes the entire saved128 snapshot. An adapter refusal returns internal
`-5` without changing the raw frame or mapped page.

An admitted number other than low32 98 returns internal `-38`. It does not
write `-ENOSYS` into userspace's RAX; this handler result lets an outer router
select another syscall implementation. The raw frame and page remain
unchanged, while the captured scratch snapshot can have changed.

For number98, HIA creates all 296 mapper-request bytes itself. Version and
base come from the admitted context; selector and destination come from the
current captured RDI and RSI; accounting bytes come from the immutable
prefix. Prefilled scratch values never supply these fields. The unchanged
mapped provider executes once using this request, its original work288 and
the page root.

Provider status admission compares the entire u64 value. Status0 and the
encoding of -14 are ordinary results. The encoding of -22 requires a further
check of the actual captured selector's low32 value: an unsupported `who`
publishes `-EINVAL`, while a supported SELF, CHILDREN or THREAD selector makes
the same provider status an internal supplied-state failure. The latter
returns internal `-5` with raw RAX preserved. Invalid kernel-owned accounting
or mapping data therefore cannot be presented as the user's selector error.

For an admitted ordinary result, HIA constructs adapter operation1 with the
actual provider result and invokes the original adapter again. Only raw RAX
bytes `[112,120)` can change. Successful publication returns handler status0
even when the published syscall RAX contains an error.

| Handler return | Meaning | Raw-frame and page behavior |
| --- | --- | --- |
| 0 | Handled; actual mapper result published into raw RAX | Other raw bytes preserved; page follows unchanged mapper result |
| -22 as u64 | Outer shape or context-version refusal | All three roots unchanged |
| -38 as u64 | Admitted syscall number is unsupported by this handler | Raw and page unchanged; capture scratch may change |
| -5 as u64 | Adapter refusal, valid-selector supplied-state failure, or unexpected provider status | No manufactured syscall result is published |

The handler return is an internal dispatch disposition. It is not the value
to place in userspace's RAX. An outer router must distinguish it from the
published syscall result. Unknown mapper statuses, including a high-word-only
nonzero status whose low32 bits are zero, never enter the frame publisher.

## Preservation and ownership

With the original mapped provider, ordinary nonzero provider returns preserve
the entire page. The valid-selector distinction preserves the internal nature
of malformed supplied accounting and mapping descriptors. Under valid
supplied state, selector `-EINVAL`, destination `-EFAULT` and successful
copyout follow the pinned syscall ordering described in
[the mapped coordinator](native-task-getrusage-mapped-copyout.md).

The final result adapter repeats its original admission checks. Under stable,
exclusive roots, neither the handler nor the original mapper changes raw
frame admission fields, so an earlier admitted frame remains admissible. If
the final adapter nevertheless refuses after a successful page copy, the
handler reports internal `-5` and does not roll back the page. The code does
not claim an atomic transaction across page contents and frame publication.

All three roots must be live, fully allocated, disjoint and stable throughout
the call. The caller serializes access, authenticates the frame and task, and
binds the supplied page to the virtual base. Accounting is supplied coherent
state, not sampled by this component. The prefix280 is preserved on every
path; all normal frame writes go through the retained result adapter.

## Source and validation boundary

The deterministic author pins the entire original adapter source at SHA256
`4200da03b659909e884e78c4fb2ce05ec30275a18670cdf96efbb5454c704326`.
Its only transformations rename `f0`, `read_req`, `read_frame` and `write_word`
and their static call targets. The ABI retains that original source identity,
renamed-body identity, wrapper identity and complete provider identities.

Source expectations are four complete ordinary objects, nine ABI records,
six exports, three external relocations and 3,008 metadata bytes. Independent
native compilation, full graph binding, stack measurement and functional
execution establish their actual results separately. The unchanged stack
policy requires every complete exported call graph to satisfy
`3 * (bound + 8) + 4096 <= 65536`.

No live `current` ownership, default syscall98 route, timer-derived samples,
faultable cross-page copyout, hardware frame provenance, or whole-kernel guest
qualification is inferred from this ordinary composition. Full Linux
acceptance remains HOLD.
