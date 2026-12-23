# One public getdents64 call across resident batches

The additive `src/ext2_dir_whole_call.hepta` coordinator retains one original
syscall request while traversing any number of the existing 4,096-byte and
64-record directory stages. It combines the complete copied prefixes, passes
the preceding batch's final record to the versioned field planner, and performs
one final `d_off` update and one architectural result publication.

The existing directory owner, probe/replay protocol, count-budget caller and
usercopy implementations remain separately available. This caller uses the
original three roots: `raw:mutbuf[160]`, `system:mutbuf[122880]`, and
`owner:mutbuf[1336192]`. Its two exports are
`native_ext2_dir_whole_call_begin` and `native_ext2_dir_whole_call_copy`.
Both use six register words, return `u64`, and retain User-view contract 4 and
effect mask 30. The three external calls are the ordinary
`native_ext2_dir_owned_field_plan_v2`, ordinary
`native_disk_init_usercopy_plan`, and privileged `native_disk_init_usercopy`.

## Public request and internal progress

Begin captures the complete original raw frame once. The original `saved128`
and `raw160` snapshot remain byte-identical through every internal stage.
All original syscall-number, descriptor and count high words remain present in
those snapshots. The private directory-owner request retains the corresponding
saved fields, with exactly these internal adjustments:

| Internal request | Value |
| --- | --- |
| Syscall number | Exact 217 after the original low-32-bit route selection |
| Output address | Original 64-bit address plus previously committed output bytes |
| Stage count | `min(4096, remaining signed-low32 public count)` |

A negative signed-low32 count produces an internal zero budget, preserving the
original owner's descriptor, type, directory and first-live-record ordering.
The x32 selection bit remains significant. A public request is never recaptured
or converted into multiple architectural syscalls.

Each ordinary stage retains its original probe, ordered user stores and replay
commit. A positive fully copied stage continues when public capacity remains.
This includes a short stage stopped by the internal record-slot limit. The next
probe determines whether another live record fits, an error occurs, or EOF was
reached. A nonpositive later probe preserves an already completed outer prefix.
When public capacity is exactly exhausted, the last replay's actual filesystem
cookie supplies final `d_off`; that cookie already includes the provider's
skipped-record traversal to the next live record or EOF.

## Retained outer state

The new 128-byte control occupies `system[80640:80768]`. It does not overlap the
original raw snapshot ending at 80608, or the authority backup beginning at
81920. Existing field-plan and copy-control regions remain unchanged.

| Relative offset | Meaning |
| --- | --- |
| 0 / 8 | `DIRALL01` magic / version 1 |
| 16 | ACTIVE=1, DONE=2, FATAL=3 |
| 24 | Admitted nonnegative signed-low32 public capacity |
| 32 / 40 | Complete committed outer bytes / records |
| 48 / 56 | Absolute last complete record address / aligned record length |
| 64 | Last actually committed filesystem cookie |
| 72 | Number of internal continuations already started |
| 80 | First expected enumeration sequence |
| 88 | Final Linux result; zero while active |
| 96..127 | Reserved zero |

Entry checks bind the original request, current internal request, original
saved-register mapping, current enumeration sequence, outer count geometry and
predecessor adjacency. A malformed or stale binding returns full-width
`-EINVAL` without writes. Begin rejects a valid active or fatal outer state
with `-EBUSY`; a completed state can start another public request after the
original stage and enumeration reuse checks.

The last record's address and length are derived only from the completed
stage prefix after the original replay/authority validation. Address additions
must not wrap, the last record must end at original base plus total output,
and lengths remain aligned and within 24..280 bytes. Later field-plan requests
use continuation mode and the absolute retained predecessor. Record zero of a
new batch therefore writes the preceding batch's last `d_off` before its own
inode, record length, type, name NUL and name body. Intra-batch descriptor order
is unchanged. Padding is never copied.

## Completion, faults and internal failure

The transport interprets only the following exact unsigned actions:

| Result | Next operation |
| ---: | --- |
| 0 | Public call complete; the raw result is published |
| 1 | Invoke original enumeration probe, then call copy again |
| 2 | Invoke original enumeration replay, then call copy again |
| 3 | Stop and retain fatal diagnostics and observed effects |

A finalize call can return 1 for another internal probe. It must not be treated
as an architectural return. No intermediate raw RAX or final-record cookie
publication occurs at that boundary. The ordinary predecessor stores executed
while copying successive records remain part of the required actor order.

An actor fault replays exactly the complete local prefix. The outer result
then includes complete records from prior stages as well. With a nonempty outer
prefix, the final eight-byte store uses the actual replay cookie, including a
first-record fault in a later batch. With no complete record, the public result
is `-EFAULT`. A final address or usercopy-prefix fault publishes `-EFAULT` while
preserving the already committed directory cursor, as in the retained stage
contract. Other usercopy, authority or malformed-provider failures remain
fatal diagnostics and cannot be converted into a successful byte count.

The enumeration sequence is finite. Initial exhaustion refuses with `-EOVERFLOW`
before capture or writes. Exhaustion encountered after a successful committed
stage returns FATAL with reason 8 and full-width `-EOVERFLOW`; it starts no new
probe, performs no final patch, preserves raw RAX and retains the completed
outer prefix and cursor. The transport must stop this partially completed
transaction rather than retrying or publishing a synthetic result.

## Verification and remaining integration

`tools/author_ext2_dir_whole_call.py` deterministically derives the caller from
the pinned complete original copyout. It retains 27 whole original function
bodies byte-for-byte and changes the internal request comparison, field-plan
arguments, replay tail and final publication bookkeeping. It emits 44 HIA
functions without machine-code byte emission or hardware intrinsics.

The independent model is `tests/ext2_dir_whole_call_reference.py`; the bounded
source walker executes the actual HIA function bodies and models only the
three external imports. `tests/test_ext2_dir_whole_call.py` compares every
returned raw/system/owner byte and complete physical model page. Model and
source execution add no native calls or guest executions. Their cases include
65 and 129 records, 6,720 output bytes, exact capacity, a too-small residual,
deleted-record cookie gaps, later-stage user faults, later directory errors,
final-store refusals, stale state and finite-sequence exhaustion. Explicit
provider-fault controls remain distinguished from naturally unmapped cases.

The separate guest-case driver retains the original binary observer protocol.
It consumes actual observed roots after every call and checks public output
against an independent unbounded flat-directory prediction. Its normal stimuli
include the existing real ext2 root and independent valid ext2 images with
cross-slot, cross-byte and deleted-record boundaries. Actual compilation,
stack admission, guest execution and saved readback must retain their own
source and artifact identities.

```sh
python3 -B tools/author_ext2_dir_whole_call.py
python3 -B tests/test_ext2_dir_whole_call.py -v
python3 -B validation/native-ext2-dir-whole-call-20261222/source-model-r1/run.py
```

The saved source/model receipt includes the exact test inventory, before/after
source identities, complete-root comparison volume and an explicitly separate
source mutation control. Its native-call and guest-boot counts remain zero.

Exclusive FD/OFD, immutable image, physical workspace and stable user-mapping
ownership must last through the complete public call. The original page-copy
terminal's masked access footprint remains unchanged. This caller does not
itself acquire that physical lease or select default syscall routing. The
default runtime and complete Linux acceptance retain their separate gates.
