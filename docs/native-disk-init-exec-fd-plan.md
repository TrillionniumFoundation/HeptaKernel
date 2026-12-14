# Private exec descriptor transaction planning

## Scope

This is an isolated ordinary HIA component. The default disk runtime still
returns ENOSYS for syscall 59; this component does not change that route and
does not implement or qualify complete execve.

The missing connection is transaction ownership for a live process. The
existing kernel-profile `vfs_exec_image.hepta` already provides bounded ELF,
argv/envp, staged CLOEXEC and mapping publication in a different virtual layout.
The boot-only exec_fetch/prepare/start owners have different side effects and
are not reused as a Linux execve transaction.

This component prepares and revalidates only the descriptor/OFD part, using
private storage. It does not resolve a filename, admit ELF or vectors, copy
user memory, replace mappings, publish descriptors or the executable pin,
select a return frame, or perform an architectural return. Any of those later
steps may still fail; the old process remains intact because this component
never receives a mutable live-state capability.

## Public entries and byte layout

Both exported entries use six machine words and exact roots.

| Entry | Request | Live canonical state | Transaction |
| --- | --- | --- | --- |
| `native_disk_init_exec_fd_plan` | read48 | read9024 | mut18384 |
| `native_disk_init_exec_fd_plan_validate` | read48 | read9024 | read18384 |

Every root must be live, disjoint and exclusively owned for the complete call.
The mutable transaction must also be outside every live image, mapping,
capture and stack reservation when a future runtime integrates it. Ordinary
host execution establishes no such physical provenance.

The 48-byte request contains six LE u64 words: version 1, full syscall number
59, expected current execution epoch, candidate inode 1 or 2, expected
candidate inode epoch, and reserved zero. A high-word alias of 59 is refused.
The candidate inode selection is supplied by a future qualified pathname and
executable admission path; this request does not establish that admission.

| Transaction region | Offset | Bytes |
| --- | ---: | ---: |
| Ready/header words | 0 | 64 |
| Exact request snapshot | 64 | 48 |
| Complete live baseline snapshot | 112 | 9024 |
| Private staged canonical state | 9136 | 9024 |
| Original FD-close request | 18160 | 8 |
| Original FD-close reply | 18168 | 216 |

The eight header words are the ready magic `0x3144465845414948`, version 1,
request bytes 48, canonical bytes 9024, transaction bytes 18384, selected
closure count, the checked next-execution-epoch hint, and reserved zero.
The hint is not an executable-pin update: every staged byte from 768 through
9023, including the complete current pin, remains identical to the baseline.

The FD-close request is the original version-1 u64. Its reply is the original
24-byte status/errno/count header and up to eight ascending
`(fd, original object, next FD generation)` records. All unused reply bytes
are zero.

## Reuse and ordering

The complete `src/vfs_fd_exec_close.hepta` function body is retained. Only
its program profile header and export declaration are adapted for an explicit
ordinary import named `fd_exec_close`. It is compiled with the same released
disjoint compiler as the new coordinator. The import's three disjoint views
are private transaction ranges: request [18160,18168), reply [18168,18384),
and staged descriptor/flag table [9136,9520). No live root is passed mutable.

Twelve existing read-only predicates and their complete call closure are
derived from `src/x86_vfs_exec_io_syscalls.hepta`. Their only adaptations
are a private `xp_` name prefix and narrowing `mutbuf` parameters to
`readbuf`. Operations, constants, effect declarations and ordering remain
unchanged. The ABI records the exact complete original source and provider
body hashes so the strict builder checks this mechanical derivation.

The coordinator performs all root shape checks before payload access, then:

1. Checks the request version, reserved word, candidate range and full syscall
   number.
2. Checks the complete canonical FD/OFD graph and executable pin, including
   exact reference counts and vacant FD sidecar consistency.
3. Compares both requested epochs with the current execution and candidate
   inode epochs.
4. Checks the original graph for any writable OFD on the candidate inode.
   A writer remains ETXTBSY even if that descriptor has CLOEXEC.
5. Checks execution-epoch headroom and only the FD/OFD generations affected by
   the proposed closes.
6. Clears private storage, copies the request and full live snapshot, and
   creates a separate full staged clone.
7. Calls the unchanged FD-close owner only on the private descriptor table.
8. Aggregates closures per OFD, subtracts the total references and increments
   each affected OFD generation exactly once. Surviving aliases keep inode,
   cursor, access and APPEND. A final release clears those four fields.
9. Independently checks every staged FD/OFD field, every preserved inode/pin
   byte, and the complete ordered release reply.
10. Writes the header and writes the ready word last.

An unaffected generation at UINT64_MAX is preserved. An affected FD or OFD
at UINT64_MAX is refused; MAX-1 may advance to a terminal vacant MAX row.
No OFD allocation or same-slot replacement occurs.

The ready word is a sequential ordinary store under exclusive ownership.
It is not atomic publication, a lock, a mapping switch, or an authorization
to skip later preparation. No intermediate-store observation is claimed.

## Refusal and freshness contracts

Wrong root lengths return -EINVAL before accessing payload. Request or
canonical preflight refusal leaves all three roots unchanged. Request and
live canonical bytes remain unchanged on every path.

A preflight refusal also preserves a pre-existing READY word; it does not
invalidate an earlier private plan or authorize its use with the refused
request. The ABI explicitly distinguishes this case.

After private staging has begun, an import or private-result refusal may
leave scratch changes in the transaction, but its ready word is zero. A
nonzero u32 import status maps to -EIO. The original -EOVERFLOW errno is
recognized independently of the import status. The coordinator never treats
a zero import status as sufficient proof of successful semantic output.

| Condition | Full u64 result |
| --- | --- |
| Wrong shape, malformed request, invalid ready header | -EINVAL |
| Unsupported full syscall number | -ENOSYS |
| Bad canonical graph/pin or inconsistent private result | -EIO |
| Requested epoch or captured request/live snapshot changed | -EAGAIN |
| Candidate inode has a writable original OFD | -ETXTBSY |
| Required execution/FD/OFD generation exhausted | -EOVERFLOW |
| Complete valid private plan / valid fresh plan | 0 |

The second export is entirely read-only. It compares all 48 request bytes
and all 9024 current canonical bytes with their snapshots, repeats preflight,
then recomputes the expected header, every staged metadata word, all preserved
inode/pin bytes and the complete release list including unused tail bytes.
It does not merely compare epochs, a saved JSON claim or a checksum.

Validation is not a commit or a concurrency primitive. A future owner must
hold exclusive ownership from the final validation through actual image and
metadata publication. A successful plan may be discarded after any other
fallible preparation without changing the old image or descriptors.

## Required later exec integration

A real exec transaction still needs qualified filename resolution, complete
ELF admission/materialization, actual-runtime argv/envp and startup-stack
construction, executable backing ownership, a mapping publication point, a
coordinated FD/OFD plus executable-pin transition, and a selected raw frame
for the unchanged architectural return path. The old independent fixture's
0x400000/0x600000 layout must not be substituted for the default runtime's
0x40000000 layout.

The existing argument implementation already handles multiple and aliased
strings within a bounded snapshot. This component neither duplicates that
parser nor claims its old fixed-address input can be passed directly to the
default runtime. Invalid argv/envp or ELF must still cause the future owner
to discard the private FD plan, preserving all live descriptors.

The persistent NONBLOCK sidecar at context+119040 is outside the 9024-byte
canonical root. Full-baseline equality here does not bind that sidecar.
A future actual commit must remain inside the complete NONBLOCK begin/end
interval, preserve current bits for continuously live OFDs, clear final
releases, and never restore bits from an old snapshot. Same-slot free-to-new
reuse in that interval remains excluded.

## Completed source diagnostics and remaining qualification

The current source has 31 functions, 140 blocks and 839 operation/terminator
lines. With the existing released disjoint compiler
`f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`,
both caller and full provider compiled twice under empty PATH with identical
bytes and empty stderr.

| Diagnostic artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| Caller source | 47428 | `8469921b5baddbdc105a92c79531c1a93c67472355e9f00b78cc1461181e4134` |
| Caller object | 41616 | `d71157e5b693dc0dbab938519998ba0adf4b24c1b512f123ca73b8cf38035c59` |
| Caller text | 39738 | `0bdded92a67895b67ceb6137bb024085831b953ca38aa1fe86acc434452828b7` |
| Complete provider object | 14528 | `2d00884ac4fb2527592400ba294e13db7a6a2f89486310a5a8bffef3353eb8d4` |
| Complete provider text | 13440 | `79154e4a30c9505c32bb0e3d21d8ea127bc797aec3226c7a218e0590c5b7d514` |

The unchanged native capacity-24 gate admitted the two-object graph with
four ABI records and one import relocation, code zero. Exact original objects
were sealed for linking. The unchanged stack Analyzer measured the complete
linked exports and reachable provider helpers:

| Export | Native bound | With outer return | 3x + 4096 required |
| --- | ---: | ---: | ---: |
| Prepare | 10216 | 10224 | 34768 |
| Validate | 9528 | 9536 | 32704 |

Both fit the unchanged standalone 65536-byte policy. These are component
diagnostics, not the eventual complete syscall callback stack proof.

At the initial source checkpoint there had been **zero component entry calls,
zero guests and zero actual image replacements**. The dedicated strict
build/readback wrapper and complete legal-buffer host campaign are now authored;
their execution remains pending. The earlier compilation/gate/stack diagnostics
do not substitute for these complete report-producing commands.
No failure injection, protected-memory probe or altered machine-code
execution was performed. All existing runtime, compiler, lock, provider and
fixed-stack files are unchanged. Full Linux acceptance remains HOLD.
