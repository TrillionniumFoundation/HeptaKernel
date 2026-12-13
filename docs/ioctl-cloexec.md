# Bounded FIOCLEX and FIONCLEX descriptor flags

The owned syscall frame implements `ioctl(fd, FIOCLEX, arg)` and
`ioctl(fd, FIONCLEX, arg)` for its resident regular-file descriptors. The commands
set and clear the selected descriptor's `FD_CLOEXEC` bit. The argument is ignored,
including null, protected, high-alias and noncanonical values.

## Implementation boundary

The HIA frame recognizes the low 32 bits of the ioctl command and uses the
existing `vfs_dupfd_syscalls` provider's inherited `F_SETFD` path. It borrows three
roots: the 128-byte saved request, a 96-byte reply at the start of staging, and the
8,992-byte canonical descriptor/OFD/inode prefix. The 32-byte execution-pin tail
is outside that last loan.

The private request temporarily contains syscall 72, command 2 and argument 1 or
0. The complete original syscall number, command and argument words are restored
before publishing any result. The original saved registers are never changed.
The ordinary provider returns a structural `u32` status and a distinct full-width
syscall result in reply word zero. Structural failure maps to `-EIO`; successful
structural admission preserves the complete `u64` reply, including any errno.

| Input or outcome | Result and effect |
| --- | --- |
| `FIOCLEX` (`0x5451`), live descriptor | Return 0; set only that fd's flag to 1 |
| `FIONCLEX` (`0x5450`), live descriptor | Return 0; clear only that fd's flag |
| Repeated set or clear | Return 0; the flag remains at the requested value |
| Closed or out-of-range low32 fd | Return `-EBADF`; preserve descriptor state |
| Selected descriptor representation malformed | Retain the owner's internal `-EIO` refusal |
| Other ioctl command | Continue through the existing FIONREAD/ENOTTY route |

Alias descriptors share an open-file description but have independent descriptor
flags. Neither command changes another fd's flag, an OFD cursor or status flags,
inode data, user bytes, the pathname packet, copy plans, or staging bytes after
the 96-byte reply. Neither command calls the copy planner or physical transfer
terminal. Access mode adds no read or write permission requirement.

The existing owner validates the selected descriptor fields. It does not inspect
the entire OFD graph for `F_SETFD`; the adapter adds no such validation. Tests that
alter unrelated internal fields exercise that retained ownership boundary and
are not claims about states that Linux exposes to applications.

## Standalone native qualification

The first accepted standalone campaign executed 734 caller invocations:

- 668 invocations reached the actual unchanged descriptor or FIONREAD provider.
- 26 controlled import invocations distinguished structural status from the
  full64 reply, including preservation of a reply containing `-95`.
- 40 malformed-frame, root-shape or stopped-process controls returned before an
  owner call.

The real-owner paths included 430 successful descriptor commands, 116 `-EBADF`,
100 `-ENOTTY`, ten internal `-EIO` refusals, and twelve retained FIONREAD calls.
Every invocation compared complete guarded roots. The campaign compared
93,317,824 root bytes and retained all raw before/after arrays as 860 compressed,
hash-deduplicated blobs representing 64,700,128 logical bytes. An independent
review replayed all 734 saved root triples and rechecked native text bindings.

The retained generic caller's 582-call campaign and the 381-call FIONREAD
campaign also passed against the new caller. Those are separate regression
results; their counts are not added to the 734 feature cases.

The new scalar import uses the exact existing 87,624-byte native object with
SHA-256 `5b561d3ddf3c082236364de3526eff9d39f89431f5443addefe718cb1f1380ae`.
An actual ordinary gate admission and link passed with 21 objects, 31 ABI records,
ten relocations, and the unchanged capacity of 24. All 17 ordinary caller imports
bound to that graph. This graph admission does not qualify a whole runtime image.

## Independent Linux observations

The separate collector in `tests/linux_owned_cloexec_reference.py` records raw
ioctl results, target and alias descriptor flags, backing memory, file bytes,
stat records and cursor observations. Its published reference base is
`4c256a80a2b06d8e8f7c7e7e3de0508714319570`.

The native campaign compared 162 resident-compatible fixtures against the
actual accepted host, pinned PC and pinned Q35 observations. It rebased numeric
descriptor identities to resident slots. Sixty reference setups, representing
84 calls per Linux execution, use `O_NONBLOCK` and are excluded because that
setup exceeds the resident graph's status-flag contract. Native host arrays do
not execute Linux page permissions; protected-address behavior needs guest tests.

## Qualified desktop runtime

The fresh desktop build contains 81 native objects and 369 frozen inputs.
Its 2,399,056-byte image has SHA-256
`c6247b9318e0e76a0a75e20504c18c89108d57724eee80b42d0d18ae9250c609`.
The frame is the exact 120,136-byte standalone object:
`3588df71bded023f2f7b497aaa6df87962b9009fc55473b51998b5f91fb3f569`.

Four 43-call programs ran on both PC and Q35: eight boots and 344 completed
returns. They include 96 ioctls, 64 FIOCLEX/FIONCLEX calls, 48 successful flag
commands, 24 EBADF and 24 ENOTTY returns. All four target/alias flag seeds,
read-only/write-only/read-write/append modes, repeated commands, independent
high fd/command/syscall aliases, closed-fd precedence and descriptor reuse
are covered. There are 128 explicit F_GETFD observations.

Forty-eight selected effects are compared against three actual Linux campaigns,
giving 144 comparisons; this is not complete fixture equivalence. The new
desktop Linux reference separately executed 246 host and 492 pinned ioctl
calls and reread all 738 observations. The native campaign retains its original
separately preserved reference. These execution counts are not merged.

The guests cover ignored PROT_NONE and noncanonical arguments. Null arguments
are covered by native controls, not an additional null guest case. Per-call
flags come from F_GETFD records. Complete state/context and owned pages are
checked at the final stop; native before/after root comparisons are separate.
All 55,040 return-record bytes, 640 intermediate snapshot bytes, and all 396
source inputs/snapshots, runtime, tools, reference and disk identities are
reread. No result is injected into live guest memory.

The synchronous one-BSP stack proof is PASS: maximum 20,032 bytes, required
64,192 bytes, configured 65,536 bytes, and 45,504 unused bytes relative to the
maximum. It adds no scheduling, interrupt-nesting or SMP qualification.

## Report and driver corrections

The ordinary-graph summary is copied from the actual verified native closures
and checked against them: `[32,8,4,2,1,21,2,3,5,5]`. The prior summary retained
20 for usercopy and omitted the admission closure. Recursive native verification
still precedes the equality check; existing object/ABI/relocation limits and
gate capacities are unchanged. Two calls to the real verifier reject a stale
usercopy count and a missing admission closure after those native checks.

After full native/ABI preflight, the driver retains only image identity,
physical binding, image-freeze timestamp and artifact manifest, then drops the
larger temporary native data and collects unused Python objects. Every later
consumer was independently reviewed. Both final complete
`ordinary.verify_inputs(report)` calls remain intact. A separately hash-bound
observer records actual RSS before projection and after collection. Its raw
measurements are retained with the private evidence. It changes no workload, comparison,
timeout, result or native input. The earlier SIGKILL cause remains unknown.

## Evidence boundaries

The 734 feature, 582 generic-caller and 381 retained-FIONREAD invocations remain
1,697 distinct previously accepted native caller executions. The desktop
campaign adds zero reruns to them. Reuse binds exact caller/provider object
bytes; fresh linking, stack checks, Linux reference executions and eight
HeptaKernel boots are counted separately.

Incomplete temporary-host SIGKILL attempts have no suite PASS credit. The r3
campaign with the summary defect is historical. Corrected r4 was observed PASS,
but its full raw originals were lost in the next workspace reset. Summaries
have not been substituted for those lost originals. Current accepted runtime
evidence is the fresh desktop campaign, without adding earlier boots to its
eight-boot count.

Make provides `test-disk-init-ioctl-cloexec-caller`,
`test-disk-init-ioctl-cloexec-runtime` and
`test-disk-init-ioctl-cloexec-prepare`. The first two use
`DISK_INIT_CLOEXEC_REFERENCE_REPORT`; component paths resolve through semantic
report roles after building. CI collects the locked Linux reference before
caller/guest tests. Artifact upload definitions were not expanded and no new
focused/raw directory was added. Existing runtime artifacts may contain changed
machine code.

Complete source/raw evidence is preserved separately from the public compact
summary. O_NONBLOCK setups remain excluded from this increment. General ioctl,
execve close-on-exec consumption, scheduling, SMP and the full Linux rewrite
remain open.
