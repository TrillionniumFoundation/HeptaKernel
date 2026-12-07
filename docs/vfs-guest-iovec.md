# Native HIA readv/writev over the bounded RAM file graph

`src/vfs_iovec.hepta` supplies the native x86-64 vectored I/O import and transfer
plan for syscall 19 (`readv`) and 20 (`writev`). The new guest profile connects it
to the existing canonical inode/OFD owner and RAM transaction. Both PC and Q35
have executed the complete 99-call mixed sequence through the qualified native
initial entry and full-register user return.

This closes a specific missing vectored-I/O path in the finite RAM model. Full
Linux acceptance remains **HOLD**. The entry capture, fixed transport, platform
bootstrap and test observation still contain assembly; `all_target_code_hia` is
false. This profile is not a claim that all mapped task addresses, file types,
or all Linux vectored-I/O variants are supported.

## Behavior and publication

The HIA canonical owner first makes a read-only scalar plan with count zero to
validate the FD and its open mode. This admission does not move the cursor,
increment generations, publish a write, or touch the iovec table. The iovec owner
then imports the captured table in the order documented in
[the fixed Linux source audit](vfs-iovec-source-order.md).

The owner preserves the unsigned 32-bit import count, the Linux limit of 1024,
zero-count pointer avoidance, length-word-before-base-word access, signed length
checks after both fields, and the separate data-address range pass. A single
vector clamps to `MAX_RW_COUNT` before its range check; multiple vectors check
their original ranges before saturating the total at `0x7ffff000`. Cursor
overflow uses that full logical total before append chooses the inode's end.

Only the reachable prefix is sent to the existing scalar RAM transaction. A
fault before the first required data byte returns `EFAULT`. A fault after a
positive prefix returns that prefix's count and publishes its bytes/cursor.
Import failures transfer nothing. EOF can stop a read without touching a later
low, inaccessible data address, after all import-time checks have completed.
The finite backing capacity similarly ends a bounded write; that capacity is a
profile limit and is excluded from Linux file-size equivalence claims.

Each positive operation publishes once through `vfs_open_owner.hepta`, so it
retains the existing shared OFD cursor, inode identity, append, generation, and
whole-transaction checks. A later fault does not turn prior progress into a
rolled-back error. Zero-length and EOF operations preserve the entire canonical
state and user page.

For `readv`, scatter first writes a private preview. The second HIA pass
recomputes the output plan, binds every plan byte including padding, validates
the RAM receipt, and then reads the imported vector copy while scattering. A
destination can overlap another destination or the original iovec table without
changing later imported vectors. The canonical scalar owner validates the RAM
transaction before the preview is copied to the owned user page. A corrupt RAM
payload can change that private preview, but the canonical owner rejects it
before either the canonical state or actual user page is published.

Request, plan and captured/preview page buffers are owned, stable and pairwise
nonoverlapping. Shape checks validate extents, not pointer nonalias or mapping
ownership. The guest adapter uses dedicated supervisor spans; overlap among
iovec destinations or with the table inside the user page remains supported.

The fixed adapter respects the existing native copy primitive's 4120-byte limit:
it transports the 4216-byte owner plan as 96 plus 4120 bytes, and the 4128-byte RAM
reply as 32 plus 4096 bytes. The first real guest attempt exposed this adapter
limit; its failing raw evidence remains in the validation directory.

## HIA interface

The Core entry is exported as `f0` and renamed to `gopen_iov_f0` when linked. It
takes three pointer/extent buffer pairs: request, plan, and captured user page.
The signed interpretation of its `u32` return is zero on successful planning or
validation, a Linux error on phase-zero admission failure, and `-EIO` on malformed
internal input or phase-one disagreement.

The request header contains ten little-endian 64-bit words:

| Offset | Meaning |
| --- | --- |
| 0 | Phase: zero plans, one validates and scatters privately |
| 8 | Operation: zero reads, one writes |
| 16 | User iovec pointer |
| 24 | Raw syscall count, normalized to its low 32 bits during import |
| 32 | Captured user-window base |
| 40 | Original shared OFD cursor |
| 48 | Effective position from the admitted scalar owner |
| 56 | Inode size |
| 64 | Existing status flags: zero or `O_APPEND` |
| 72 | Existing OFD generation |

Phase zero requires exactly 80 request bytes. Phase one requires 4208 bytes: the
same header with phase one, followed by the existing 4128-byte RAM reply. The
plan is exactly 8256 bytes and the captured user buffer exactly 4096 bytes.

| Plan extent | Meaning |
| --- | --- |
| 0–63 | Logical total, selected prefix, normalized count, operation, partial-fault flag, window base, original cursor, effective position |
| 64–4159 | Imported native iovec pairs, followed by zero padding |
| 4160–8255 | Gathered write prefix followed by zeros; all zeros for reads |

The 4096-byte table snapshot can contain at most 256 complete vectors. Counts
through 1024 are still walked in order until a table access fails; there is no
invented eight-vector or 256-vector `EINVAL` policy. The planner recomputes an
equivalent output plan, rather than requiring identity of irrelevant input
bytes or ignored high count bits. Phase one does not write the plan, and does
not modify the private user page until all plan and receipt checks pass.

## Actual qualification

The retained results are in
`validation/vfs-iovec-20261207/`; each report records the actual source and
object hashes. The guest runtime/source candidate is
`ee83d2e5934cdc4a1bc7ce57368ace7675469fc2`.

| Executed evidence | Result |
| --- | --- |
| Native composition against a separate full-state model | 95 directed and 350 deterministic randomized cases passed |
| Raw Linux readv/writev oracle with actual `PROT_NONE` guards and memfd files | 82 calls matched return, cursor, complete file and complete user page |
| Native plan/context corruption and shape checks | 16,555 checks passed |
| Separate processes with protected request, plan and user buffers | Six passed |
| Independently compiled native mutations | Six detected |
| Mixed raw Linux sequence, with all live cursors, modes, CLOEXEC flags and both inode contents checked after each call | 87 calls matched |
| Actual PC/Q35 positive execution | 99 genuine syscalls on each machine |
| Four compiled and four transport controls, on both machines | All 16 executions reached their exact predicted refusal or user mismatch |
| Complete native return and state/page observations across the 18 guest runs | 320 full frames and complete before/after state/page pairs matched |

Each return checks all 15 captured GPRs, the complete 20-word constructed frame,
the actual return RIP/RSP and flags, supervisor CS/SS, interrupt masking, and
the owned supervisor stack. The actual CPL3 witness checks every preserved GPR,
RCX, R11, RSP and the stack guard. Every positive/control endpoint is a precise
CPL3 `UD2` with its exact RIP, RSP, vector, error and 15 GPR values; a generic
crash does not count as detection.

The four guest source mutations discard a positive prefix, admit a negative
length, omit gather bytes, or omit scatter stores. The four transport controls
damage plan padding, damage a RAM reply byte, damage private RAM work, or omit
publishing the preview. Every completed call additionally retains all 8992 bytes
of canonical state before and after, and the entire 4096-byte user page before
and after. All nine images' private transport buffers were independently checked
as disjoint spans wholly inside owned supervisor memory.

The Linux source-order target is the repository's fixed 7.3.4 source commit. The
actually executed host oracle was Linux **6.18.64**, and its full uname is retained.
The independent native review checked the source/model boundaries and rehashed
the ten original native report inputs; it added no native or QEMU execution count.

## Scope and reproduction

The profile remains a single exclusive owner, eight FD/OFD slots, two RAM inodes,
4096 backing bytes per inode, one captured user window, and ordinary native
x86-64 regular-file operations. It assumes four-level user-address bounds, no
LAM, stable mappings during the syscall, and the existing owner/epoch contract.
It does not cover allocator failure, other file types, concurrency, signals,
asynchronous I/O, `preadv`/`pwritev` or their v2 variants, or five-level paging.

The fixture treats addresses outside its sole I/O snapshot as unavailable to
these syscalls, including addresses used by other fixture mappings. The Linux
oracle uses actual inaccessible guard pages at that boundary. The observations
therefore qualify this one-window contract; they do not establish general
copy-to/from-user over every mapped address in a task.

With the separately locked Core, kernel and user-frame compilers and locked QEMU
10.0.13, run:

```sh
make test-vfs-iovec-native HEPTA_COMPILER=/path/to/native-compiler
make test-guest-open-iov-native-return \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_KERNEL_COMPILER_DIR=/path/to/kernel-compiler \
  HEPTA_USER_FRAME_COMPILER_DIR=/path/to/user-frame-compiler \
  QEMU=/path/to/qemu-system-x86_64
```

The targets are defined in `tools/vfs_iovec.mk` and included by the main
Makefile. The dedicated workflow invokes the same drivers directly. Local qualification is not a claim
that a queued CI job has run.

## Main integration repeat

The main candidate based on `fcaf75f` repeats both formal Make targets in a
fresh worktree without an initial `build/` directory. Both commands exit zero.
It reproduces 95 directed/350 randomized native cases, 82 actual host Linux
calls, 16,555 corruption/shape checks, six protected processes, six compiled
mutants and all 18 PC/Q35 guest runs with 320 complete return/state/page pairs.
The two positive guests exit 45 and the sixteen controls exit 35 at the exact
qualified CPL3 endpoints. The host comparison remains actual Linux 6.18.64;
the source-order audit is pinned Linux 7.3.4.

All 105 original frozen inputs match, and 108 frozen inputs including the
executed Make recipes/workflow are reread. The native Make target now creates
its build directory through an order-only prerequisite. Twelve recorded
preprocessing comparisons against the actual main parent preserve six existing
profiles in legacy/native variants; these add no guest execution credit.
`validation/vfs-iovec-20261207/main-*` retains complete repeated originals,
independent archive readback, and the post-reset recovery binding. No result
was inferred from an uncollected execution, and CI execution is not claimed.
