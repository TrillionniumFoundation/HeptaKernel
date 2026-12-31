# Bounded native x86-64 ppoll with zero time and no signal-mask change

<!-- SPDX-License-Identifier: GPL-2.0-only -->

This is a **source candidate**, not a native, guest or default-kernel result.
It adds the standalone `native_vfs_ppoll_zero_v1` entry and an unapplied
same-object VFS dispatcher patch. All existing poll0 sources and qualification
records remain separate. The source baseline is HeptaKernel commit
`0dea86b53cc54d9827ccad09a6e79514a98be7e2`; the provider dependency incorporates
the separately recorded poll0 SSA naming repair. No compiler gate is relaxed.

The supported operation is Linux x86-64 syscall **271**, with a non-NULL,
captured `struct __kernel_timespec {0, 0}`, a NULL signal-mask pointer and a
bounded array of ordinary-file descriptors. A NULL timeout, a valid positive
timeout or a non-NULL signal-mask pointer returns full-width `-ENOSYS`.
Those cases are not implemented waiting or signal operations.

## Fixed original source and real argument positions

The [Linux source lock](../compatibility/native-x86-vfs-ppoll-zero-v1-linux-source-lock.json)
retains 19 complete original files and 30 exact regions from
[Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d](https://github.com/gregkh/linux/tree/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d).
Their SPDX notices and original bytes are preserved. This is a semantic source
set, not a compilable complete Linux syscall dependency closure or original-C
oracle.

The signature and order come from
[fs/select.c](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/select.c).
The native argument mapping comes from
[syscall_wrapper.h](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/arch/x86/include/asm/syscall_wrapper.h).
The saved 128-byte request is established independently by the existing
[frame capture](../src/x86_vfs_syscall_frame.hepta),
[request normalizer](../src/x86_linux_syscall_request.hepta) and retained
[register-store fixture](../arch/x86_64/vfs_guest_io.inc.S).

| Meaning | Native argument/register | Saved byte offset | Interpretation |
| --- | --- | ---: | --- |
| Syscall number | RAX | 0 | Standalone requires normalized 271 |
| Pollfd pointer | Argument 1 / RDI | 24 | Full 64-bit pointer |
| Number of records | Argument 2 / RSI | 32 | Unsigned low 32 bits |
| Timespec pointer | Argument 3 / RDX | 40 | Full 64-bit pointer |
| Signal-mask pointer | Argument 4 / R10 | 64 | Full 64-bit pointer; NULL only |
| Signal-mask size | Argument 5 / R8 | 48 | Full 64-bit size_t; ignored for NULL mask |
| Unused register | R9 | 56 | Preserved and ignored |

Capture order is not syscall argument order. In particular, the mask is not
at byte 48. The existing boundary sign-extends the syscall number from low 32 bits;
it does not truncate pointer arguments. The direct leaf deliberately expects
that already-normalized number.

The user timespec occupies 16 bytes: signed 64-bit seconds at 0 and signed 64-bit
nanoseconds at 8. On the selected native x86-64 path,
[get_timespec64](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/time/time.c)
does not discard high 32 nanosecond bits. The
[original validity predicate](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/linux/time64.h)
rejects negative seconds and unsigned nanoseconds greater than or equal to
one billion. This is the ordinary predicate, not the stricter maximum-ktime
predicate. A valid nonzero timespec remains unsupported here.

## Leaf interface and admission order

The [ABI contract](../compatibility/native-x86-vfs-ppoll-zero-v1-abi.json)
uses the existing ordinary disjoint profile:

```text
(request:readbuf[128], user:mutbuf[4096], state:readbuf[8992]) -> u64
```

Each view lowers to a pointer and unsigned 64-bit length, for six physical words.
The result is the entire unsigned 64-bit encoding of the Linux-style signed-long
return. No observer may mask high bits. The mutable user capture is exclusive
and disjoint from both borrowed read-only captures.

Admission is ordered as follows:

1. Require all three exact capture lengths before any payload read. A bad
   shape returns `-EIO`.
2. Require normalized syscall 271; otherwise return `-ENOSYS`.
3. Read the complete timeout pointer. NULL denotes an unsupported infinite
   wait and returns `-ENOSYS` without user or state payload access.
4. Admit all 16 timeout bytes within the captured virtual page
   `[0x600000, 0x601000)`. An unavailable captured span returns `-EFAULT`
   before reading either field.
5. Read both fields. Invalid values return `-EINVAL` before checking the
   mask or record count. Valid nonzero values return `-ENOSYS`.
6. Read R10 at byte 64. A non-NULL mask returns `-ENOSYS` without following
   that pointer. With a NULL mask, ignore every bit of R8/sigsetsize, following
   the early return in
   [set_user_sigmask](https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/signal.c).
7. Narrow nfds to unsigned low 32 bits. More than 512 records returns `-ENOSYS`;
   this is page capacity, not RLIMIT_NOFILE or the eight-slot FD table limit.
8. Zero records returns 0 without consuming the pollfd pointer or state
   contents. The timeout has nevertheless already been read and validated.
9. For positive counts, admit the entire pollfd span, validate the full
   existing FD/OFD/inode graph, then publish only each two-byte revents field.

An invalid internal graph returns `-EIO` before any store. The bounded
`-EFAULT`, shape/state and capacity refusals do not claim full Linux
fault timing or behavior at otherwise valid addresses outside this one page.

## Poll results and overlapping input

Pollfd layout and semantics are inherited from the fixed poll0 provider:
signed 32-bit fd at 0, 16-bit events at 4, 16-bit revents at 6, stride 8.
Negative descriptors produce 0; a closed or out-of-range nonnegative descriptor
produces `POLLNVAL` even when events is 0. Live ordinary files produce
`events & 0x145`, independent of EOF and access mode. Every nonzero record is
counted separately, including duplicate descriptors.

The timespec is captured before any revents write. It may overlap the array.
The original zero-timeout finish path performs no independent timespec
writeback, so an overlapping revents byte is not subsequently cleared.
Hand vectors include both full-record and unaligned overlap cases, as well as
a 512-record full-page case whose final 16 bytes form the zero timeout.

This is not concurrent or faultable user memory. Linux equivalence is
conditional on the actual process limit admitting nfds, no pending signal or
preexisting signal-restore action, stable ordinary-file objects with default
poll readiness, accessible captured memory and no allocation failure.
No task signal mask, restoration flag, resource-limit value or scheduler
state is fabricated from the VFS owner.

## Same-object integration candidate

The production patch has two exact prerequisites: repaired poll0 dispatcher
blob `0995ecdad841107b4f1ab7f003ea6b360c37a9ac` and VFS builder blob
`cca3b93588a95dae78a3adcd703f7a8b3b5d15db`. It cannot be applied directly to the
unintegrated dispatcher at the baseline commit.

The patch adds one branch for syscall 271 and one entry function to the same
VFS object. The entry reuses the ten existing poll0 private helpers, which are
byte-identical to the standalone ppoll helpers after the private-prefix
substitution. Its borrowed request and state views remain read-only; the
existing mutable user owner supplies the writable revents slice. The three
loans end in reverse order. The object imports and exported production
dispatcher interface stay unchanged. There is no added runtime object or new
foreign-call interface.

The accompanying builder change records this bounded syscall and its
limitations. It changes neither compiler selection nor ELF, link, ownership,
execution or guest gates. The exact forward and inverse text transforms are
retained in
[the production source delta](../compatibility/x86-vfs-ppoll-zero-v1-production-source-delta.json);
[the unified patch](../compatibility/x86-vfs-ppoll-zero-v1-production.patch)
is an unapplied delivery artifact.

The author checker accepts exactly three coherent source states: the original
unintegrated pair, the repaired poll0 pair, or the complete ppoll candidate pair.
The original state is reported as a missing poll0 prerequisite. With the
repaired pair present, the checker reconstructs the proposed whole objects in
memory; with the ppoll pair installed, it also verifies the inverse transform.
Mixed pairs or changed bytes are refused. Its optional
`--require-integrated` flag requires the final exact pair; even that result is
a source binding, not evidence that the production entry was compiled or run.

## Independent hand vectors and model

[The case source](../tests/x86_vfs_ppoll_zero_v1_cases.py) contains explicit
manual expected returns and complete owner images, together with a separate
byte-level model. The manual expected values are not obtained by calling that
model. The model computes the result and complete final owners from its actual
input owners, then the future source check compares the two.

The prepared definitions cover argument widths and ordering, empty arrays,
positive and NULL timeouts, invalid signed timespec fields, every class of
NULL-mask size, high-only mask bits, negative and closed descriptors, duplicate
descriptors, ordinary events, whole-graph corruption, unaligned and terminal
spans, the full 512-record page and timeout/revents overlap. Zero-count and
early-refusal vectors distinguish the request, user and state payloads that
may actually be read. Raw NULL-pointer definitions are restricted to invalid
capture shapes that must refuse before any payload access; they are not
accepted full-shape NULL inputs.

A retained-owner sequence has nine prepared transitions. It preserves the
prior FD/OFD/inode transitions and adds timeout and signal-mask changes.
Only explicitly listed caller updates may occur between steps. A later native
observer must carry the actual returned owner from its preceding call and
compare every byte; replacing that owner with the model projection would not
satisfy this contract. The source self-check's model projection is clearly
separate from such an observer.

Protected definitions use the existing
`views_with_inaccessible_payload` field. They declare where a later guarded
native observation may deny payload access. No guard mapping, library call or
native observation has been performed for this ppoll candidate.

## Source checks and execution boundary

The following are commands for the root operator's future first source check.
They have not been run during this preparation:

```sh
python3 -I -B WORKTREE/tools/author_x86_vfs_ppoll_zero_v1.py \
  --root WORKTREE --check

python3 -I -B WORKTREE/tests/x86_vfs_ppoll_zero_v1_cases.py \
  --root WORKTREE --check-sources --report FRESH_OUTPUT/model-report.json
```

The first command uses only standard-library file, hash and text operations.
It checks the complete Linux originals, selected regions, request-layout
sources, exact ABI and leaf derivation, source-state pairing and unchanged
inputs. Its text-level SSA name check supplements the actual compiler; it does
not replace it. The second command performs the independent manual/model
comparison and writes only a fresh report. It does not execute HIA or Linux C.

When the production source candidate has been deliberately installed in an
isolated checkout, the first command may additionally receive
`--require-integrated`. That option only tests the exact source state.

This preparation includes source text and immutable Git byte readbacks.
Its observed counts are zero for Python execution or AST parsing, model or
test execution, source-VM observations, compiler processes, library loads,
native targets, static decoders and guests. Pure JavaScript comparisons of
the authored text, JSON identities and patch geometry are preparation checks.
There is no original-C syscall translation unit and no claim of a differential
C campaign.

## Remaining acceptance work

This candidate still needs its first source checks, the qualified compiler's
ordinary disjoint lowering, real independent native observations and saved
observation replay. Native qualification must preserve full-width returns,
complete owner bytes, actual retained state and the stated protected access
boundaries. None of those results can be inferred from the existing poll0
campaign.

Production acceptance additionally needs the complete existing VFS object
build and guest chain, plus evidence that the outer syscall capture and
admission route syscall 271 to this object in the selected runtime. This
source package does not update a default runtime, syscall coverage status,
whole-kernel readiness or SMP readiness. Full Linux acceptance remains
`HOLD`.

General ppoll waiting, signal-mask installation/restoration, signal
interruption and restart, scheduler registration, task resource-limit
enforcement and faultable concurrent user memory remain outside this bounded
entry. They require actual task and architecture state rather than values
invented from this VFS capture.

## Retained preparation

The source manifest binds every new ordinary file, including all 19 preserved
Linux originals, and separately lists the two unapplied production candidates.
The source history retains the earlier unexecuted draft, the inherited poll0
SSA issue and its exact naming-only repair, the source-lock scope correction
and the final preparation checks. Existing poll0 observations and its first
failed compiler attempt remain owned by their original campaign. They are
neither overwritten nor counted as ppoll execution.
