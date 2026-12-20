# Ordinary waitid normal-event Linux reference and graph comparison

This candidate adds an executing-host Linux reference and a separate comparison
against the qualified ordinary three-object normal-step graph. It does not install
waitid in the default kernel. Full Linux acceptance remains HOLD.

The reference and comparison are separate phases. Source preparation, Python
syntax checks, and saved-file inspection are not executions of either phase. A
future successful reference establishes behavior on the actual uname recorded by
that invocation. The source files of pinned Linux 7.3.4 are bound for explanation
and provenance; no pinned kernel is booted by this candidate.

## Fixed normal history

The observer owns exactly one child at a time and has no concurrent waiter. Its
32 cases are the Cartesian product of P_ALL/P_PID, exit bytes
0, 1, 2, 63, 127, 128, 254, 255, and a consuming wait with/without WNOHANG.
Each child first writes a ready token, then blocks on a private release pipe.
Only after both initial nohang observations does the parent release the child.
The child exits through the ordinary Linux exit syscall (60).

| Stage | Child state | Options | Expected Linux observation |
| --- | --- | --- | --- |
| 0 | Blocked on release pipe | WEXITED + WNOHANG | return 0, no event |
| 1 | Blocked on release pipe | WEXITED + WNOWAIT + WNOHANG | return 0, no event |
| 2 | Parent released child | WEXITED + WNOWAIT | normal exit event, remains waitable |
| 3 | Same waitable child | WEXITED + WNOWAIT + WNOHANG | same normal exit event |
| 4 | Same waitable child | WEXITED + WNOWAIT | same normal exit event |
| 5 | Same waitable child | WEXITED, optional WNOHANG | same normal exit event, consumed |
| 6 | Child already consumed | WEXITED + WNOHANG | return -1, errno ECHILD |
| 7 | Child already consumed | WEXITED + WNOWAIT + WNOHANG | return -1, errno ECHILD |

There are exactly 32 children and 256 waitid invocations. P_ALL is used only
inside the independent observer process, which owns no other child. PID values
may be reused by Linux between already-reaped cases; the decoder does not invent
a global PID uniqueness guarantee.

The observer uses a fully allocated 128-byte siginfo_t inside 64-byte prefix and
suffix guards. All 256 bytes are initialized before every call. It writes a full
attempt record before entry and the complete returned allocation immediately
after the return counter, before any assertion. C static assertions bind the
Linux x86_64 LP64 siginfo field offsets. The Python decoder checks those same
offsets against the raw bytes and verifies every normal event's actual PID,
CLD_EXITED code and exact exit byte. All unspecified padding is retained as
evidence; neither zero padding nor unchanged padding is required.

The actual Linux UID and signo are reference observations only. They are not
attributed to the HIA caller, which has no such output fields.

## Bounded process ownership and cleanup

Each case has a four-second alarm. The child is released only by its parent's
private pipe token. If a case fails, the observer first checks waitpid(WNOHANG)
against its sole unreaped child, then signals only that still-owned child and
polls for at most forty 50 ms intervals. It never signals a PID after successful
reaping or ECHILD. Normal success has zero cleanup signals and no remaining
child.

The Python launcher creates a new session for each command, saves the original
argv, cwd, time budget, stdout, stderr, return code and timeout status, and gives
the observer 60 seconds. A timeout or interruption uses at most a three-second
TERM wait and a three-second KILL wait for that command's own session. Partial
records and cleanup failures remain failures. No invalid address, permission
probe, kernel fault, stop/continue event, external process, pidfd, or process-group
selection case is included.

The C observer is compiled as a static ordinary executable using the recorded
host compiler and linker. The exact executable, compiler tools, raw output,
actual uname and all source copies are hashed. The decoder independently checks
the ELF64 machine and absence of a dynamic interpreter. These checks do not
qualify the binary as a pinned Linux guest.

## Three-object comparison

The additional harness imports the immutable component source root explicitly.
Its own source root and the original component root remain distinct. It invokes
the original complete builder verifier, including both provider receipts, exact
object and native text bindings, all relocations, compiler qualification,
source closure, and complete graph stack proof. It does not rebuild or replace
the three objects.

The comparison uses the already measured caller identity:

- Object SHA256:
  8c507ccdae1b596fda78219b6fa447748fe7d35cccda10c287a93177a5ce773e.
- Text SHA256:
  d913102086126a7688adb427dede1e956ece6a569d2564c7221ef097bf64c2c3,
  12,159 bytes.
- Three complete objects, eleven metadata records, four relocations, seven
  exports, 3,616 metadata bytes and 42,496 required graph stack bytes.
- Original native report:
  Git blob 79ddeffba190ce66e7d5c70074b59890f3abec8f,
  119,244 bytes, SHA256
  401324535076f91b4a0e6b8c6228eb54c5d98a395eed31905e9f9ad607204a53.

These facts belong to the prior native qualification. They do not imply that
this new Linux comparison has run.

Each Linux case creates one LIVE logical owner ledger and one work allocation.
The ledger uses the observed parent and child PID, but incarnation and epoch
values are explicitly synthetic protocol tags. Before stage 2, the real original
normal-terminal publish export is invoked on that ledger with the observed exit
byte. The same loaded complete graph is used for publication and every step.

The new harness therefore plans exactly:

- 32 original HIA publication entries;
- 256 normal-step entries;
- 288 total ordinary entries, with no new compiler invocations;
- 512 root reuses across the fixed histories without host resets.

The entire ledger and work allocation persist throughout each case. Repeated
WNOWAIT calls do not rebuild or reset either root. The logical ledger starts at
epoch 10, publication produces epoch 11, and the sole consuming step produces
epoch 12. Subsequent requests use epoch 12. Event epoch remains 11. These epoch
checks are HIA protocol checks, not observations of Linux internal epochs.

All roots have their complete declared extent, an additional tail and both
guards. Input request bytes, complete ledger, public result, tails and guards
are compared exactly. The private 416 work bytes may change according to the
frozen caller contract; their complete actual bytes and transitions are saved
and replayed, but no unspecified private content is prescribed.

A saved replay checks every attempt/return record, complete before/after buffer,
root address and allocation interval, same-root transition, source identity,
tool identity, and full native/reference report. It adds no component or Linux
entries. Native returns are counted before output reads; returned raw bytes are
saved before assertions, including when a later assertion fails.

## Semantic mapping

Linux waitid returns zero on a reported event and places the child PID and exit
byte in siginfo. It does not return the child PID as wait4 does. ECHILD appears
as syscall wrapper return -1 with errno 10; the caller represents that planned
Linux result as -10 inside its public result and itself returns component 0.

The comparison checks all sixteen public words, including headers, disposition,
return-present bit, normalized Linux result, event-present bit, CLD_EXITED code,
child PID, exit byte, encoded wait status, consumed/observation flags, logical
registry/event epochs, and reserved zero. It separately binds these fields to
the saved actual Linux observation and to the logical epoch schedule.

The caller still provides no siginfo structure, UID, signo, rusage, actual
copyout, PID lookup, authenticated process authority, physical task termination,
scheduler wakeup, or default syscall dispatch. Normal blocking at the Linux
observer's stage 2 only synchronizes its own child; it does not qualify the HIA
BLOCK disposition or a kernel scheduler.

## Commands for an explicitly scheduled qualification

First provide the three original source files from Linux commit
7595a62d45ee1a2297eafa5f2ef5d0a45142d84d under a read-only source directory:
kernel/exit.c, include/uapi/linux/wait.h, and
include/uapi/asm-generic/siginfo.h. The helper checks their full sizes, SHA256
and Git blob identities before use.

    python3 -I -S -B tests/linux_waitid_normal_reference.py \
      --linux-source-root /absolute/pinned-linux-source \
      --output /absolute/new-reference-output

Then use the actual qualified component report and its unchanged source root:

    python3 -I -S -B tests/test_task_waitid_normal_linux_reference.py \
      --component-source-root /absolute/frozen-component-source \
      --native-report /absolute/component-native/report.json \
      --linux-reference-report /absolute/new-reference-output/report.json \
      --output /absolute/new-comparison-output

The optional --prepare-only mode needs the saved Linux reference and component
source root but no native report. It computes the 288-entry allocation plan
without calling an export. Either --verify-only REPORT command reads saved
results without rerunning the observer or component.

The new helper, C observer, harness and this document must share one additional
source root. The component source root may be the same directory only when it
is the exact original source context recorded by the native report. No module
ROOT is monkeypatched and no old report is rewritten to accommodate a new path.

## Prior evidence and limits

The scalar admission campaign's 148 Linux checks cover argument rejection and
no-child behavior. They do not cover normal child events or WNOWAIT retention.
The previously retained pinned Linux normal wait4 history covers fork/nohang/
reap/ECHILD and explicitly records waitid_or_wnowait_exercised=False. It may
supply provenance and custody conventions, but cannot count as execution of
the new reference.

The owner observe campaign and the caller's 3,215 native entries remain separate
qualification evidence. This candidate adds an actual normal Linux semantic
comparison only after its own new reference and 288-entry comparison both
complete and pass saved replay. A host release string equal to 7.3.4 alone
never converts the run into a pinned-kernel qualification.

Primary sources:
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/kernel/exit.c
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/linux/wait.h
- https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/include/uapi/asm-generic/siginfo.h
