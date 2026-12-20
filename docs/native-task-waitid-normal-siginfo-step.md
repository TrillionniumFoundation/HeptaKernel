# Ordinary waitid normal-step and siginfo composition

`native_task_waitid_normal_siginfo_step(request, ledger, work)` composes the
unchanged normal-event step with the unchanged six-field siginfo formatter.
It stages both operations privately and commits the live ledger only after
formatting succeeds. This supplies a single ordinary owned-buffer call with a
normal-return preservation contract for the live ledger and both public outputs.

## Exact interface

The released `hepta.hia.program.disjoint.v1` profile uses three roots and six
register words: read-only request96, mutable ledger128 and mutable work1088.
The caller provides stable, fully allocated, disjoint roots and holds exclusive
serialized ownership of the ledger for the complete call. No raw user address
is accepted. All integers below are little-endian.

The request's first64 bytes are the original normal-step request unchanged:
which, upid, options, normal version1, expected registry epoch, parent PID,
parent incarnation and reserved0, each a full64-bit word. The original component
normalizes only the first three scalar fields to their Linux low32-bit values.
The added tail contains composition version1 at64, the externally supplied
child UID at72, and zero reserved words at80 and88. The complete UID must fit
unsigned32; high bits are rejected. The caller does not supply a producer-status
word. This caller records the actual immediately preceding normal-step return.

| Work range | Bytes | Meaning |
| --- | ---: | --- |
| `[0,128)` | 128 | Public original `HIAWID01` result |
| `[128,256)` | 128 | Public x86_64 LP64 siginfo bytes |
| `[256,384)` | 128 | Private staged ledger |
| `[384,928)` | 544 | Private unchanged normal-step workspace |
| `[928,960)` | 32 | Private formatter version/status/UID/reserved context |
| `[960,1088)` | 128 | Private staged siginfo |

The private832 bytes are scratch. Their contents, including an old READY value,
never authorize a result. The public normal record is exactly the original
sixteen-word ABI; it remains separate from the Linux siginfo view.

## Call and commit order

1. Check all exact full-width root lengths. Check the composition tail's version,
   UID range and reserved words. Invalid shapes or tail return component-22
   without stores.
2. Copy live ledger128 to its private stage. Copy all original public siginfo128
   to its private stage so its104 preserved bytes have a concrete origin.
   Initialize formatter context to version1, unavailable status, UID and zero.
3. Borrow request `[0,64)`, staged ledger `[256,384)` and normal workspace
   `[384,928)` and call the original normal-step once. End all three loans.
   Store its actual full64-bit return at work936. A nonzero return is forwarded
   immediately; formatter is not called and no retained result is examined.
4. On current normal-step return0, borrow the new result `[384,512)`, context
   `[928,960)` and staged siginfo `[960,1088)` and call the formatter once.
   End all loans. Forward any nonzero formatter return without publication.
5. Only formatter return0 enters publication. Copy normal-result bytes8..127,
   copy the six4-byte siginfo fields, copy staged ledger128 to live ledger, and
   copy the8-byte READY field last. Return component0. No refusal branch follows
   the first public write. Every copy has fixed, shape-proven bounds.

All normal nonzero returns preserve the complete live ledger and public256
bytes, even when normal-step already consumed the private staged ledger.
This is achieved by deferred live publication; no live-state rollback occurs.
Scratch may change. Request96 is always read-only. Byte copies are not atomic
against concurrent access or hard faults. The external ownership precondition
is necessary; READY is not a lock or a release/acquire synchronization protocol.

## Observable results

A current composition return0 publishes both complete results. The original
normal record's word at offset40 is the planned Linux result, while the
composition return is a component status. Event and WNOHANG no-event records
carry Linux result0. ECHILD carries Linux result-10 and still publishes six zero
siginfo fields. A valid blocking/pending record makes the formatter return-11:
the wrapper preserves public256 and live ledger128 and does not claim a
completed Linux result. The scheduler must be integrated separately.

For a normal event, siginfo fields are SIGCHLD17, errno0, CLD_EXITED1, the selected
child PID, explicit child UID and the exit byte. The wait-status encoding is not
substituted for the exit byte. The six4-byte destinations are offsets0,4,8,16,20,
24 relative to public siginfo. The other104 bytes at `[12,16)` and `[28,128)`
are never destinations of this wrapper's publication copies. Reusing an output
buffer therefore preserves these bytes across successful calls as well.

Only the current complete composition return0 authorizes the new records.
Old public READY/data retained after any refusal must not be consumed as a new
result. Private status at936 is an execution detail, not an alternative public
success channel. WNOWAIT behavior, normal-event selection, stale epoch checks
and consumption semantics come from the unchanged normal-step provider.

## Frozen source and object graph

The composition source identity and complete provider source/ABI identities are
in `compatibility/task-waitid-normal-siginfo-step-abi.json`. It binds normal-step
source `344b3160476c70b63f87a61e517b56ee55fdb322`, ABI
`89b8e785ae0cb1dcd9fcde60e42bed901a2ae3bf`, formatter source
`af30fcc1063dab49c824512259152c631be8d7c0` and ABI
`bbe928a51521ea6bfefb2e43078172aa2a40c9c0`. Both providers remain byte-identical.
The two small64-bit byte helpers reuse the original normal-step implementation,
with only private function names changed. The deterministic source author
reproduces the complete new HIA file and refuses Python optimized mode.

The source-derived graph expects five complete objects: new caller, original
normal-step, original admission, original owner, and formatter. They contain
15 ABI records, six external call relocations, nine total exports and4960
metadata bytes. The new caller contributes three records and992 metadata bytes.
These are source expectations only. A fresh linked graph and complete exported
stack measurement must establish the actual values; old normal-step execution
or stack receipts do not qualify this composition. The unchanged stack gate is
`3 * (bound + 8) + 4096 <= 65536`.

## Required qualification and remaining scope

The source author and source-only checks establish exact bytes, definitions,
control-flow gates, borrow intervals and public mutation footprints. They do not
execute HIA. Next qualification must compile with the released unchanged
compiler, bind whole object and linked text and all metadata, measure the entire
exported stack graph, run actual guarded owned-buffer entries, preserve full
before/after roots and journal actual attempts/returns, and independently replay
all saved evidence. Discriminating ordinary normal-return controls must cover
both producer-status gates, private staging, publication order and preservation.

UID and parent/current-task authority remain external. This component performs
logical ledger changes only; it neither creates nor physically reaps tasks.
It does not provide user copyout, rusage copyout, address/fault handling,
concurrent atomic ownership, PIDFD/group selection, stop/continue/ptrace events
or scheduler block/wake. The default native247 and x32529 routes are unchanged.
The full Linux rewrite remains HOLD. Executing-host Linux comparisons require
their own complete qualification and do not imply a pinned-kernel or guest run.
