# f11 post-CAS tail: source stage

This packet contains a new, independently bound checker for the fixed `f11`
post-CAS tail. Its status is **SOURCE_ONLY_NOT_RUN**. The execution environment
was offline during this stage. No local preparation, Python syntax/AST pass,
new tail-checker call, old method call, compiler call, target execution or guest
run is claimed.

The intended conditional relation starts at text offset **19816**, immediately
after normal completion of the preceding `LOCK CMPXCHG`. It covers the two
ranges **[19816, 19922)** and **[19962, 20002)**: 27 saved instructions and
146 bytes. The separate invalid-return range [19922, 19962) is excluded.
The original complete f11 raw decoder already observed these bytes; the new
symbolic tail relation and its six refusal controls have not been run.

## Fixed source and original data

The full HIA module is `d4de068775008199b30699cd89f756220d5b8f6a`;
its f11 function is the complete 2,657-byte span at source offset 22640,
`8bba145527f2972924150e4f396132d20e67c4b9`. The full 73,120-byte
stack object is `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`.

The new checker binds the complete 1,119,459-byte f11 raw report
`8b58ec397e5e4be45fb1469dbef28a812cda8928`, the original
`2198e4` exit-zero receipt
`57153152d32e6a99458e7fcafa4c3374e9b594d4`, all 1,272 stdout
bytes, and the complete empty stderr. The original decoder was invoked once.
This packet does not invoke it again.

The new binding also reads the complete original c7ef decoder source as data and
the original frozen launch `7b8b657939fd55a530e25f804f5013dd1cfdd96c`.
That launch's historical `PREPARED_NOT_INVOKED` status is unchanged. The
separate 5715 receipt carries the actual original outcome. The checker requires
the actual command and original input set to match that frozen launch,
successful original termination, and absence of the original failure marker.
It independently joins all 334 saved raw records to the fixed object before
selecting the tail. It does not adopt the original decoder as a semantic proof.

## Exact written entry interface

The [tail interface](tail-interface.json) is a sufficient conditional contract,
not an observation of actual hardware or a proved entry state.

| Component at 19816 | Required symbolic value |
| --- | --- |
| RAX | q, an arbitrary u64 value read at this atomic event |
| RBP / RSP | P / P - 1712 |
| [P - 1040, P - 1032) | e, the same expected value used by the primitive |
| [P - 8, P) | Preserved external output pointer |
| [P, P + 8) | Preserved saved caller BP |
| [P + 8, P + 16) | Preserved incoming return address |
| RCX / RDX | Forgotten until a covered instruction writes them |
| CF, PF, AF, ZF, SF, OF | Unknown at entry |

The complete f11 activation/control interval is **[P - 1712, P + 16)**.
This function has no helper CALL. No f12 2,224-byte frame or nested
[-4432,16) activation is carried into this proof.

The named source values use the full source declaration order, 16-byte stride
from P - 32. The expected word is at -1040, desired word at -1056,
seen at -1072, match at -1088, ok at -1104 and retry at -1136.
The excluded invalid variable at -1120 is still counted, so the final retry
slot is not shifted. Padding and tail result cells are not assumed initialized;
the tail must write every result cell before reading it.

The eight bytes of the atomic cell S, the external output qword, admitted code,
inputs and the complete activation/control interval retain explicit physical
nonaliasing and private-ownership premises. Different virtual addresses do not
prove physical disjointness. Address arithmetic, lifetimes, translations,
permissions and every claimed normal instruction completion remain premises.
CET shadow-stack is disabled in this model; its additional memory/control state
is not silently omitted from an enabled configuration.

The earlier f11 pre-atomic packet
`410d9bec8a53ec1238d550f8727f6b95661496db` remains source-only.
No actual pre-LOCK result is adopted by this tail stage. A later composition
must separately bind RDX=a, RAX=e, RCX=d, the preserved expected slot and all
control/ownership state at the primitive boundary.

## Conditional primitive and proposed tail result

The written normal CMPXCHG/MFENCE ISA premises are retained by reference to
the separately frozen primitive note
`522a4eeb8b7ab77b69f53dd2760ffa20f61b7c65`, with f11-specific
evidence and geometry in the new interface.

For normal CMPXCHG64(a,e,d), q is the event-time old value. It is not assumed
equal to the input before word, e, entry memory or return-time shared memory.
The equal event writes d; the unequal event writes back q. Both outcomes
require complete read/write authority. This stage binds the LOCK encoding
at 19811 but does not transfer or execute it.

The planned checker partitions all u64 q/e pairs into two complementary
symbolic classes. It uses no numeric sample representatives:

| Condition | Source route | Required normal fence | Normal result |
| --- | --- | --- | --- |
| q == e | success | MFENCE at 19879 | Full output qword 0; RET at 19921 |
| q != e | stale | None on this route | Full output qword 66; RET at 20001 |

The expected word is loaded again from -1040. CMP at 19837 supplies ZF to
SETE at 19840; TEST at 19860 supplies ZF to JE at 19863. The new checker
must establish these fresh writer relations with CAS flags initially unknown.
It preserves the 8-bit SETE parent behavior and the EAX high-zero behavior
of MOVZX, yielding a full normalized qword comparison result.

Both epilogues load the same saved output pointer, make one complete qword
store, restore the original saved BP through LEAVE, and consume the original
return word through RET. The claimed normal post-RET stack pointer is P + 16.
If CAS commits but a later fence, result store or epilogue fails, no normal
return or automatic rollback is inferred. No value of S at return is promised.

## Exact source derivation

[The new checker](prove-f11-post-cas-tail.py) is strictly derived from the
complete fixed f12 tail checker
`3d9d5f57236b183f8df47764485b3e2c41935919`, included as
[read-only source data](derivation/base-f12-tail-checker.py.txt).

[The derivation record](source-derivation.json) contains all changed before/
after spans, their complete identities, original and derived byte offsets,
and literal replacements. Both forward and inverse full-file reconstruction
were checked with pure V8 text operations. Across 41 def/class declarations,
29 definitions totalling 14,914 bytes are completely unchanged. Thirteen
complete spans change, including the preamble and 12 definitions.
The entire `symbolic_step` transfer implementation is unchanged.

The changes specialize the source parser, source variables, f11 frame and
tail addresses; replace the evidence binding with the exact f11 original
chain and new written interface; and adapt result schemas and premises.
No old module is imported. The fixed raw/operand profile has no ISA extension.
The source construction's first occurrence-count guard refusal is recorded;
it was a text-edit guard, not an attempted Python or tail-proof invocation.

## Inputs, custody and prospective first call

[The recipe](expected-recipe.json) fixes nine whole inputs totalling
1,374,301 bytes, plus the 60,483-byte new checker: ten files and 1,434,784 bytes.
[The custody map](input-custody.json) identifies all eight inherited inputs
inside the existing 18-member f11 original archive. The new written interface
is the ninth input. No new archive, restoration or preparation occurred here.

The proposed first call uses a fresh
`/tmp/heptakernel-8180-f11-post-cas-tail-r-01` directory, mode-0600 data
copies, CPython `-I -S -B`, no optimization, a cleared environment, a
512 MiB virtual-address-space limit, and an external 60-second timeout with
a five-second TERM-to-KILL grace. It does not create subprocesses. All input
and source files are read again in full before a result can be written.

The expected status, 28 tail CFG edges, two symbolic partitions and six
refusal controls in the recipe are **requirements, not observations**.
A future report status alone is insufficient: its unique original process
terminal, complete streams, absent failure marker, fixed method identity and
whole postreads must also be retained. Unknown dispatch must not be retried
automatically. ROOT and the independent reviewer must review this frozen
stage before any future new first observation.

This packet proves no actual mappings, permissions, CAS atomicity, fence
ordering, complete f11 function, scheduler protocol, SMP behavior, guest boot
or Linux-kernel completeness.
