# f12: six checked-shift guards under the fixed entry relation

This packet excludes the six checked-shift UD2 exits in the fixed f12 implementation, subject to the unchanged premises of the original conditional entry-to-LOCK proof. It connects a written integer range argument to the saved machine trace and source phi bindings. It does not execute a target or repeat an author proof.

The author result is the complete 3,831,708-byte result with SHA256 `42bfb41bb6a0f9296e74e3695a750380d6649ccf9810ef9f8fbaa4b249a7f9fe` and content Git identity `5aa552d0407f5ffc3aa12d108b6d393dceac3c9f`. Its original invocation was `21b5c0 / session 34689 -> 5e3dbb exit 0`. The complete record `66c73843a036e3987ce728c925ca4729816c0b82`, original 486-byte stdout, empty stderr, and all 22 original fixed inputs are bound by the new saved-data join. The author preserves the full result in READY `c6c1b938f41ee45ea7fbe99133307fa1636e5ad5`; the content digest alone is not a claim that a standalone Git blob exists.

## Integer argument

Let `n=count`, `c=current`, and `s=selected` at the actual f12 entry. Reaching the relevant body requires the positive entry conjunction. It entails `2 <= n <= 32`, `c < n`, and `s < n`; all operands are u64. The saved entry relations preserve these original values through the actual phi argument copies.

| Source operation | Full shift count | Proven interval | UD2 offset in .text |
|---|---|---:|---:|
| decode.gen | literal 32 | 32 | 22911 |
| check.marker | original current | 0..31 | 23184 |
| check.upper | count - 1 | 1..31 | 23311 |
| remove.bit | actual pick, after pick == selected | 0..31 | 24490 |
| compensate.afterhigh | literal 32 | 32 | 24762 |
| compensate.restorehigh | the same literal 32 | 32 | 24794 |

For `upper`, the lower bound on count prevents unsigned subtraction from wrapping. For `remove`, the positive claim equality equates the actual full-u64 helper result to selected. The argument does not assign a range to arbitrary f38 returns. The separate empty-pick route remains present.

The generation guard also gives `G <= 0xfffffffd`. Thus `G+1` and `G+2` fit 32 bits, and their high-word constructions fit u64. The marker and removal one-bit values fit u64 as well.

## Exact machine connection

Each complete saved 32-byte window consists of a value load, the full RCX count load, `CMP RCX,64`, adjacent `JB`, `UD2`, the shift, and its qword result store. A new independent data reader joined all 505 f12 raw records to the complete object and checked the six windows. Its original terminal is `f11a1f exit 0`.

The final join reads saved results only. It checks each full RCX expression, the corresponding qword offset, the CMP writer and JB flag read, the full-count-before-CL-mask lemma, the actual shift result, the result store, and the source/machine trap match. It then checks the complete entry parameter bindings and the exact positive range and equality predicates.

The author result conservatively retains three nonconstant trap endpoints. The written inequalities contradict each saved bad-count predicate. Its other five excluded path instances cover the one decode route and both compensate routes for the three constant-count operations. The original result is unchanged.

Intel's [CMP definition, Vol. 2A rev. 093, printed 3-161 to 3-162](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf#page=279) specifies the comparison and immediate extension. The [Jcc table, printed 3-499](https://cdrdv2-public.intel.com/929353/253666-093-sdm-vol-2a.pdf#page=617) identifies JB as the unsigned-below CF test. The saved byte and symbolic records bind those definitions to these exact adjacent instructions.

The alignment UD2 at 24866 is separate. This packet retains the author's two derived alignment-invariant records and does not count that instruction as one of the six source shifts or independently reprove that invariant.

## Original observations and correction

The first new join version `ce5bb9c85a4ea757f0d2dd967f3d9d7de5062a23` failed at `56168d exit 1`: the reviewer requested a value from the saved address/width footprint. That field belongs to each instruction trace's memory_writes. Its exact source, failure.json, terminal, and display history are retained.

The corrected version `902de56aaa3e02a789eb247712cd92b18552d51c` changes that field source, checks the store width, and uses a fresh output directory. Its first invocation `e6a1c1 exit 0` completed 29 distinct complete file postreads. It produced the 85,260-byte result `a460cc1680c01c3caf8c2a716f1733cd60d3762d`. Exact forward and inverse source edits are retained. No author source or result was altered.

A preliminary shape display was truncated by its tool output limit; the original truncated return is preserved as such. It is not the basis for a complete-result claim. The final join consumes and hashes the complete original result directly.

## Scope

The complete original preconditions are copied without weakening into the final result. They include stable code and private activation memory, normal fetch/probe/frame/argument/output accesses, physical non-aliasing, CET shadow stack disabled, and the original no-interrupt/no-signal/no-concurrent-mutation/no-reentry conditions. The transitive activation remains [-4432,16) relative to f12 RBP, including incoming control words.

The conclusion concerns six explicit checked-shift UD2 exits on entry-reached paths under those premises. It does not exclude other hardware faults, prove actual address mapping, qualify LOCK or MFENCE effects, qualify SMP or scheduling, or execute a whole caller. The LOCK at 24882 remains an untransferred preinstruction boundary.

All reviewer operations were new source/data reads and finite saved-data joins. Author proof, decoder, compiler, target, emulator and guest calls were zero.
