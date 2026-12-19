# Independent review of three selector caller ABI sites

## Result

The final fixed source and saved data pass independent review under the recorded caller-entry, caller-value and memory premises. There are no remaining blocking findings in this scope.

The author source is `4bcef4112950ee5d94c5228655cdf70ff314e0e7` (38,556 bytes), and its complete result is `e37934c7f9205f8322307a1d0319294975a1342c` (1,285,568 bytes). The original terminal is `9451be`, exit 0. The author packet READY is `c316256162c469e8b46266f3ddf509113f5edd60`; all 17 leaves, totaling 2,736,784 bytes, were read completely and their byte/SHA-256/Git identities recomputed.

[The main review](independent-review.json) records the complete scope, source changes, original executions and remaining conditions. [The packet review](author-packet-review.json) binds the three distinct original attempts and their complete streams.

## Concrete call binding

Let P be the caller RBP. The exact current object is `ee8035b0ebab314f02a2bfa7f262f80721dd24bd`; source is `d4de068775008199b30699cd89f756220d5b8f6a`.

| Caller | CALL text offset | Argument cells start, relative to P | Result cell | Complete child activation |
| --- | ---: | --- | --- | --- |
| f12.choose | 23659 | -2224, -2208, -2192 | [-1712,-1704) | [-4432,-2224) |
| f10.preempt | 27047 | -1808, -1792, -1776 | [-1296,-1288) | [-4016,-1808) |
| f31.choose | 57738 | -1584, -1568, -1552 | [-1072,-1064) | [-3792,-1584) |

All three signed E8 displacements reach f38 at text offset 70373. Each argument cell is eight bytes, at a 16-byte stride: 24 bytes of payload in a 40-byte convex hull. Padding is not claimed initialized or read. The complete eight-byte result is reloaded into the source result slot.

The child interval includes f38 and nested f39 locals, saved frame pointers and both incoming return cells. With caller allocation F, pre-CALL RSP is P-F and f38 RBP is P-F-16. Caller controls [P,P+16), its saved output pointer, source slots, arguments and return temporary are separate from the child interval. Actual mapping and physical nonaliasing remain premises.

The direct caller-to-selector path bounds from each caller's outer CALL before-state are 4448, 4032 and 3808 bytes respectively. The f10 recursive bound of 6272 belongs to its separate path through f12.

## Independent saved-record checks

The new 3,809-byte [data audit](audit_saved_records.js) was invoked once in V8 with the complete saved result, current object/source, preserved listing records and the earlier independent geometry note. It did not invoke the author method or decode/execute target instructions.

Its [saved result](saved-record-audit-result.json) binds:

- All 1,236 saved caller instruction records and all 7,598 bytes in the three complete caller ranges to the current whole object.
- All 33 records in the three eleven-instruction CALL windows to the independently retained raw windows.
- All 19 incoming phi parameters and their 76 MOV records to the complete raw inventory.
- The argument/result/control coordinates to the independently calculated complete activation intervals.

The author method was read in full. [Revision relations](source-revision-review.json) verify complete forward and inverse text equality through all three revisions. The restricted byte TEST form rejects high-eight register encodings, has an unsigned immediate and records no GPR write. The final phi scratch check states complete separation explicitly; the fixed earlier contiguous-slot/result exclusion already implied this condition, so no binary overlap defect was established. Stack labels now refer precisely to the CALL state.

## Source contracts and evidence boundaries

[The source-contract review](source-contracts-review.json) confirms the separate ROOT derivation: f12's source arrival guards admit the bitmap, f10 may receive helper markers 65/64 and excludes them in its acceptance branch, and f31 inherits count/departure bounds through normal f32/f30/f14 returns. Whole identities of nine source functions were recomputed.

Earlier compiled-caller value computations and actual site arrival remain unproved. Copies from named slots require those live values to satisfy the caller invariant. The caller probe and two helper probes are three real memory reads requiring accessible memory. Normal canonical/nonwrapping addresses, lifetime, physical nonaliasing, unmodified code/control, normal near return, disabled CET shadow stack and absence of asynchronous corruption remain conditions.

The author decoder comparison covers saved raw text plus instruction boundaries and mnemonics. This review does not assert a separate comparison of every textual objdump operand. Full caller arithmetic, CAS/IRQ/concurrency/rollback behavior, runtime stack authority, historical 196 target cases and whole-kernel acceptance remain outside this packet.

## Original observations retained

- `ad3d4929 / 56f549`: explicit failure at unsupported F6 C2 07; exit 1, complete failure and stderr retained.
- `c4835688 / 142f8e`: first complete data PASS of that revision; retained unchanged.
- `4bcef411 / 9451be`: first complete data PASS of the final revision; exit 0, 440-byte stdout and empty stderr.

Peer work consisted of source/data reads, hash/text comparisons and one new saved-record audit. Author methods, old analyzers/decoders, compilers, targets and guests were invoked zero times by this review. Git refs were not changed.
