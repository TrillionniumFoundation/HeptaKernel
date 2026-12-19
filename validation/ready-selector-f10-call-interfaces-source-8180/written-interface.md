# f10: three internal call interfaces

Status: source and saved-data interface checker frozen; its API has not been invoked. This is a proposed data join under explicit premises. It supplies no new execution of the kernel object, atomic operation, decoder or earlier proof.

## Exact scope

The inputs are the complete current HIA module d4de068775008199b30699cd89f756220d5b8f6a (85,613 bytes), complete f10 raw-decoder report 9ae015fd96a3c5c2d32047afc89cd28135b1e7f1 (1,528,942 bytes), and complete original execution record 3878f8d5d641ad98865347a889b92051b4ac7a09 (28,789 bytes). The original decoder completed once as bf6ade, exit0. Its complete stdout, empty stderr and two lossless report slices are retained in the execution record. The truncated initial transport is reconstructed and identified as truncated; it is never substituted for the complete report.

The checker parses the complete 2,168-byte f10 source function, including all nine blocks and 76 source variable declarations. It assigns a qword slot at -32 - 16*i in declaration order, verifies local argument types and all source branch interfaces, and binds the three source CALLs to the saved windows below. This links source names with the selected frame accesses. It does not establish the values computed before those windows.

| Callee | Complete window | Instructions / bytes | Source arguments and derived caller slots | Result |
|---|---|---|---|---|
| f38 | [26991,27066) | 11 / 75 | bits -960; realn -928; pc -880 | pick -976 |
| f11 | [27320,27446) | 20 / 126 | cs -1040; cw -1056; cn -1072; cc -1088; ct -1104 | cr -1120 |
| f12 | [27446,27572) | 20 / 126 | xs -1136; xw -1152; xn -1168; xc -1184; xt -1200 | xr -1216 |

Every argument is loaded as a complete qword into RAX and stored as eight bytes at P-1808+16*i. No padding bytes are claimed copied. RDI receives P-1808 and RSI receives P-1296. E8 at 27047 targets f38 at70373, E8 at27404 targets f11 at18083, and E8 at27530 targets f12 at22013. Their normal continuations are27052,27409,27535.

The post-call loads take the complete qword from [P-1296,P-1288) and place it in the source result slot. The f11/f12 windows then load that source result, load the saved output pointer at P-8, write the entire qword to the output, and perform the normal LEAVE/RET pairs ending27445 or27571. The data checker does not restrict the callee result below the full u64 interval.

All 400 saved instruction frames and all409 saved graph edges are included in the structural input check. Each selected window has an exact continuous sequence. Every interior instruction has only its immediate predecessor in that complete graph. The three CALL fallthrough edges retain their explicit normal-return requirement. Such a graph property does not establish reachability, fault absence or callee correctness.

## Required caller and callee contracts

At a window start, a future complete caller relation must provide RBP=P, RSP=P-1808 and each live source value in its derived slot. The parent saved output pointer, saved BP and incoming return must be valid. Source numeric guards alone do not provide these memory or physical isolation properties.

A callee contract must independently provide its result and allowed writes, preserve the required parent state, and return normally to the exact continuation. It must restore RBP=P and RSP=P-1808. All callee flags and unspecified registers remain unconstrained; this interface never extrapolates intrinsic CALL flag preservation across the callee.

The following coordinate arithmetic is conditional on ordinary nonwrapping CALL/prologue behavior and valid memory:

| Region or coordinate | Offset relative to parent P |
|---|---|
| Complete live parent activation | [-1808,16) |
| Return qword pushed by the normal CALL | [-1816,-1808) |
| Callee entry SP | -1816 |
| Callee BP after normal push of parent BP | -1824 |
| Saved parent BP in the callee activation | [-1824,-1816) |
| Callee argument vector in callee coordinates | +16 |
| Callee result qword in callee coordinates | +528 |

If a separate f11 contract supplies its complete relative span [-1712,16), translating by -1824 gives [-3536,-1808). If a separate f12 contract supplies its complete transitive span [-4432,16), the translation gives [-6256,-1808). This arithmetic does not adopt either contract or establish a stack budget. The f38 child footprint likewise requires its own complete contract.

### Additional atomic target separation

A child-only activation condition does not protect the complete live parent. For any composition with an atomic f11/f12 contract, the physical shared target S=[a,a+8) must additionally be disjoint from all of [-1808,16) of the parent, its enclosing argument/result regions, and code. This includes parent locals not passed to the child, the output pointer at P-8, saved BP at P, and incoming return at P+8.

That separation is required in addition to the child's complete private activation, argument/result and normal memory/atomic conditions. Different virtual offsets do not establish physical nonaliasing. No target mapping, permission, memory type, atomicity, ordering or shared value at final return is established by this checker.

Stable ownership, no asynchronous private mutation, no interrupts/signals/reentrancy/interior entry, normal accesses and a compatible mode/CET assumption remain necessary. The checker does not weaken previous strong noninterference premises or claim scheduler/SMP/rollback or whole-kernel correctness.

## Numeric and execution boundaries

The API accepts three complete ASCII strings plus a pure ASCII identity function. It imports no code and performs no file or network access. JSON duplicate keys are refused. Wide integers and decimal metadata are preserved as opaque exact tokens; only safe small offsets, widths, counts and raw bytes are consumed. In particular, the unsigned u64 effective-value field for a negative rel32 is not used.

The raw windows are tied to the saved complete decoder result and its original evidence. The object itself is not an additional input to this proposed join, so this does not claim a fresh object read or a second independent raw decode.

Three planned synthetic controls reject an argument-slot annotation mismatch, removal of the conditional normal-return marker, and an extra predecessor into a result reload. They operate on copied metadata only. Their result remains unobserved until a separately authorized first API call.

Only factory syntax construction was performed while freezing the source. The constructed factory and the API were not invoked. One exploratory schema display could not serialize a wide BigInt; the complete raw report remained intact, no checker was run, and the final checker avoids Number conversion of such fields.
