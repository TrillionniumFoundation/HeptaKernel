# Native disk-init activation coordination

This component moves the observation updates and sequencing around the existing IDT and TSS activation terminals into the separately versioned HIA boot-call profile. The original terminal bodies remain unchanged.

The component and host campaign described here are **designed and awaiting execution**. Numeric counts are required case inventory, not passing observations. The builder requires a frozen boot-call compiler lock and a compiler report with released:true; candidate compiler output cannot qualify this component. Full Linux acceptance remains **HOLD**.

## Contract and preserved terminal boundary

`native_disk_init_activation_start(mutbuf observation, u64 idtr, u16 selector) -> u64` uses a 32-byte observation root. It checks that exact length before reading or writing the root or calling either terminal. A different length returns the u64 encoding of -22.

| Observation offset | Field | Update |
| ---: | --- | --- |
| 0 | IDT-call counter | Wrapping u64 increment immediately before the IDT import |
| 8 | IDT status | Complete u64 return value immediately after the IDT import |
| 16 | TSS-call counter | Wrapping u64 increment immediately before the TSS import, only after IDT success |
| 24 | TSS status | Complete u64 return value immediately after the TSS import |

The first import is native_disk_init_idt_activate(u64) -> u64 with effects privilege, read, trap. It receives the unchanged idtr scalar. Any nonzero u64 IDT status is published and returned immediately, leaving the TSS counter and old TSS status unchanged.

Only an IDT return value of zero permits native_disk_init_tss_activate(u16) -> u64, with effects privilege, trap. It receives the unchanged 16-bit selector. The caller publishes and returns its complete u64 status. No phase field is published, and no counter or prior status is reset before a terminal call.

The caller uses hepta.hia.program.bootcall.v1, .hia.babi metadata, magic HIABCW01 and contract 6. Its public parameters occupy four scalar register words because the mutable root carries an address and length. Its metadata contains one export, two exact imports and two external call sites.

The component builder compiles the caller twice with the released boot-call compiler. It separately compiles the original IDT and TSS sources twice with the existing kernel compiler, changes only their public ELF symbol names, and binds their complete original text and the caller's declared relocations into a static image. That image is never loaded by the builder or host test. One new caller object and two preserved terminal objects are accounted for; **zero ordinary native prelink graphs** are added.

## Independent host observation

The host campaign links the original caller object to a C fixture implementing the two exact scalar imports. The C functions perform no IDT load, task-register load, device I/O, or privileged instruction. Each returns a separately configured u64 value.

At each import, the C fixture records the terminal identity, scalar argument and all four observation words. Its root reads are volatile. It never modifies the root. These snapshots distinguish a correct final state from an incorrect intermediate sequence: an increment performed after a call, an early status reset, or an early TSS update is observable even if later stores repair the final bytes.

The independent model uses Python struct operations on four u64 words. It predicts the complete return value, all 32 final root bytes and every import-time snapshot. Each guarded call also compares all 64 external guard bytes. The observer's complete fixed-size record, including unused zero slots, is checked.

The host library is linked from exactly the caller object and the twice-compiled C fixture. Neither original privileged terminal object is present in a loaded host image. The component's original-terminal static image remains a separate custody artifact.

## Required primary inventory

Four counter pairs, two prior-status pairs and five scalar vectors provide 40 transport configurations.

| Dimension | Values |
| --- | --- |
| IDT/TSS counters | (0, 7), (1, 2^64 - 1), (2^32 + 3, 2^63), (2^64 - 1, 2^64 - 2) |
| Old IDT/TSS statuses | (0, 2^64 - 1), (2^63 + 31, 2^32 + 0x1234) |
| idtr/selector | (0, 0), (1, 1), (0xfedcba9876543210, 0xbeef), (2^64 - 1, 0xffff), (2^63, 0x100) |

Each configuration receives twelve TSS status values after an IDT success, and eleven nonzero IDT status values that must prevent TSS activation. The twelve-value set is:

`0, 1, 22, 2^32 - 1, 2^32, 2^32 + 1, 2^63, 2^63 + 7, 2^64 - 22, 2^64 - 8, 2^64 - 2, 2^64 - 1`.

The values 2^32 and 2^63 have a zero low u32 but must still cause immediate IDT refusal. Distinct wide counters expose wrong-field increments and truncation. Wide prior statuses make premature resets visible. Scalar vectors check preservation of all idtr bits and both bytes of the selector.

| Production case group | Coordinator calls | Controlled terminal calls |
| --- | ---: | ---: |
| IDT success followed by all twelve TSS statuses | 480 | 960 |
| Eleven nonzero IDT statuses, TSS untouched | 440 | 440 |
| Six guarded malformed shapes | 6 | 0 |
| Six inaccessible-pointer malformed shapes | 6 | 0 |
| **Total original caller** | **932** | **1,400** |

Forty valid cases have both terminal statuses zero. The remaining valid cases contain 440 TSS refusals and 440 IDT refusals. These are synthetic controlled statuses, not claims about hardware postconditions or the set of statuses the original terminal happens to produce.

Malformed lengths are 0, 1, 31, 33, 2^32 + 32, and 2^64 - 1. The guarded versions require unchanged full roots and no import. The inaccessible-pointer versions run in a forked child with the root page protected by mprotect(PROT_NONE); they must return -22 normally with zero observed imports. A fault or timeout fails qualification. These probes establish early refusal for the tested shapes, not valid physical ownership or accessibility in a guest.

The 926 guarded production calls compare **29,632 complete root bytes and 59,264 guard bytes**. Inaccessible-pointer calls are counted separately and are not included in those byte totals.

## Bounded compiled controls

Thirty-four single-change HIA source variants must each compile twice, retain the exact declared import/export signatures and call-site counts, link with no unresolved symbol, return normally, preserve guards, and disagree with the independent return/root/event model.

The controls cover:

- Accepting an incorrect short or long shape, truncating the length check, and writing before the shape check.
- Omitting, resetting, misincrementing, moving or truncating either counter.
- Moving either counter increment after the corresponding terminal call.
- Clearing either old status before its terminal.
- Truncating idtr to u32 or the selector to u8.
- Omitting, moving or truncating either published status.
- Narrowing the IDT refusal guard, continuing after IDT refusal, and rejecting IDT success.
- Resetting TSS state before a refused IDT call.
- Returning an incorrect IDT refusal, a truncated TSS value, an incorrect success value, or an incorrect shape status.

All writes stay inside the allocated 32-byte root. The accepted-short-shape variant declares 31 bytes only when its configured IDT status is nonzero, so it returns after accessing offsets 0 through 15 and never reaches the TSS fields. The accepted-long-shape and truncated-length variants still access only physical bytes 0 through 31. Compiler refusal, a trap, observer overflow, or guard corruption does not count as a detected control.

Control calls stay separate from production counts. The designed total is **932 original-caller calls plus 34 normal-return compiled controls, or 966 native coordinator calls**. Controlled terminal calls made by the altered callers are recorded from their actual observations rather than guessed in advance.

## Complete replay and custody

case-inventory.json retains every fixed input, declared shape, scalar argument, configured terminal result, expected return, expected full root and expected import-time observation. calls.jsonl.gz stores every complete guarded before/after root and actual observation, including compiled controls. A separate reread reconstructs the exact inventory, rejects missing and duplicate cases, and verifies all saved roots, guards, statuses and event records without adding native-call credit. Protected-child attempts, results and output are retained separately.

The source closure comes from static local Python imports plus explicit HIA, ABI, compiler-lock and C-fixture inputs. The suite retains and rereads original sources and saved copies, the component report, released compiler evidence, original-terminal static custody, both C compilations, every native control compilation, source changes, exact metadata, sealed linker inputs, caller relocations, shared image bytes, full loaded text, tool identities and command outputs.

The host observations establish the timing of counter/status publication relative to the two controlled imports. They do not execute the original privileged bodies, establish a mixed-profile native linker gate, validate descriptor-address provenance, prove hardware activation preconditions, or qualify a guest transition.

## Running after compiler release

Use fresh output directories after the released boot-call and original kernel compiler gates have passed:

```sh
python3 tests/disk_init_activation_start_build_support.py \
  --bootcall-compiler-dir build/bootcall-compiler \
  --kernel-compiler-dir build/kernel-compiler \
  --output build/activation-start-component
python3 tests/test_disk_init_activation_start.py \
  --native-report build/activation-start-component/report.json \
  --output build/activation-start-host
```


Retain both complete output directories and all referenced compiler artifacts. Python assertion-disabling optimization modes are rejected.

Runtime integration still requires exact physical scalar/root binding, unchanged original terminal text in both final image encodings, complete boot-stack analysis, refusal ordering and real guest CPU observations. Passing the host campaign alone does not change the whole-Linux acceptance state.
