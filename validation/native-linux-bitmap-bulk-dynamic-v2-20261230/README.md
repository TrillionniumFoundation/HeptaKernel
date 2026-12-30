# Native dynamic Linux bitmap bulk v2: retained qualification

Date: 2026-12-30. Host generation: `recovered-local-2026-12-30-generation-2`.

**The dynamic LE64 bitmap zero/fill/copy component passed its original-tool build, 5,508 actual HIA calls, 4,274 actual original-C calls, and separately audited saved replay.** It supports the complete unsigned-32 runtime count arithmetic without the previous component's 4,096-byte capture or 32,768-bit count policy caps. This remains an exclusive-access component qualification; compile-time specialized paths, default runtime/guest adoption, and full Linux acceptance are **HOLD**.

The exact successful source closure is 114 files / 1,304,555 bytes. All bytes and modes remain fixed from the first HIA build through native execution and replay. The dedicated workflow and document are included in that closure. The original compiler, gate, ELF checks, stack policy, sealed loader, and replay audit are unchanged.

## Completed results

| Observation | Actual count |
|---|---:|
| Correct plus incorrect HIA modules | 9 |
| Original compiler attempts / completed compiler processes | 27 / 27 |
| Original native prelink gate calls | 9 |
| Complete export stack proofs | 27 |
| Correct zero / fill / copy required stack | 7,936 / 7,936 / 8,464 bytes |
| Maximum stack across all modules/exports | 8,608 bytes |
| Unchanged stack limit | 65,536 bytes |
| HIA attempts / returns | 5,508 / 5,508 |
| Correct / deliberately incorrect HIA calls | 5,500 / 8 |
| Original-C attempts / actual void returns | 4,274 / 4,274 |
| FFI attempt and return journal events | 19,564 |
| Ordinary process HIA / C calls | 4,166 / 4,017 |
| Protected child HIA / C calls | 1,342 / 257 |
| Actual 1 MiB operations on each side | 6 |
| Retained calls / transitions / caller byte assignments | 12 / 11 / 5 |
| Ordinary / raw saved corruption controls | 33 / 13 |
| Audited saved static decoder invocations | 27 |
| Replay rejected attempts | 0 |
| New replay compiler / load / target / guest calls | 0 / 0 / 0 / 0 |

HIA operation totals are zero 1,824, fill 1,818, and copy 1,866. Original-C totals are zero 1,441, fill 1,436, and copy 1,397. Every original-C return is real `None`; the harness does not fabricate a numerical result for a void call.

## Count arithmetic and admitted access

The full 64-bit HIA count carrier is normalized to unsigned low32. The original `bitmap_size` alignment is evaluated in the unsigned-32 input type:

```text
n = raw_nbits & 0xffffffff
required_bytes = (((n + 63) & 0xffffffff) & 0xffffffc0) >> 3
```

The maximum computed extent is 536,870,904 bytes. Normalized zero and the final 63 values `0xffffffc1` through `0xffffffff` produce zero bytes. The source retains this wrap rather than using a wider rounding expression. All metadata extents are checked before any store. Copy checks both complete captured extents; zero/fill check destination only. Refusals preserve every owner byte and return unsigned `-EINVAL`. Admitted zero bytes return zero without any memory access.

Nonzero zero/fill operations write every byte of the original complete-word extent, including padding bits. Copy copies that whole extent from a distinct readonly source owner. Destination bytes after that extent and the entire source owner remain unchanged. No overlapping-copy or concurrent/atomic equivalence is claimed.

The three public physical interfaces are `zero(dst, dst_len, raw_nbits)`, `fill(dst, dst_len, raw_nbits)`, and `copy(src, src_len, dst, dst_len, raw_nbits)`, using 3/3/5 words. The original public ABI ceiling is checked before compiler dispatch. The C copy wrapper instead receives `(dst, src, uint32_nbits)`, so the transport explicitly exchanges the HIA source/destination order and narrows only the count. The first-line entry guard precedes any live memory inspection.

## Actual boundary coverage

The full native plan contains 4,146 ordinary cases, 309 allocated protected cases, 1,033 raw-null metadata cases, 12 retained calls, and eight actual wrong-module witnesses. Cases cover counts 0–258, word boundaries and shortages, all destination/source byte-offset pairs for selected counts, high scalar carriers, former policy limits, the wrap transition, and large computed-extent refusals.

Six actual positive cases operate on 1 MiB, two per operation, with an additional observed eight-byte tail. These are real resident buffers, distinct from synthetic large raw extents. The evidence does not assert allocation/execution of all possible sizes through the maximum computed extent.

There are 1,333 admitted HIA zero-byte calls and 598 corresponding C zero-byte calls, including 821 HIA / 380 C wrapped-nonzero-count cases. Of the 1,033 raw-null HIA calls, 735 admit zero bytes and 298 refuse; every raw case skips original C. Another 201 allocated cases refuse the HIA extent check and skip C. Skipped C calls retain `argv=None`, `value=None`, and no FFI events. Allocated skipped-C owners are still observed completely.

## Full physical state and retained owners

Every allocated side keeps two separate physical owners: destination 0 and source 1. Zero/fill have no source argument, yet the unused source owner remains fully observed; 2,984 allocated HIA calls exercise that distinction. The two owners, and all pairs across HIA and C, must be disjoint over their complete physical spans including inaccessible guard pages. Full owner bytes, prefix/suffix canaries, alignment padding, and exact views are retained before and after every call.

HIA accepts byte alignment. Original C requires effective word pointers aligned to eight bytes. Its whole-owner projections use at most seven added bytes; 3,662 calls require an aligned C projection relative to HIA. The added bytes and logical tails remain in the complete record. No unaligned original C pointer is silently invoked.

The protected child maps the source readonly and destination writable. All 257 actual protected C calls place every active required logical end exactly at a guard: destination in all 257, and source in the 77 copy calls. The zero/fill unused source is still protected and checked, without being counted as an active C argument.

The same two HIA owners and the same two C owners survive the 12-call retained sequence. Eleven transitions and five explicit assignments cover writes, refusals, zero and wrapped-zero extents, wide carriers, readonly-source edits, and destination-tail edits. Verification checks exact previous-after → caller-update → next-before continuity, addresses, allocation generation, and independent C state. Reinitializing inputs or replacing an owner cannot satisfy the retained proof.

## Locked Linux reference and retained preparation failure

Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` is pinned by the dedicated lock. The reference binds 23 complete originals, 13 unchanged regions / 1,460 bytes, and five original function definitions / 882 bytes. Its closure contains 75 files. Actual bitmap functions, `bitmap_size`, alignment/constant macros, and original generic memory providers are retained under an explicit GNU LE64 dynamic-count profile.

The native campaign creates its own fresh pair of C libraries. They are byte-identical, have exactly `oracle_bitmap_zero`, `oracle_bitmap_fill`, and `oracle_bitmap_copy`, no unresolved imports, and no `DT_NEEDED`. The library is 13,640 bytes, SHA-256 `35cb73d40a4c28ebc5cf7c508e15321fa62ab91da067ec601b8ae2efd96d9c6a`. Actual dependency sets, controlled environments, GCC/assembler/linker identities, commands and outputs are preserved. The campaign executes two compilations within seven GCC driver processes, separately from the preliminary successful pair.

An earlier preliminary helper attempted three wrapper-body `_Static_assert` expressions involving runtime parameters. Its first compilation failed and is retained in full, including six actual driver processes, zero completed C compilations, and the original compiler error. The corrected helper removes only those three invalid assertions. The original C/macros, lock, and global width/wrap assertions are unchanged; the source-delta receipt is retained. A fresh r2 preliminary pair passes before this HIA campaign is frozen.

Thus the retained C history has five compilation attempts: one failed preliminary attempt, two successful corrected preliminary compilations, and two successful campaign compilations. Their driver-process totals are 6 + 7 + 7, respectively. Preliminary code is never substituted for the campaign-local reference, and failed preparation is not reported as a successful native call.

## Deliberately wrong modules and saved verification

Eight actually changed HIA modules execute safe witnesses: `legacy-capture-cap`, `legacy-count-cap`, `wide-alignment`, `byte-rounding`, `skips-last-byte`, `fill-clears`, `copy-writes-zero`, and `returns-one`. Every one passes the original compiler/gate/stack requirements and produces an observed result or state distinguishing it from the correct contract. The original C side remains the unchanged correct reference.

The distinct 46 saved-observation controls reject changes to status/void returns, used and unused owner bytes, padding/tails/last written byte, wrapped-zero state, actual pointers/extents/counts, copy argument order, skipped-call markers, physical overlap, sealed text, retained continuity and caller updates, and exact FFI event fields. They perform no extra subject execution.

The separately launched replay checks exact campaign-local paths and cross-part build/reference identities, complete source/tool/runtime closure, C provenance, all records/events, and controls. Its unchanged audit admits only the fixed trusted static decoder over complete immutable HIA text. Nine modules checked three times yield exactly 27 decoder subprocesses, zero rejections, and a completed inactive guard. New compilers, library loads, native entries, alternate execution routes, and guests remain forbidden during replay.

Before execution, 12 independent model tests, nine C provenance tests, 38 Python AST checks, six shell checks, and 967 real allocation/transport probes pass. The preflight observer check uses one clearly labeled Python stand-in subprocess, not a subject compiler. These preparations are not counted as target execution. A separate independent file-only reader reconstructs the actual whole-byte results, boundary arithmetic, owner geometry, retained transitions, compiler attempts and replay audit, then checks every archive member without loading or executing subject code.

## Retention inventory

`raw-evidence.tar.xz` contains **1,203 regular members**, **132,046,114 logical bytes**, and **5,314,836 compressed bytes**. Its SHA-256 is `a8ca031f818521b85ac1c17c8058b8fa1ce4fe94b727735c1681a2ad7c15e8cd`.

`manifest.json` records every member's exact bytes, SHA-256, and permission mode. The packer reads every member back, rejects duplicate/special/link/sparse entries, and checks it against the original live file. `receipt.json` binds terminal native/build/replay reports, actual process/count/stack receipts and C inventory. The independent final reader and receipt remain outside the archive so they can bind its finished bytes without repacking.

The archive retains complete build outputs for all nine modules, both campaign C libraries, ordinary/protected native observations and exact events, protected child streams/exit, audited replay, all 114 bound inputs, all 11 delivery source files, independent observed-state readback, original tools, source recovery checkpoints, source-creation scripts, and every relevant source/model/C/transport preflight. Failed C reference r1 and corrected r2 evidence are both included, with their exact helper snapshots and source-delta receipt. No failed attempt is removed or relabeled as qualification.

All 455 restored original tool members and their restoration receipt are included, together with the public original capsule and manifest from `validation/native-ext2-dir-fd-stat-enumeration-v1-20261222/objects-r3`. Capsule SHA-256 is `faf093165af02a21ce29f470d46b380524b9061fc732108fa69f384a5ce13d5f`. Verification still requires the recorded absolute tool/runtime paths and host identities. This archive is complete retained evidence, not a demonstrated self-contained fresh-location restoration package. No fresh-location restoration or new native execution is inferred from its member readback.

## Commands, CI, and scope

The exact outer commands and terminal output are retained under `execution/`: original-tool `--build`, `--run` against that exact build report, and `--replay` against that exact native report, each with a fresh output directory. Original compiler paths are under `/tmp/heptakernel-0095-ordinary-tools/qualified-tools/`; `TMPDIR` and host-generation identity are recorded.

The workflow's push and pull-request filters each contain the sorted 114 dependency paths plus one original compiler-capsule glob, 115 entries. No broad source/tool/test directory glob pulls in unrelated components. Every declared dependency still triggers the complete matrix, and complete success/failure outputs are retained. Root Makefiles and unrelated ongoing work are outside the frozen closure.

The batch qualifies the observed exclusive-access dynamic bitmap functions. It does not promote default kernel routing, a guest boot, overlapping copy, concurrent atomic use, compile-time specializations, all possible resident extents, full Linux acceptance, or any previously stopped workstream.
