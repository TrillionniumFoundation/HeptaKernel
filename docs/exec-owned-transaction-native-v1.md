# Ordinary owned exec transaction and terminal tables, version 1

**Current R4 result: PASS for the ordinary owned-input composition.** All 65 pure Python checks, 55 actual native calls across 21 scenarios and all 12 independently replayed semantic corruption controls passed. The complete 713-source input set and all three graphs retained their original stack policy. Production user-pointer capture, physical materialization and terminal publication remain unqualified by this campaign. R1, R2 and R3 reports remain their original FAIL records.

This campaign exercises the real ordinary HIA composition from already owned exec input through private preparation, PMM reservation, joint binding, terminal-table construction and allocation handoff. It adds an executable qualification path for the binder and terminal-table providers. A successful result is scoped to this ordinary composition. Production user-pointer capture, physical materialization, live publication and whole-kernel Linux acceptance remain separate gates.

The primary entry is `native_disk_init_exec_owned_prepare_v1(raw, context, workspace)`. The three exact input extents are 160, 122880 and 522800 bytes. The caller must already own stable, non-overlapping allocations and the capture/input bytes in the packet. The native driver checks the complete address intervals and keeps the same allocations across every step in a scenario.

## Sources and original admission

The graph contains 22 ordinary objects: the new owned-input caller; compact preparation; production planning; image and vector planning; FD plan and close; metadata, layout, pages and fill; NONBLOCK and return-frame providers; the constant-compacted joint-frame owner and unchanged PMM; shadow tables, joint binding, live and bound context; current-mm ownership and pending; and terminal tables.

The graph has 53 ABI records, 28 external call relocations and 30 public exports. Seventeen objects use the qualified disjoint profile and five use the qualified views profile. The original immutable 24-object native prelink gate admits each complete graph. All actual object identities, ABI records, complete metadata, every relocated text byte and all loaded text bytes are bound to the current artifacts. Privileged objects never enter this ordinary gate.

The preparation provider is the separately named `native_disk_init_exec_commit_prepare_compact_v1`. Its exact source, original author, ABI and build reader belong to the complete source closure. The compact author retains all 22 original preparation helpers byte for byte and changes the returning sequencing frames. It preserves the private packet layout, operation order, current error returns and READY publication rules. This is an explicit provider change from the first failed composition attempt, rather than a claim that its source graph remained identical.

The R4 joint-owner provider is separately retained as `src/disk_init_exec_joint_frames_const_compact_v1.hepta`. Its source is 58,775 bytes with SHA-256 `ed31d0d1cd06c24c1d6453eb4fa08dc9869bd7e23be730ad52c68b40f16b98c8`. The original 65,227-byte owner remains unchanged at SHA-256 `eee53c1a9b5bb70fcc3e67628fe1c98135a6cf85366200c0017a1a9c835b69f5`.

This provider removes exactly 141 duplicate scalar constant definitions. A replacement must use an earlier retained definition in the same basic block, with the same scalar type and the exact same literal. The complete certificate records every deleted SSA definition and all 124 rewritten source lines. An independent typed parser expands scalar literals and compares the full remaining program stream: all 20 functions, 98 blocks, 564 nonconstant operations, 48 branches, 11 jumps, 39 returns, call interfaces, loan endings and instruction order remain identical. Reconstruction from the original bytes and substitution ledger separately rejects extra, missing or reordered lines. The native driver and saved reader both recompute this source binding. This compaction changes no ownership behavior, compiler or stack policy; it is an explicit new provider identity.

The new caller author reconstructs the HIA source and its full ABI document. It checks the retained parent author identity, ordinary-only instructions, complete local call closure and external call counts. The independent source tests also bind the compact provider and its unchanged original helpers.

## What actual HIA produces

The entry first checks all exact lengths and the complete empty 256-byte authoritative lease. Those two preflight refusals preserve every input byte. It then calls the actual preparation provider, ends the packet and context loans, revokes the two capture-ready words and initializes the observation record. Only an actual zero prepare return permits PMM reservation. Only the actual zero reserve return permits joint binding.

After successful preparation and binding, the native driver calls the original terminal-table entry with the actual full-width return from the preceding call. It calls the original handoff only after an actual zero table return. Cleanup decisions likewise use the observed full-width return. The host never writes a produced receipt, READY bit, table, selected frame or previous status between steps.

The 64-byte observation at workspace offset 65536 uses format `HKXTC001`. It records execution; it does not create ownership.

| Record offset | Field | Origin |
| --- | --- | --- |
| 0 | Magic | Written last by native finish after the current return is selected. |
| 8 | Version | Format version 1 after admitted preparation or a successful explicit abort. |
| 16 | Called mask | 1 after prepare, 3 after reserve, 7 after bind, 15 after attempted rollback, or 8 after explicit abort. |
| 24 | Prepare status | The complete actual u64 prepare return. |
| 32 | Reserve status | The complete actual u64 original joint-reserve return. |
| 40 | Bind status | The complete actual u64 original joint-bind return. |
| 48 | Abort status | The complete actual u64 original joint-abort return. |
| 56 | Returned status | The actual selected full-width zero or negative return; unexpected positive status becomes EIO. |

Uncalled statuses use the all-ones u64 sentinel. A prepare refusal never reserves. A reserve refusal never aborts. A bind refusal always invokes the original abort exactly once. Successful rollback returns the bind error and restores the official metadata; refused rollback returns the abort error and preserves the still-owned phase-one lease. Successful explicit abort also retires pending and terminal outputs. A refused explicit abort preserves all private outputs. Phase-two authority is never rolled back.

The admitted entry calls compact preparation directly, then ends both loans before retiring capture-ready state. Reserve, bind and rollback retain their full-width predecessor guards. The rollback observation helper runs only after the actual owner abort has returned and all three borrowed views have ended, so its frame is absent from the deep abort call chain. The complete path remains subject to the original stack analyzer and fixed 65536-byte budget.

## Complete independent matrix

The suite has 21 scenarios and 55 actual top-level HIA calls, with 29 zero returns and 26 refusals in the independent model. Nineteen scenarios use the primary graph; two use explicitly labeled source-fault graphs.

The scenarios cover one and two PMM arenas, an existing anonymous page, a full-width syscall-number snapshot, explicit private abort, post-handoff abort and table refusals, preparation errors, exhaustion, malformed pool/configuration/pending state, generation bounds, a terminal-table tail error, an initially occupied lease and all three short root extents.

The two source-fault variants reuse the 21 unchanged provider objects and recompile only the caller. After real successful preparation and reservation, one corrupts the packet version in HIA, forcing the real binder to refuse and the real abort to restore metadata. The second additionally makes the official metadata stale in HIA, forcing the real abort to refuse and retain the outstanding lease. Their qualified results do not replace the primary source or its observations.

The pure source tests separately evaluate the new phase guards with opaque views and stubbed callee returns. Full-width status cases and nine deliberately broken variants check lost high bits, removed guards and truncated forwarding. These checks track provider and record-write events; they do not execute a provider body or supply the expected memory for the native oracle.

The oracle is ordinary Python. It uses independent packet/vector/FD reference calculations and a PMM occupancy-set model. It does not interpret the HIA program or learn expected bytes from its output. A narrow AST extraction supplies existing pure input-layout functions without importing a guest/native runner.

For every actual call, the driver retains and compares all three roots: 645840 bytes, including the complete 256-byte lease, all 4096 official metadata bytes, both PMM snapshots, scratch areas, the full preparation packet, bind outputs, pending state and terminal tables. Complete guard regions, root addresses, current return and actual full-width returned status are also recorded. Raw input remains read-only and each allocation has an inaccessible end guard.

## Stack gate and retained failed attempts

Every graph is independently decoded by the original strict stack analyzer. It checks all return paths of owned prepare, owned abort, terminal tables and joint handoff. Each entry must satisfy:

`3 * (measured_export_peak + 8) + 4096 <= 65536`

The additional eight bytes account for the call return address. The original factor three and 4096-byte reserve are unchanged. The maximum admissible measured export peak is therefore 20472 bytes. This is a standalone ordinary-entry proof; a production syscall callback or a new guest call chain requires its own complete proof and actual stack allocation.

The first actual attempt used the original noncompact preparation provider and failed this gate before any subject call: owned prepare measured a 22680-byte export peak and required 72160 bytes. The original native report remains FAIL. Its seven input files, complete native tree and driver diagnostics were preserved in the independently read-back `exec-owned-transaction-failed-r1.tar.gz` archive, SHA-256 `a4a3b7ba650514be9e55d9931014a09f1c91e95aeab320611ce4b5781e2e8eed`.

The second actual attempt used the separately qualified compact preparation provider and returning phase helpers. It also failed before any subject call: the owned entry measured a 20984-byte export peak and required 67072 bytes. The deepest path was the persistent caller through rollback observation into the original abort/PMM chain. The prepare and reserve paths also exceeded the same budget. All 709 frozen inputs, the seven new source files, complete native artifacts and driver diagnostics remain in `exec-owned-transaction-failed-r2.tar.gz`, SHA-256 `2c8b0c52094dd66c62d04d8efa396cff3137fbcfa5f6edee4a29475b8d8317dd`; its original report remains FAIL.

The third actual attempt retained full-width predecessor forwarding, reduced the persistent caller and moved the checks into returning phase helpers. Its deepest path then became preparation: the actual export peak was 20888 bytes and the required capacity was 66784 bytes. The original report remains FAIL with zero subject calls. Its complete 709 inputs, seven source files and failed native/driver artifacts were preserved in `exec-owned-transaction-failed-r3/evidence.tar.gz`, 10,289,267 bytes, 917 members, SHA-256 `7458cec106e6dfbc6b72db854d62c36cdfc404945c9d0fa495f5a95a57eeaf6e`.

R4 removes the extra preparation frame, retains every full-u64 guard, moves rollback observation after the real abort and uses the separately bound constant-only owner. The following bounds were projected from the retained R3 machine code before execution and were then confirmed exactly by the fresh R4 machine code and independent saved analysis in all three graphs:

| Entry | Actual export peak | Actual required capacity | Margin under 65536 |
| --- | ---: | ---: | ---: |
| Owned preparation | 20360 | 65200 | 336 |
| Owned explicit abort | 19784 | 63472 | 2064 |
| Joint handoff | 18056 | 58288 | 7248 |
| Terminal tables | 17272 | 55936 | 9600 |

All three actual R4 graphs pass the complete native analyzer at these values. The independent saved reader repeats the same full-transitive analysis. The original 65536-byte budget, factor three and 4096-byte reserve remain unchanged; the 336-byte residual margin belongs only to the qualified standalone entry and cannot be reused as a claim about a longer guest or syscall callback chain.

## Actual R4 evidence

The fresh native stage completed successfully in 17.996910216 seconds. The root driver independently checked all 713 input identities, 21 scenarios, 55 actual calls, three complete source graphs, 48 subject compiles, three Core gate compiles and three actual gate calls. The saved stage completed in 14.188109344 seconds and independently reconstructed all 55 complete post-call states. All 12 controls updated the affected artifact identities and reached the semantic return or byte comparison before being rejected.

| Retained report | Bytes | SHA-256 |
| --- | ---: | --- |
| Native report | 845430 | `234609c245116e4261c946caca1c2b0d669cb356b4a0e6f9f9d0e96dd43ade29` |
| Saved report | 16194 | `2d917f2c252cb448bdaa22ccb00ce7b307c9c0c0faaa11709128b372e548914c` |
| Root driver report | 20286 | `bbb8bcdae24c874dc3ff79233640ac7cf97bde81794755c19e8abfd1ec5f6cf3` |

The reports are retained under `exec-owned-transaction-native-r4/report.json`, `exec-owned-transaction-saved-r4/report.json` and `exec-owned-transaction-driver-r4/report.json` in the durable evidence root. The native tree binds 1019 artifacts. The primary graph contains 617783 complete relocated text bytes, SHA-256 `20d4658056c37c62f4c95fb9cf6fbd8585d181838e136067845aaa97f1568326`. The two source-fault graphs have their own complete object, linked-text and loaded-text identities.

Saved verification performed zero new HIA compiles, native gate calls, native subject calls and guest executions. It recorded 3 actual read-only disassembler commands separately, and verified the original reports and artifacts remained unchanged. The 29 zero returns and 26 refusals agree with the independent oracle; every call compares all 645840 root bytes. The record does not assert current loaded-memory observation during saved replay, hardware publication, production capture or default runtime adoption.

## Saved evidence reader

The separate saved reader recomputes the constant-only owner equivalence certificate and verifies every source and profile file, both compiler stdout objects for each compiled source, all artifacts, the complete native gate input/output/workspace, locked gate compiler/object/text identities, full relocated subject text, complete ABI metadata and saved loaded-text dumps. It validates the actual command and library-load receipts and their source call sites. It then repeats the strict full-transitive stack analysis over each recorded graph and independently reconstructs all 55 complete post-call root states.

The reader does not trust stored PASS flags or expected-byte copies as authority. Twelve controls corrupt semantic evidence while updating the artifact identities. Each must reach the full-width return or complete-byte oracle and be rejected there:

- Prepare-status high bits, premature phase two and a wrong selected frame.
- Wrong private-page binding, shadow-table tail and pending metadata.
- Terminal anonymous-bank content and official metadata after abort.
- Capture-ready state after abort and an accepted abort after handoff.
- Full-width raw-frame content and lost authority after refused rollback.

Saved replay performs zero new HIA compiles, native gate calls, subject calls or guest executions. It records its actual read-only disassembler subprocesses separately. Saved loaded-memory bytes are verified as historical observations; the reader does not claim to observe current loaded native memory.

## Reproduction

Use separate, absent output directories outside the checkout. The original restorer supplies the unchanged 13 qualified profiles. Commands require assertions and isolated Python with no site initialization or bytecode writes.

```bash
python3 -I -S -B tools/author_disk_init_exec_joint_frames_const_compact_v1.py --check
python3 -I -S -B tools/author_disk_init_exec_owned_transaction_v1.py --check
python3 -I -S -B tests/test_disk_init_exec_joint_frames_const_compact_v1.py -v
python3 -I -S -B tests/test_disk_init_exec_owned_transaction_reference_v1.py -v

python3 -I -S -B tools/restore_hia_production_runtime_toolchains_v1.py \
  --output /absolute/fresh-evidence/toolchains

python3 -I -S -B tools/run_disk_init_exec_owned_transaction_native_v1.py \
  --toolchain-report /absolute/fresh-evidence/toolchains/report.json \
  --output /absolute/fresh-evidence/native

python3 -I -S -B tools/check_saved_disk_init_exec_owned_transaction_native_v1.py \
  --report /absolute/fresh-evidence/native/report.json \
  --output /absolute/fresh-evidence/saved
```

A completed native run makes 48 subject compiler invocations, three Core gate compiler invocations and three actual native gate calls across the primary and two source-control graphs. It records all 55 subject calls, nine file-library load requests and 66 current-process library requests. Any unexpected command, library or call count refuses qualification.

The dedicated workflow uses Ubuntu 24.04 and exact commit-pinned checkout/upload actions. Its 716 exact trigger paths include the 713 native inputs, this document, the workflow and the existing archive helper. It freezes all source bytes and modes before the 19 constant-equivalence and 46 composition/reference checks, restores profiles afresh, runs the native and saved suites, then rechecks the entire frozen set and observed counts. An always-run archive step preserves complete evidence and performs a full member byte/size/mode readback; raw diagnostics are retained if archive verification fails. The workflow does not schedule recurring research.

## Remaining integration boundary

The entry begins with already owned capture input and an authenticated stable current-context arrangement supplied by its caller. It does not qualify production user-pointer capture, concurrent mutation, real physical-frame writes, CR3 publication, TLB synchronization, old-frame release or adoption as the kernel's default exec path.

The next composition must pass the actual preparation/table/handoff returns and the actually produced phase-two lease into the original privileged materializer in a real guest. Its independently allocated stack, complete native/privileged text binding, full physical-page writes and refusal invariance require new evidence. The existing owner and materializer component matrices remain distinct qualifications. Full Linux acceptance stays HOLD.
