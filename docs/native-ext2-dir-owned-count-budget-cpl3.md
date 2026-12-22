# Real CPL3 directory copyout with a bounded signed-count stage

This isolated guest enters CPL3 through the original Kernel IRET terminal, executes a user-mode SYSCALL, captures its actual machine frame with the original Capture terminal, and returns through that terminal's SWAPGS / IRETQ path. Native directory, ownership, field-plan, and User-view transfer implementations process the request. The user program stores its actual returned registers; the following real capture observes those stores in the complete physical user page.

The original supplied-frame functional guest remains a separate qualification. This component does not select a default kernel image or syscall router, allocate a directory workspace, replace the 327-page lease protocol, or establish full Linux compatibility.

## Fixed implementation and input scope

The caller is src/ext2_dir_owned_count_budget.hepta, 117,623 bytes, SHA256 49e44ec82a1700d7bb293968bf43bbdc02098c02ea58cfb5cfafbbde9e50aaee. Its exports are native_ext2_dir_owned_count_budget_begin and native_ext2_dir_owned_count_budget_copy. The resident stage interprets count's low 32 bits as signed: a nonnegative value is capped at 4,096 bytes; a negative value selects a zero-byte stage. The complete original 64-bit raw and saved request fields remain bound. A large request may return a valid prefix; continued enumeration and EOF are checked.

The execution checkout starts from 5e068916d80f80921f954699d3551217b2ff175c, incorporates the exact count-budget component published at aaccc8317eb8fea9a7ec979dcbd72173840b5e82, and retains the reusable functional sources from 1cff86c0a37368f7d0a2602bf222e005e0423aa4. All 316 original flat execution source inputs are preserved. Original entry receipts separately bind the Capture and IRET sources; all eight original stack proofs separately bind the syscall-exit stack policy. The final source census includes these three additional files (319 total). The follow-up audit checks their complete bytes against those original receipts without relabelling the old execution. Later main-branch supplied-frame integration is not credited to this execution.

## Actual machine path

The fixture performs read-only virtio-blk I/O, initializes the directory FD owner, installs the original syscall-start implementation, and enters the generated user program.

1. The processor executes SYSCALL. The original locked Capture terminal obtains the live frame and calls the callback.
2. The callback copies the actual 160-byte frame into the disjoint raw root. Count-budget begin, native directory probe, field-plan/User-view copy, and replay/finalization operate on it.
3. The final raw frame is copied back to the real captured frame. The callback returns its address to Capture, which restores the machine state and returns to CPL3.
4. The user program stores the returned GPRs, RIP, CS, flags, RSP, and SS. A later real capture checks the entire physical page containing those stores. A completion syscall proves the last user return.

RCX and R11 have their architectural SYSCALL meanings. The observer checks actual captured and returned values, without assuming arbitrary pre-syscall markers survive in those registers.

The 122,880-byte system root is at 0x280000, within the original terminal's admitted kernel physical range. The raw root is at 0x2f0000; the 1,336,192-byte owner root is at 0x1100000. The fixture uses a 256 KiB stack at 0x220000..0x260000, six complete user physical pages, and six complete paging pages. The owner root is separate from the usercopy terminal's admitted roots.

## Linked code and stack admission

The graph contains 15 complete native objects. The original ordinary gate admits its nine-object subgraph, with 19 ordinary metadata records and seven imports. The User-view caller retains five original records and three imports. Each profile is qualified by its original loader; the ordinary gate is not described as admitting the mixed-profile graph.

The final binder rejects duplicate providers, recomputes all ten external rel32 calls, checks every complete native text and all eleven fixture call sites, and compares allocated ELF64 and converted ELF32 bytes. Loaded guest text is observed again in every successful trace.

The normal stack proof covers 307 functions and 90,295 instructions. Its largest native chain is 31,928 bytes. Separately bound Capture/callback transport adds 248 bytes, giving 32,176 bytes. The threefold margin plus guard and reserve requires 100,688 bytes within the 262,144-byte stack.

The initial nonreturning Kernel IRET path has its own proof: all 355 text bytes and 87 instructions are bound, the wrapper has one direct body call, ten refusal branches terminate at UD2, and the accepted body pushes five IRET words. The complete fixture-call path peaks at 888 bytes. These proofs do not admit arbitrary interrupts, hardware faults, recursive calls, or unknown stack assignments.

## Executed matrix

Both PC and Q35 execute every row. Counts are per board.

| Case | User requests | Directory records |
| --- | ---: | ---: |
| Signed low-32-bit count budget | 6 | 3 |
| Count 4,097 and EOF | 3 | 3 |
| Count INT_MAX and EOF | 2 | 3 |
| First NUL write fault, then retry | 3 | 3 |
| Partial second-name NUL fault, then retry | 3 | 3 |
| Cross-page buffer and shared duplicate cursor | 4 | 3 |
| Bad FD and read-only user-code destination, then retry | 3 | 3 |
| Real ext2 root, count 8,192, continued enumeration | 8 | 81 |

Inputs include counts 2^32, 2^32+24, 2^32+4096, 4,097, 8,192, INT_MAX, and values whose low-32-bit sign bit is set. High syscall-number and FD bits remain in the raw/saved frames. Cases cover bad-FD-before-user-pointer precedence, zero-budget first-live behavior, EOF with an unusable pointer, NUL-before-name ordering, partial copy rollback, and shared OFD cursor progression.

R2 completes **16 boots, 326 directly observed normal native returns, 80 real Capture entries, 64 user returns, 16 initial native IRET entries, 90,140 sector reads, and 204 directory records**. The 80 captures include 16 completion syscalls. Nested provider calls are not separately instrumented or added to the direct-return count.

Complete roots are compared at 470 observation points: 711,166,400 bytes including guards. Traces also bind every disk image, loaded native text, stimulus bytes, paging state, and physical user page. Saved replay reads all sixteen retained traces and executes no new compiler, gate, native function, or guest.

Six file-only controls reject altered high count bits, captured user CS, native RAX publication, actual user-return RAX storage, loaded Capture code, and removal of the final completion capture. They are not additional guest boots.

## Cohorts and preserved failures

Entry preparation performs ten actual HIA compilations; the provider/caller graph performs another 24. These 34 invocations are distinct from the Core gate compiler runs.

R1 performs one Core gate compilation and one successful ordinary gate call, then refuses before any guest because a stack predicate incorrectly treats read-only cmp rsp,rax as an RSP assignment. Its source, linked candidate, streams, report, and failure remain intact. R2 excludes only read-only cmp/test from that assignment predicate, performs one new Core gate compilation and gate call, and completes the campaign and saved replay.

After R2, independent review identifies the omitted initial IRET stack root. R3 adds only the explicit static IRET proof. It reads the same eight R2 ELFs and saved final-ELF decoders and checks the unchanged execution inventory. It introduces zero HIA compiler, gate, native, or guest executions. Its direct final-ELF decoder counter is zero; the retained syscall-start validator separately invokes objdump internally. That nested decoder count was not instrumented in the historical R2/R3 reports. A subsequent read-only audit records those original nested decoder commands and their inputs/results, and R4 labels the helper's counter scope explicitly. The published helper is not relabelled as the source that originally ran R2 or R3. All prior helper versions, successful reports, and the audit's initial refusal remain archived.

## Commands and restoration

The fresh guest CLI is tests/test_ext2_dir_owned_count_budget_cpl3.py with required arguments --graph-report, --core-compiler, --qemu, --qemu-binary, and --output. Each value is an explicit absolute path; output must be fresh. PC and Q35 are the default boards. Saved mode takes --verify-only /absolute/native/report.json and a fresh --output, with no compiler/QEMU arguments.

The graph builder is tests/ext2_dir_owned_count_budget_cpl3_build.py. Its arguments are --core-compiler, --views-compiler-dir, --kernel-compiler-dir, --disjoint-compiler-dir, --user-views-compiler-dir, --entry-report, and --output. The complete original entry-preparation driver and actual commands are archived; they retain original syscall-start comparisons and Capture/IRET source and compiler locks.

The explicit Make targets are native-ext2-dir-count-budget-cpl3 and native-ext2-dir-count-budget-cpl3-verify. Path variables are in tools/ext2_dir_owned_count_budget_cpl3.mk. A private TMPDIR is set on AI395 because its default /tmp was quota-limited.

Evidence is under validation/native-ext2-dir-owned-count-budget-cpl3-20261222/. Restore original paths and modes from its manifest. Stable Core, Kernel, Views, Disjoint and QEMU files are exact per-file dependencies on the published 5221dd884bb907741b63c73abfa0c52c34668330 tool capsule. The new archive contains complete Capture and User-view tool directories. The manifest binds each old archive member to its current private path.

To replay R2's historical saved command, restore all 316 original files from campaign-r2/native/inputs at the original repository root. The final build/runner dependency sets, stack metadata, and isolated Make wrapper differ from that historical cohort; restoring only the stack helper is insufficient. For the historical R3 proof, restore those same 316 files and then the archived proof-strengthening-r3/stack-r3.py at the stack-helper path. Invoke that helper with the original --graph-report, --link-report, and --decoder plus a fresh --output; the original driver is retained as execution provenance. The final 319-input source census and its read-only audit are a separate, explicitly recorded successor. No receipt path, historical success, or failed report is rewritten.
