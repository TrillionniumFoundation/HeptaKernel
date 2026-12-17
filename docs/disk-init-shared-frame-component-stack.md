# Conditional stack bounds for the shared VM frame graph

The existing analysis ELF binds 93 original native objects. A separate read-only check reproduced every complete object-text span, every original export offset and size, and all 130 declared external CALL relocations. Only the four-byte operands of those original direct CALLs differ from their relocatable objects. All other original text bytes remain equal. The analysis ELF retains the two original indirect callback instructions; no object was removed to obtain the component results below.

One invocation of the fixed original GNU objdump recorded the complete 2,387,863-byte text as 371,527 instructions. The retained raw output is checked against every original instruction byte before analysis. The unchanged `21dc285a6edaff200e0207a59ad6c95a097646c6` Analyzer is loaded through the exact `6e9e75f1a4e3293e481e36c28636c350fd8a39bc` source loader. Its instruction subset, stack-state merge rules and frame-access rules are unchanged. The analysis uses the actual 93 object spans, no assembly symbol exceptions, no handoff terminal and a 262,144-byte analysis limit.

## Eight measured component entries

The incoming-call column includes one eight-byte return address. The required-capacity column applies the original policy, `3 × incoming-call-inclusive bound + 4096`. These are synchronous component comparisons. They do not include the actual surrounding assembly caller, interrupted context, nested exception, IRQ or full boot path.

| Original export | Component bound | Including incoming CALL | Required component capacity |
| --- | ---: | ---: | ---: |
| `native_disk_init_shared_anon_init` | 17,272 | 17,280 | 55,936 |
| `native_disk_init_shared_anon_syscall` | 24,168 | 24,176 | 76,624 |
| `native_disk_init_brk_syscall` | 22,920 | 22,928 | 72,880 |
| `native_disk_init_vm_frame` | 37,976 | 37,984 | 118,048 |
| `native_disk_init_anon_init` | 17,944 | 17,952 | 57,952 |
| `native_disk_init_shared_usercopy_frame` | 56,088 | 56,096 | 172,384 |
| `native_disk_init_usercopy_frame` | 56,760 | 56,768 | 174,400 |
| `native_disk_init_anon_start` | 19,160 | 19,168 | 61,600 |

All eight component requirements are below the separate 262,144-byte syscall capacity. This comparison does not qualify a syscall entry path. The original `native_disk_init_anon_start` component has only 3,936 bytes of policy margin against the 65,536-byte boot allocation. Its surrounding boot-call debt still has to be composed before a boot-stack result can be claimed. Several syscall-oriented components exceed 65,536 bytes under the same policy and must not be described as boot-stack qualified.

The union of the eight entry closures contains 1,034 reachable native functions, 272,058 instructions and 5,168 direct CALL sites. The full text has 7,052 decoded direct CALL sites and two additional `call rax` instructions. The latter are at `0x129f7e` in retained object `original-32` and `0x134f1b` in `original-42`. Both remain in the image and complete byte inventory. The unchanged Analyzer would refuse either instruction if reached by a requested root. A separate postcheck confirms that neither lies in the eight-root closure. The result therefore does not cover all 93 objects' exports, the indirect callback route or the complete runtime stack.

## Evidence and conditions

The successful raw report is 6,967,360 bytes, SHA256 `a9b7a8c4b3acbebb51859cd6c74d07caed718d539e8217172e63b4e859fa5077`, Git blob identity `ab6bac2a7a89a1aa52b5d5bfac596d312bc9be7f`. It records the exact object spans, all 130 rewritten operands, every analyzed function and control-flow instruction, each call-depth equation, every requested entry closure, trap boundaries and the complete final readback ledger of 113 files. The 36,945,157-byte decoded transcript and original objdump stdout/stderr are preserved as raw bytes in the evidence archive. Archive member identities and reconstruction instructions are provided in the delivery manifest; raw JSON is never reconstructed by numeric parsing and reserialization.

Two earlier driver refusals are preserved. The first new reader incorrectly expected relocation type 2; the frozen original graph and all 130 actual records use type 4, `R_X86_64_PLT32`, with addend −4. Only that reader expectation was corrected. The second new reader applied the narrow direct-control decoder to the entire retained image and stopped at the original syscall-capture indirect call before running any requested-root analysis. The final reader records unsupported out-of-root controls, then lets the unchanged Analyzer reject any actually reached control and checks that every recorded unsupported address is outside the analyzed closure. Neither correction changes original object bytes, original compiler/profile admission, the original Analyzer or its instruction rules. The same single objdump observation is used throughout.

UD2 is a terminal boundary for this synchronous analysis; exception-entry stack use is excluded. GNU objdump remains the recorded source of ordinary instruction mnemonics and operands. Direct branch and CALL targets are additionally checked from their exact bytes. The result is not a complete CPU value-semantics proof, proof of memory safety, physical-page publication qualification, owner-authority proof or proof that privileged operations succeed. The existing component ABI, valid-root, stable ownership, code-integrity and admitted-entry conditions continue to apply.

The source author ran one read-only objdump process and Python analysis. No compiler, linker, HIA source interpreter, native subject or provider entry, prelink entry, native library or guest was run in this task. The earlier static linker receipt is read as historical evidence. The analysis image has zero entry address and is never mapped or executed. Full Linux acceptance remains `HOLD`.
