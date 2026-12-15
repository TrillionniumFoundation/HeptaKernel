# TLS owner: third complete static attempt remains failed

The original complete static workflow at source `e78209c921a60287c8f4548c0891d72ca0a34123` finished with **FAIL**. This directory preserves the complete run API, jobs API, artifact API and original job log without changing their contents.

- Run: [49461498574](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49461498574).
- Job: `152259427426`.
- Original job started `2026-12-15T04:37:40Z` and ended `2026-12-15T05:19:14Z`.
- Steps 1 through 17 succeeded. Step 18 failed. Steps 19 and 20 were skipped. The final artifact upload succeeded.
- The exact refusal was `check_disk_init_boot_stack.ProofError: bound bytes outside .data` while `bind_owner_timer_roots` asked for 192 bytes at `gs_descriptor` through a file-backed `.data` read.

The original artifact is `16846371757`, 304916967 bytes, service-reported SHA256 `97f7bba0cc33cef99809ea4fd2ceec31189826e1e17fc2e2c3a828006d3beaf1`. Root retained and read the complete original APIs and 207221-byte log. Root has not downloaded the outer artifact ZIP again. Partial produced objects and prior successful steps do not turn this aggregate into a static PASS.

## Source-level cause and repair boundary

The exact generated boot assembly declares `gs_descriptor` and its 192-byte `user_context` in `.bss,"aw",@nobits`. The original `irq_state` is also a 256-byte `.bss` reservation. The linker script places `.bss` in a writable, non-executable data load segment with `NOLOAD`. The separate 1024-byte owner extension in the initialized system context remains in `.data`.

The inherited timer physical binding still assumed that both original roots were file-backed `.data`. The third attempt therefore stopped at its first root-byte check. This is a layout/checker mismatch at that observed site; it is not a reported stack overflow or timeout. No later full-image result is inferred.

An eligible repair must bind the exact allocated `.bss` section and complete requested extent to one identity-mapped writable/non-executable PT_LOAD; prove that both lie in its non-file-backed memory tail; reject overlaps with any other load or allocated file-backed section; and state the ELF loader zero-fill premise. It must preserve the original `.data` check for the owner extension, both complete ELFs, all 103 objects, all 31 original gates, every stack limit and the full interrupt-state proof.

The [System V ELF program-header specification](https://gabi.xinuos.com/v42/elf/07-pheader.html) defines a load segment's memory tail beyond its file bytes as zero-initialized, with file size no greater than memory size. A static section/segment proof establishes those file and layout conditions. It does not directly observe guest memory or replace the loader premise with a file read.

## Preserved scope

The earlier failures at runs 49439467862 and 49451344882 remain failures with their own original evidence. This new failure does not rewrite them. The separate successful TLS-call job does not qualify this complete static image. No new normal TLS guest was launched after this failure. Its future guest matrix remains a design until the complete static prerequisite succeeds and a separate actual run supplies its own evidence.

This directory adds only read-only evidence and analysis: no model, compiler, subject, privileged-provider or guest execution. Full Linux acceptance remains **HOLD**.
