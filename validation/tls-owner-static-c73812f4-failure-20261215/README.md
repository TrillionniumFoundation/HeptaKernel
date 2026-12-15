# Original TLS103 c738 static-build failure

Run [49439467862](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49439467862), job 152184871715, attempt 1, failed in step 18 after the original producer stages passed. The complete original log and run/jobs/artifact API responses are preserved unedited. No repository code, model, native subject, or guest was executed for this review, and the job was not restarted.

Step 18 ran from 01:39:55 to 02:26:50 UTC on December 15, 2026: 2,815 seconds by API timestamps. This was a physical-binding assertion failure, not a timeout. Steps 19 and 20 were skipped; full artifact upload succeeded. Artifact 16836580926 is 304,614,398 bytes with SHA256 `8e1408020f5001dbbf79a37bd449b1e21b67c0742ada4ab258733662b0c2d1ba`; the uploader reported 40,355 files. Its payload was not opened by this review.

The original log is 207,198 UTF-8 bytes, SHA256 `7cbdada37d34d4ff8296ac1bc856c8512df96b7c29a6524f90f979a143a317f7`. Its first BOM contributes two bytes beyond the JavaScript string length of 207,196. ANSI sequences and existing service redactions are unchanged.

## Source-confirmed mismatch

The old `check_disk_init_syscall_exit_stack.bind_physical` requires the exact ten-word context-constructor request. Word 8, byte offset 64, must point to `native_disk_init_timer_irq`. Both the 102 and new 103 syscall observers alias this old function. The 103 generator explicitly replaces that request word with `native_disk_init_tls_irq_callback`. These two exact source requirements are incompatible for the intended image. The six complete source identities are retained separately.

The real traceback reports this full-request mismatch at old checker line 419, reached through the new IRQ and syscall proof. Exact executable word values are not asserted because the retained artifact payload has not been inspected here. The proper repair is a separately versioned 103 physical observer retaining every old root/extent/disjointness/loaded-byte/stack rule and binding the exact new target and original constructor publication. This evidence commit makes no repair and alters no checker, release lock, image, reservation, or margin.

A complete 103 static PASS, completed four-stack receipt set, normal TLS runtime guest and default158 remain unqualified. Earlier producer credit stays separate. Reaching static_bindings is not substituted for reading the mixed gate's retained actual-entry receipt. Prior static cost counts are not an attribution of this elapsed wall time.
