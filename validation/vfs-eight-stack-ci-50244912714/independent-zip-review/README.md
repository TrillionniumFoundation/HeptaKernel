# Independent saved-byte review

The official artifact ZIP was downloaded once and its 44,221,142 bytes matched GitHub's SHA256 83fb9687115601936375b12bfac7650fbe26f998ef7e4c81e6a2ab7ca2c4275b.

The first data-only review stopped because it expected artifact members at the ZIP root. The actual upload namespace is `heptakernel-8180-vfs-eight-ci-01/artifacts/`. The saved-file method explicitly binds that complete namespace and verifies that the ZIP contains exactly the 326 original files and the two exporter files. It then verifies the complete original gzip, all 326 TAR bytes/modes and the saved original 13-root policy arithmetic. No source, original output, compiler, linker, objdump or Analyzer was rerun or changed by this review.

The commands projection's `pipes_closed: null` means that this short field does not exist in the original report. Original source/consumer contracts use `streams_complete`, `process_group_absent`, `parent_pipe_handles_closed`, and `output_readback_after_group_and_pipe_closure`; this ZIP review does not substitute a new value for them. The separate semantic saved-data review checks the original fields.
