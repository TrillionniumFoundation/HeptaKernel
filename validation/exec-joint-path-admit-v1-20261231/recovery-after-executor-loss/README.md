# Admission evidence recovered after executor loss

The complete two-call compiler artifacts were read in full before the executor changed and are saved under ../compile-checkpoint. Both exact original selected-compiler calls exited zero with identical 55568-byte objects. No object was executed.

The first composed source smoke failed at the original shared 20,000,000-instruction limit. Its complete supervisor observation, exact child command observation, empty child stdout and 7187-byte child stderr are preserved. The stderr bytes were extracted from the complete observed supervisor output and matched its original recorded SHA-256 exactly. Its per-case roots and write trace were lost with the owned directory and are not reconstructed.

The following positive smoke exited zero under an explicitly changed composition scope. Its actual counts were caller 7,691,389; complete gate 16,277,891; wrapper 14; total 23,969,294. The original interpreter was unchanged. Its complete returned supervisor observation and last child summary are preserved; its full child stdout and case roots/trace were not obtained before the executor loss. It is not an old-whole-chain-20M pass or complete byte-replay evidence. This smoke had zero actual abort calls.

The final candidate source harness adds continuous VM/root/loan/write/provider identity accounting, entry/exit counters, exact original abort status handling, and explicit controls for skipped gate, skipped cleanup, wrong cleanup-error precedence, unended loans and repeated phases. The 24-case invocation was interrupted by executor key change. Its terminal exit is unknown and its owned directory was then confirmed absent. No complete suite PASS is claimed. The original 50-case caller and 109-case gate campaigns were not rerun.

The archive process returned 137; its cause is not inferred. No completed archive or strict restoration is claimed. The failed/interrupted attempts are immutable observations; a future new attempt must have its own path and records.
