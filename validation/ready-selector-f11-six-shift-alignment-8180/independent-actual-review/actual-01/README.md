# First independent saved-data review: preserved failure

The newly authorized reviewer `ff34b242de1d5de2da89e23ce3e1dddcbec316fd` was invoked exactly once under recipe `c5c14e41762492e8263e36c5874f4be1c359ae9b` and ROOT gate `7e51b2c734ebe147f6c087dde0d4dac225635195`. Original terminal `fa4742` completed with exit code 1, no session, empty stdout and 1,098 bytes of stderr. The output directory contains only the independent failure marker. This invocation is consumed and is not to be replayed.

The first failure was `Refusal: original trace operation class matches saved raw row` in `trace_rows`, reached from the six-shift saved-path comparison. The reviewer completed full original custody and the source declaration/raw inventory binding before this refusal. It did not complete the six guards, saved result stores, integer range exclusions or separate alignment relation and produced no successful review report.

All 30 whole before/after identities remained equal, and `afterread_failures` is empty. This preserves evidence of unchanged inputs; it does not turn the failed review into a success. The captured failure contains the complete original traceback and all before/after receipts. `saved-readback.json` retains the distinct bounded read-only capture source, invocation and original `cea77d` exit-zero response; it does not call the failed reviewer.

The complete command, immediate `de1641` fresh-path check, original initial/terminal, whole streams and failure identity are retained in `original-execution.json`. No author checker/proof, decoder, archived method, target, compiler, guest, loader or owner was called. No ref was changed. Subsequent schema diagnosis or any corrected new version must remain separately identified and receive its own authorization.
