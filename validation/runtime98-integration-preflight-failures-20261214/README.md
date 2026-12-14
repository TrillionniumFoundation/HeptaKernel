# eb678 runtime98 integration: original CI failures

Source: eb678e90751ad918a15b1bbd60d552bb47209149. Both complete original job logs and exact run/job/artifact API metadata are retained.

Ext2 run 49363259826 / job 151915874340 failed at step 12: source identity collection could not stat docs/native-disk-init-nonblock-runtime.md. All native compiler/image/full-matrix and final-runtime-receipt stages were skipped. Earlier descriptor and Python loader-alias checks passed.

IST1 run 49363259926 / job 151915875718 failed at step 12 with exit 1. The logged sh -e starts with test -s on compatibility/hia-bootcall-toolchain-lock.json, then the analogous compact path. Both flat paths are absent; the released files are under compatibility/hia-bootcall/toolchain-lock.json and compatibility/hia-compact/toolchain-lock.json. This source-backed guard diagnosis is not a lock-content or native-capacity result. Earlier compiler steps passed; complete-image and fault-proof stages were skipped.

Log identities: ext2 160821 UTF-8 bytes, SHA256 20f62463436952e4ed4bb34ff7fdfe95edfc6984829e5721641341fec68c650d; IST1 180819 bytes, SHA256 ea3fe7dc4629e5b88813a2e1601319c1d2c7ebdccc9fc9acddf6f77cc4844a12. API logs were reread after reset and matched the earlier hashes. No normalization applied. Artifact ZIP digests are GitHub API observations, not independent ZIP downloads.

Later fb4866 preparation does not change these failures. Runtime98 and full Linux acceptance remain unqualified/HOLD. No repository program, native subject, guest or new probe was executed by this reviewer. No refs moved.
