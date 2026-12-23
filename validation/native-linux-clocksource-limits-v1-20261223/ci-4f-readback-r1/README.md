# Independent readback of the fixed 4f limits CI artifact

## Result and scope

The independent R2 reader passed against the original artifact for commit `4f0725a24f54779911b9e52379094f8e1525ed87`, GitHub run `51392743085`, limits job `158791370814`, artifact `17689385978`. It used only Python standard-library data reads. It imported or called no project module, compiler, decoder, gate, subject library, guest, or privileged operation.

The original [ZIP, seven reports, workflow API records and complete logs](../remote-ci-4f0725a2/README.md) were published unchanged at commit `8713c29c223f60997f069a448c2390296a57daa0`. The original ZIP is 7,520,586 bytes, SHA256 `344e93d5c2ec272c2b1e96fe1014e9c11f44da73261b3a36e358d92549262ca0`, Git blob `5058f9fd0e7d147f28dfd6b13658ed7d420d87f1`. It contains 415 regular files and 149,590,424 payload bytes. Every member was decompressed, CRC checked, and matched by complete bytes, SHA256, Git identity, and observed ZIP mode.

## What was independently checked

- All 99 build source snapshots match the fixed 4f Git tree, complete producer byte identities and recorded modes. Later main revisions were not substituted. The original 28-file leaf source-control snapshots were also checked against that tree and their original before/after records.
- All nine original qualified compiler files and qualification records match the previously fixed full identities. The two original subject compiler outputs are byte-identical. The original cap24 gate source, object, text, output, seals and static-load boundary are retained and bound.
- The original 7,608-byte object and 18,416-byte shared library contain exactly the same 5,721 text bytes and 992 metadata bytes. All three export records, argument codes, result/effect fields, symbol positions and sizes were checked; there are no imports, undefined symbols or nonempty relocations.
- Every instruction byte in the original decoder stream matches the complete saved text. The three saved stack requirements are 10,288, 6,640 and 15,568 bytes under the unchanged rule `3 * (body_bytes + 8) + 4096 <= 65536`. No decoder or stack analyzer was rerun.
- The one original sealed host load, loaded text identity and all three function addresses match the linked library.
- All 39,280 native observation rows match the retained 4,910-row source oracle and the separately recorded shared synthetic observations, including full raw-u64 arguments/results, order and case identity. All 78,560 journal events match exact started/returned pairs.
- The 37,344 mutable-view calls preserve complete guards and output geometry, including both 64-bit output fields. They include 26,080 successes and 11,264 refusals. The complete root/guard comparison covers 3,119,216 bytes.
- The 1,936 scalar repetitions are recorded separately and receive no memory-alignment credit. The export counts are 264 adjustment returns, 1,672 raw-delta returns and 37,344 max-nsecs returns.
- The original saved report records 39,280 rechecked calls and zero new compilers, decoders, library loads or subject calls. The original 130 shared source controls and 26 leaf source controls remain separate historical runs; this review did not rerun them.

These records close the retained native acceptance checks in this supplied-value scope. No extra local native run is needed for duplicate count credit. Full Linux acceptance remains `HOLD`; no clock hardware, syscall, default runtime, kernel, ownership or guest behavior is claimed.

## Preserved reviewer failure and correction

Reader R1, job `1a2a416bc9a-d253-14cc3`, really failed with exit 1 and complete 229-byte stdout / 456-byte stderr. It inherited the single-record fa60 gate-output tuple `(1,1,0,0)`. The original 256-byte limits gate output actually contains `(1,3,0,0)`, agreeing with its three ABI records and original prelink report. This is a reviewer assumption error, not a failed CI producer.

A separate stdlib-only diagnostic, job `1a2a4175d03-d253-14cdb`, retained the original output bytes and confirmed the tuple. R2 changes only that expected tuple and its independent output directory. The complete two-edit forward/inverse proof is included. R1 source, report, request, streams and durable job files remain unchanged.

Reader R2, job `1a2a4198bfa-d253-14cfb`, has authoritative exit 0, complete 245-byte stdout / zero-byte stderr, no cancellation or timeout, and status `PASS_RETAINED_CI_NATIVE_ACCEPTANCE`. Its original report is 97,561 bytes, SHA256 `4dd2287fbf0b389018e06150fd5ec53eb0e671ad8dbcca2400547383129c9a65`, Git `a02f7e31068fdc5a956138bd644a3dc260f54c75`.

## Complete evidence and limits

The independent capsule contains 99 regular members and 2,034,877 payload bytes, including both readers, full deltas and binding data, all six original reviewer durable jobs, original MCP requests/authority/full streams, the failed and passed reports, the complete independent member index, and six byte-identical retained CI reports. Its 143,284-byte archive has SHA256 `27f0b3b5db5efdd596e713d2ceccb01f8c1f2474ed421f30354aafe4240bae19` and Git `fa5e0ed283586833d52185703c136298767f6169`. All member bytes/modes were reopened and compared; all original inputs remained unchanged. The public root readback job `1a2a3fe0ba2-d253-14a6a` is preserved with all 13 original files through a raw-base64 record. The private transfer request, job and temporary signed download URL were never read or copied.

A bounded scan found no credential or signed-transport material in the original ZIP or public reader records. The archived explicit environment override contains only `TMPDIR`; this is not an inherited-environment dump.

The archive retains the original ld, nm and objdump identities and their recorded command/stream data, but not full copies of those system executables. ZIP mode bits are archive observations, not a fresh attestation of the original CI filesystem. The original gate has source/object/stdout/stderr and output receipts, but no separate gate-compiler argv record in this artifact. Workflow API and complete job logs provide the original CI process context separately. Saved stack evidence was checked against original text octets and formulas without executing an analyzer. No historical result was relabelled as a new execution.
