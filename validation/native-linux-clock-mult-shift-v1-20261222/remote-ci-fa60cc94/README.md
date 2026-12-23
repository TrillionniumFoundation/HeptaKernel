# Clock multiplier/shift: exact remote native acceptance

The automatic time64 workflow at commit `fa60cc9400081690ac08be9fe62fb8de261cf90a` completed successfully: all 16 jobs passed, comprising 15 supplied-value time components and the separate readonly-alias job. Run [51377080877](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51377080877), attempt 1, includes the new clock multiplier/shift job `158736797136`.

This increment closes ordinary compiled-object, native-call and saved-result acceptance for the existing `native_linux_clock_mult_shift_v1` component. It preserves the source algorithm and its Linux shift-zero fallback with the final shift-one quotient. The earlier 118-control source campaign retains its own synthetic-only attribution.

## Observed execution

| Evidence | Actual result |
| --- | --- |
| Shared integration controls in this CI job | 118 passed |
| Original multiplier/shift HIA source controls in this CI job | 24 passed, 2,178 cases |
| Fixed tool restoration | 455 members checked; no new bootstrap |
| Subject builds | Two equal 6,352-byte object outputs; one admitted export |
| Linked subject | 17,648-byte library, complete 5,241-byte text and 352-byte ABI record |
| ABI | Parameters [1,1,1,7], five flattened words, u64 result, effects 12 |
| Static stack | 15,136 bytes required within unchanged 65,536-byte bound |
| Host execution | 17,424 calls: 2,178 original cases at offsets 0 through 7 |
| Results | 16,200 successes; 1,224 original raw-u64 EINVAL results |
| Complete storage comparisons | 1,319,208 root and guard bytes |
| Original call journal | 34,848 paired begin/return records |
| Saved verification | 17,424 rechecks; zero new compilers, decoders, library loads or subject calls |

The object and library retain the exact single export, no undefined symbols and no nonempty relocation sections. The review binds every original decoder instruction byte to the complete linked text, the original stack report, admission bundle/output and seal state, the one recorded subject load, loaded text and export address. All 97 source files and nine qualified-tool files match their fixed identities. All 97 source files also match the subsequent published `7be0cbbc` tree.

The independent artifact review compares every native record with the retained independent model record and synthetic full-root expectation, preserving raw 64-bit words. It is a read-only review and adds no native execution. The separately prepared local ordinary campaign remains unexecuted because this exact-source remote result satisfies the same supplied-value acceptance requirement.

## Original artifact and records

The [original GitHub artifact ZIP](original-artifact.zip) is preserved unchanged: 6,859,319 bytes, SHA-256 `fe493dcf892b479ca7bd11a5b14ec404fd2b514cfddb798617d31cb765ebec61`, Git blob `85dcefd45b106e9378e785b63ba184dc0db57010`. Artifact `17680509211` contains 384 files and 105,205,803 uncompressed bytes. The [archive index](archive-index.json) binds each original ZIP member by complete byte count, SHA-256, Git identity, CRC and observed ZIP mode. Every member was read completely.

The original [build](clock_mult_shift-build/report.json), [host](clock_mult_shift-host/report.json) and [saved](clock_mult_shift-replay/report.json) reports are available separately as exact original bytes. [Run metadata](time-run.json), [all job metadata](time-jobs.json), [artifact metadata](time-artifacts.json) and the [complete component log](mult-shift-job.log) retain the original GitHub responses and step authority. The [independent artifact review](artifact-peer-review.json) records the full verification and its limits.

ZIP mode bits are archive observations; the original build manifest separately records filesystem modes. The original linker, symbol-tool and decoder identities and command streams are present, but their entire system executable files are not included in the ZIP. No local executable is substituted. Original JSON/JSONL data and API response bodies remain byte-for-byte unchanged. The private temporary download URL and its transfer request are excluded from publication.

## Same-commit elapsed regression

The separate [elapsed workflow](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51377080726), attempt 1, also succeeded at the exact same `fa60cc94` source commit. The original [run](elapsed-run.json), [job](elapsed-jobs.json), [artifact metadata](elapsed-artifacts.json) and [complete log](elapsed-job.log) record all 33 source/native-support tests, qualified-tool restoration, three-object build, 50,118 public native calls and 50,118 saved rechecks. Artifact `17683015000` is 7,589,585 bytes with SHA-256 `656c82ea4a1c115a6e4132544e097c2c20990be3f5c665c575a66b5cd9950506`. That elapsed artifact is identified by the original metadata and log; it is not the multiplier/shift ZIP stored here.

## Remaining kernel integration

These results qualify the supplied-value ordinary component. Clock hardware, timekeeper state, interrupt/SMP behavior, actual clock syscalls and default-kernel integration remain open. Whole Linux acceptance remains **HOLD**, with `inventory_complete=false` and `full_rewrite_complete=false`. Existing whole-system inventory counts are unchanged.
