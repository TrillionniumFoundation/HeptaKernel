# Directory copyout: normal-operation evidence

This capsule preserves the complete original R1 failure, its diagnosis, the
R2 normal-operation matrix, saved readbacks, offline reader controls, both
twelve-object graphs, static proofs and integration receipts. The six normal
cases passed on PC and Q35. Fault injection, invalid mappings, CPL3 entry and
default runtime integration are outside this evidence. Full Linux acceptance
remains HOLD.

| Qualified R2 result | Count |
|---|---:|
| Normal cases, each on PC and Q35 | 6 |
| Actual guest boots | 12 |
| Raw-frame transactions | 38 |
| Completely observed native returns | 194 |
| Physical sector reads | 73,748 |
| Complete guarded root bytes compared | 293,545,280 |
| Loaded native text bytes compared | 6,955,452 |
| Frozen source inputs | 222 |

The [implementation and reproduction guide](../../docs/native-ext2-dir-copyout-functional.md)
describes the twelve original HIA objects, complete retained-state observations,
independent models and unchanged stack policy. The cases cover a complete batch,
retained EOF, shared dup cursor, high32 input words, fully mapped page crossing
and the complete 81-record real ext2 root.

Both the root saved reader and the independent reader pass with zero new
compilations, native gate calls, native subject calls or guest boots. The
independent audit also rejects all 11 altered report copies at their intended
assertions. These reader controls check report consistency and scope; they add
no provider-control or guest-execution qualification.

R1 is retained as FAIL. Its eight observed native returns remain unqualified
by that failed complete observer. Independent byte reread confirms that its
entire native text matches and the sole observed stimulus difference is the
data-descriptor accessed bit, 0x92 to 0x93. R2's frozen fixture pre-seeds all
three descriptor accessed bits; the exact source diff is in the manifest.
Each attempt's source identities are verified against its own frozen inputs.

Both graph generations contain 24 actual subject compilations, counted once
per graph. Existing graph compilations are not recounted by the guest runs.
The separate original gate/guest/qualified-return counts are retained in
summary.json, without adding the failed R1 to qualified R2 results.

The archive contains 1481 original regular files / 501373007
bytes. Every member binds its original path, size, SHA256, mode and original
mtime. Original nanosecond timestamps are retained exactly in PAX mtime
headers; raw file bytes and modes are unchanged. Fresh independent archive
readback compares every byte
with its original, checks complete directory sets and rejects duplicate or
extra members. All external compiler/runtime/tool prerequisites are explicit.
The manifest identifies those prerequisites as external, with their original
paths, bytes, modes and hashes. Restore the qualified distributions and original
artifact paths before invoking the saved reader; this archive does not claim to
be a standalone toolchain distribution. The separate root readback checks every
archived original byte, mode and exact timestamp again.

The preserved `acceptance-current-146dd01` generation has no missing referenced
evidence or unreadable candidate-source inputs. Its overall result is HOLD,
with 17 gates, 422 syscall-table rows and 347 source-family obligations pending.
That receipt identifies its own candidate and is not relabeled as a later
upstream source identity.

Archive: 3252792 bytes.
SHA256: `d4f06f41e7bf0f87b8f69d851c5e5728fe88c999d6b9812c88d958a98e464f95`.

Packaging adds zero compilations, native entries or guest executions.
