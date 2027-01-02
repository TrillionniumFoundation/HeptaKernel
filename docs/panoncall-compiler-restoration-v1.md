# Restoring the complete released PanonCall compiler

The prepared shared anonymous-memory coordinator requires the released
`hepta.hia.program.panoncall.v1` profile. The existing production toolchain
restorer supplies thirteen other profiles. This entry admits a separate
PanonCall directory from the repository's original complete release evidence,
providing a reproducible fourteenth compiler input for a fresh runtime builder.

## Commands

Run from the repository with a fresh absolute output path outside the checkout:

```sh
python3 -I -S -B tools/restore_hia_panoncall_compiler_v1.py --check-capsule
python3 -I -S -B tools/restore_hia_panoncall_compiler_v1.py --output /fresh/panoncall
python3 -I -S -B tools/restore_hia_panoncall_compiler_v1.py --verify-only /fresh/panoncall
```

Pass `/fresh/panoncall/released` to a consumer's PanonCall directory argument.
The executable is `released/compiler-rebuilt-2`. A consumer continues to call
`bootstrap_hia_panoncall.validate_compiler` before compilation.
The existing thirteen-profile directory retains its original qualification.

## Complete admission of the original evidence

The input is the existing
[complete PanonCall evidence](../validation/native-hia-panoncall-20270101/README.md).
All 4,263 archive members, totaling 167,849,961 uncompressed bytes, are checked
before restoration. Exactly 677 released files totaling 23,650,073 bytes are
selected. The complete archive also preserves the original failed attempt,
candidate construction and supporting producer evidence.

| Bound original input | Bytes | SHA-256 |
| --- | ---: | --- |
| Complete evidence archive | 6,215,696 | `04c7631bbcf4fe156a65a14b6ea2c352f5c45909ece4bd1ea192ce3733046c33` |
| Complete original manifest | 1,514,278 | `041c2f86f862aabc1e06dfeb7c17290e2b98ca8a8b76cf597aba845bae598219` |
| Original released report | 379,261 | `252ef25265c365247b3c8de73af455fdc69faec5f0f25fe5289f3f4e2c8b52c1` |
| Original release lock | 105,530 | `48316104e94fb4882df53aba701d6afcf580c26b0e0addcd02d4454a0ea32144` |
| Released native compiler | 881,870 | `c683f77a9dcdecbb51f8c69308e134a48366ab660fdafb78600660bff7208f2f` |

The restorer pins the existing shared restoration implementation, rejects
noncanonical or duplicate member names, and verifies every original member's
complete content, size and mode. Links, special files, sparse entries,
unexpected members and incomplete inventories are rejected. Files are
created with exclusive, no-follow operations in a fresh private directory.

The original 70-file verifier source closure is checked against the archived
snapshots and released source-closure digest. The current lock, unchanged
shared restorer and new consumer bring the complete consumer binding to
73 files. Sources, modes, capsule inputs and the restored tree are checked
before and after qualification.

The original complete `bootstrap_hia_panoncall.validate_compiler` runs under
the existing read-only, data-only audit guard. It checks the four native
compiler images, both bridge images, authored HIA sources, original
qualification observations, probe metadata, all artifact receipts and the
exact release lock. Its 33 actually imported repository modules are covered
by the consumer source binding.

The generated compiler and historical reports retain their original bytes.
The new root `report.json` records the restoration and admission separately.
Saved verification recomputes that complete receipt and rejects changed
sources, capsule inputs, file inventories, modes or original observations.
Original absolute-path fields and execution records remain intact.

## Actual validation on 2027-01-02

The ROG execution completed all four stages:

| Stage | Observed result |
| --- | --- |
| Ordinary Python boundary suite | 29 tests passed |
| Complete capsule and source admission | PASS; all 4,263 members checked |
| Fresh released-tree restoration | PASS; 677 original files restored |
| Independent saved readback | PASS; complete receipt reproduced |

The validator audit log records zero prohibited execution events and zero
reads outside the checkout, restored tree or standard library. Restoration
performs zero HIA compiler invocations, zero native subject calls and zero
guest boots. Fixed-point and qualification observations retain their
original released provenance.

The synthetic suite checks candidate/released confusion, changed reports or
locks, missing and duplicate entries, path traversal, false counts,
nonfinite and duplicate-key JSON, changed modes, altered payloads, extra
files, links, and prevention of subprocess execution, dynamic loading,
writes and outside reads.

The actual restoration receipt is
[readback.json](../validation/panoncall-compiler-restoration-v1-20270102/readback.json).
Its 33,175 bytes have SHA-256
`7afccbb6e6e385c60ba0901aaa3bb4e3cdebe5c20668bf72f67af75dac0c870d`.
The original execution-stage record is
[execution.json](../validation/panoncall-compiler-restoration-v1-20270102/execution.json).

## Continuous verification and runtime integration

The [dedicated workflow](../.github/workflows/panoncall-compiler-restoration-v1.yml)
runs the boundary suite, complete capsule check, fresh restoration, saved
verification and final readback. Its 79 exact trigger paths include all
73 consumer sources, both capsule inputs, the tests, workflow, document and
archive consumer. It preserves current consumer and original capsule bytes,
the complete restored tree, logs, and an archive with independent member,
mode and content readback.

Hosted run [53283213180](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/53283213180)
at commit `8445d1665ccafd4fc638dcc654dfc89dd8a90336` completed successfully.
Its complete job log records 29 tests, all 4263 capsule members, 677 restored
files, independent saved and final verification, and a complete 799-member
archive readback. Restoration still performs zero HIA/native/guest execution.

Artifact `panoncall-restoration-53283213180-1`, ID `18460767183`,
contains 9936588 bytes. Its GitHub-reported ZIP SHA256 is
`6d1e0eca30f3d06987adb6c59785ad38b812b8e05b9b0e916561b0b81608c655`.
The identity comes from hosted artifact metadata; a separate local download
of that hosted ZIP is not claimed.

The [fresh runtime120 route](prepared-runtime120-fresh-build-v1.md) now
passes actual source compilation, complete image binding, all four original
stack gates and independent saved-build admission using this compiler.
Guest qualification and default selection remain separate.
Whole-Linux acceptance remains **HOLD**.
