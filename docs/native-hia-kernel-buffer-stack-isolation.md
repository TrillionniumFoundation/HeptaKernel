# Isolate the typed kernel-buffer stack observer

## Current canonical checker binding

The source-separation record below describes the 2026-12-14 release. The
canonical boot checker subsequently changed in
fba02a1034d27ef17ffe0278192a88a1589c9903 to bind both objdump REP renderings
to the same four exact instruction encodings. Current qualifications pin its
33,004-byte SHA256
5a91d2da50399ad05544a6dc4bb3982d6e9255ecf958be374f3b9f6fe840b0bb.

The independent typed observer remains byte-identical to its archived
32,792-byte source and keeps SHA256
9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49.
Current reports record the reviewed canonical commit and set
legacy_stack_checker_byte_identical_to_released to false. They preserve the
original compiler, capacity, stack-policy and object checks. Historical
archives and released source locks keep their original bytes and identities.


## Concrete integration failure

Main source `186f95939a37f129497d0369aee9e545f5a87870` changed
`tools/check_disk_init_boot_stack.py` to admit three exact RAX sign-extension
encodings. The isolated kernel-buffer qualification needed those encodings,
but the compact release's 53-file source closure also includes that complete
file through `compact_frames.py`'s imports of `decode` and `direct_target`.

The actual compact run 49350309245, job 151869477538, reproduced four identical
867,375-byte native compilers with SHA256
`cb51f78aa2ca0de5da8a413052610da94ba8a16c454991aaf6415c56657b2f1f`,
then refused the final candidate/released-lock equality comparison. A read-only
comparison of the 53 released input Git blobs found exactly one changed file:
the stack checker. The complete candidate-lock artifact must still be inspected
before claiming that no other candidate field changed.

The frozen source-input digest is
`7a8f73d58d59ef31fefce625760caf7f6f280072c6c6441930e2c5c6e26d6ce2`.
Replacing only the checker's hash computes
`710ce7d31227688a85a0050e6a726d0bcd0ac70e0854d431e5de2283a24cf076`.
This source drift is sufficient to fail the strict released gate; a successful
compiler rebuild does not waive that gate.

## Exact source separation

The repair restores the canonical boot checker byte for byte to its released
Git blob `21dc285a6edaff200e0207a59ad6c95a097646c6`, SHA256
`bdd029a8dce12820d186d261c4095d6ae5fca880a2a56cc0f83f211485a20b37`.

The complete previously qualified 32,792-byte extended checker is copied,
without a text edit, to `tools/check_hia_kernel_buffer_stack.py`. Its Git blob
remains `e1f11683ef0d0447d31929ecfcceb0a2fc426461`, SHA256
`9d81104685c9f4e2b95bd7b0274f88244bbae1f1aa91cb7add4101aed30bab49`.
This is an explicit independent module. It does not patch, rebind, or monkeypatch
the canonical boot-checker module.

Only the new kernel-buffer qualifier and its decode-only signed-normalization
test import the independent observer. The latter owns its small assembly and
decode helper, because importing the old test's `assembled` function would
continue to resolve that function's original global checker.

The typed qualifier captures the independent checker, its actual imported
dependencies, the unchanged policy, the signed test, this explanation, and the
restored legacy checker in its full source inventory. It pins both checker
byte identities before beginning native qualification. The immutable HIA
compiler source, 192/2048/11000 authoring limits, 16,000 relocation capacity,
2 MiB workspace, all production locks, and all original provider objects are
unchanged.

## Required new execution

The narrow branch `codex/hia-compact-kernel-buffer-stack-20261214` matches
the existing compact workflow and the added typed-buffer branch pattern.
Compact must reproduce its original released lock exactly. The independent
typed profile must reproduce all four native compilers, 37 complete original
objects, 27 ordinary subjects and 745 actual calls, seven compiler refusals,
and the three accepted/five rejected decode-only normalization cases.

The signed normalization cases execute zero fixture instructions. The ordinary
profile cases use their existing complete allocated buffers. No hardware,
guest, heap-ownership, fault, or streaming-SHA execution is added by this
source separation.

This repair is a source candidate until those actual runs complete. Historical
423908b typed-profile success and the earlier compact release remain separate
evidence; neither is relabelled as execution of this new integration. The
original released locks are not modified or replaced.
