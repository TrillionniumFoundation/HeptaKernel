# Exact local kernel-buffer qualification

This evidence records execution of source `423908bbcdbf1c3eed1b7ebe2a53a19d571b9c65`. The local upstream checkout was deliberately nested beneath the project to exercise the corrected source classification. All 66 inputs (23 project, 43 upstream) were matched to their own Git blobs, and project status was empty.

The four native compilers were byte-identical: 912,902 bytes, SHA-256 `b61044437f5c7f7f23c3d94e597f30ec4ad276e1ba0fe1e0d150de253184135a`. The normal campaign passed 745 calls across 27 complete original objects. All 37 predecessor kernel/selector objects remained byte-identical. Seven new-profile compiler refusals and the two Core outputs/three Core refusals passed. The stack-normalization campaign separately decoded three accepted and five rejected fixtures with zero native calls.

`complete-evidence.tar.xz` contains 665 members: 664 complete original evidence files plus its inventory. Its 441,520 bytes have SHA-256 `9d9b93507f88af0fd6845af14e2d219785570d3c471d5cf0224efdd42eac3eec`. All original files total 13,806,655 bytes and were compared after a complete archive roundtrip. The archive contains the full final qualification directory, source snapshots, all four native compilers, every original subject/object/library/input/stdout/stderr, the observation journal, all stack normalization fixtures and the Git source-binding receipt. These are compressed original files, not regenerated summaries. Creating or replaying the archive adds zero native calls.

The adjacent JSON files provide the original full report, 628-file qualification inventory, separate static stack report, complete 66-input Git binding, archive inventory and roundtrip receipt. Paths in historical identities retain their actual execution locations; archive member names give the portable relative layout.

The independent GitHub CI at the same source is retained separately under `validation/kernel-buffer-ci-20261214`. Its actual run is `49340737632`, job `151836758677`; local execution is not relabelled as that CI execution. The earlier `248b4ed` CI receipt failure is retained there separately.

This is ordinary typed-buffer ABI and native compiler qualification. There are zero guest executions and zero privileged subject executions. Mixed-profile admission, physical/task authority, TLS hardware snapshot/commit and default runtime adoption remain unqualified. Full Linux acceptance is **HOLD**.
