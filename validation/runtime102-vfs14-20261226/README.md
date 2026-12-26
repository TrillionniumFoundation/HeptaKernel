# Runtime102 original VFS14 campaign: actual execution

The unchanged runtime102 image passed all 14 original VFS cases on `pc` and
`q35`: two large-directory, four path-stat, four newfstatat and four usercopy
boots. The aggregate observed 554 syscalls, 550 completed returns and four
nonreturning terminal calls. The original producer's complete saved-artifact
replay also passed, with zero additional guest, compiler or native-host calls.

The authoritative `ai395` job `1a2b469eca7-d253-35235` exited zero after
368.0210509749886 seconds. Its only launch used idempotency key
`hk-6bd13-runtime102-vfs14-r1` and source commit
`982226e273f3655a257fa246d1df2db904647bf1`. Exact commands, all source and case
identities, individual counts and complete small logs are retained in
`execution-evidence.json`. Driver stderr was empty; the outer launcher emitted
one newline. `process-final-state.json` retains the authoritative durable state
and `saved-replay.json` retains the final original-observer replay receipt.

## Original retained evidence

The complete 10,233,838-byte aggregate remains on `ai395` at
`/tmp/heptakernel-6bd13af-20261226-runtime102-vfs14-r1/report.json`, SHA-256
`e20e5a3779be33897902a1b0aef8cc9f5578d64dcb1b9e780232f752c2dae8df`.
The original case directory retains 3,003 artifacts and 627 frozen source
identities. The compact 30,444-byte evidence was transferred byte-exactly,
SHA-256 `12621845574c83bd1b29cc01535836dbfd2970e8db1bac59cfb1364f02a1726f`.

A deterministic report-only gzip remains at
`/tmp/heptakernel-6bd13af-evidence-20261226/vfs14-r1/report.json.gz`:
701,401 bytes, SHA-256
`0f23fa1c46a07d0881ea93a25493483a96451e6080a23d97b41de6932f4b1cdf`.
It does not contain the separate raw case corpus.

## Scope

`full_vfs14_matrix_qualified` is true. The original newfstatat invocation keeps
`root_paths: false`; this campaign does not claim its separate root-path mode.
Usercopy observations retain the initial six frames, observe no supervisor page
fault and release the tested anonymous pages. The general runtime, complete
consumer matrix, production default, general usercopy and scheduler/SMP gates
remain false; whole-Linux acceptance remains `HOLD`. These 14 guest cases cover
four existing workflow targets. The 83-target inventory is a different count.
