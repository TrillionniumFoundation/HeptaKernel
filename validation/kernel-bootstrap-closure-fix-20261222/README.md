# Checked kernel bootstrap: source-closure repair

The released tools/bootstrap_hia_kernel.py is restored exactly: 4799 bytes,
SHA-256 abf680b69737560a408965e9e37ace51fcd04fafbc3f9887809175a7f8a0f998.
The new checked invocation layer performs the original admission sequence and
checks the atomic observer, then calls the unchanged original main function.
Every original compiler, source, artifact and post-build qualification gate is
still executed by that function.

Make and the two active root-stat/frame CI workflows are based on
bb7e890405121d1a568f0df0f0a04dea816cd8ca. Make adds one include defining checked
bootstrap and preflight-test targets. Both workflows run the regression before
native compilation and use the checked entry. Historical workflow command
bindings and every lock remain unchanged.

## Actual verification

The r2 invocation, make test-hia-kernel-bootstrap-preflight PYTHON=/usr/bin/python3,
passed all nine tests. Cases use real clean and sparse Git checkouts; the
qualification child is an explicit test double. Coverage includes missing
observer refusal before the child, dirty source, exact commit pin, owner selector,
retained output, the original child/report path, real validate_compiler refusal
of the unqualified double, byte identity of the released bootstrap, and the
complete user-views source mapping against its unchanged release lock.

The 53-input mapping has SHA-256
4f50e445fa0c904dd29626c15e43aa166613522538e9890b6f6be94d80ac24b1;
source-closure.json retains the actual mapping. Packaging rereads all 205 copied
compatibility JSON files against the original copy inventory. A real make -n
checks the complete Makefile and quoted root/output paths containing spaces.
Both modified CI invocations and their test ordering were checked.

The first r1 run is retained unchanged: eight cases passed and the ninth raised
FileNotFoundError because the isolated copy lacked src/. All missing declared
inputs were then copied after matching their exact CI-commit hashes, and r2 ran
in a fresh output directory. Its original command/stdout/stderr and exit code 0
are retained. The original failed r1 is not relabeled.

Tests used the actual /usr/bin/python3 executable recorded in the command.
packaging-environment.json records its observed version and file identity at
packaging time, not a fabricated test-time before/after receipt. Every retained
stream has its byte length and SHA-256 in member-index.json.

New compiler bootstraps, kernel-native calls, full image verifications and guest
executions are zero. Native qualification in the repaired CI remains a separate
gate. Source tests with an explicit child double are not a compiler qualification.

## Original CI failure

Run https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51008385444,
job 157480692696 at 808e6e41f84b6dbee0de5c92232b5857d19b6fc6, failed the exact
release-lock comparison at bootstrap_hia_user_views.py:314. job.log is the
original decoded job output. Original artifact ID 17526354246 contains the
16737472-byte ZIP with SHA-256
c260f3e71e5194c8b4c49102151be9075b6335f8aeb0e002e91833aa013d783e.
That original archive is not duplicated here.

The read-only diagnosis found one different lock field, source_inputs_sha256:
the CI mapping was ecc2e228f6ab607e17e066d8826159393684215e7b8210e78502068aa41119a5.
Its sole changed input was bootstrap_hia_kernel.py, from the observer preflight
added by 6ee967955c1d1a5be65e63e7c6fdb9ee771b8abc. Four actual compiler files and
both bridge files matched their release identities; the whole stable
qualification object also matched. The outer CI bootstrap remains FAIL.

## Readback

member-index.json lists the length, SHA-256 and mode of every other regular
member. It excludes itself; the archive digest binds the index. Packaging
compares every archived member byte-for-byte to the retained payload and checks
for unsafe paths, duplicates, links and special members. The separate readback
receipt contains the complete archive identity and successful readback result.
