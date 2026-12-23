# Fixed fa60 mult_shift CI: independent read-only evidence review

The original GitHub Actions run `51377080877`, job `158736797136`, at commit `fa60cc9400081690ac08be9fe62fb8de261cf90a` retained artifact `17680509211`. The original ZIP is 6,859,319 bytes, SHA256 `fe493dcf892b479ca7bd11a5b14ec404fd2b514cfddb798617d31cb765ebec61`, calculated Git blob `85dcefd45b106e9378e785b63ba184dc0db57010`. Root owns its download/publication and the separate original GitHub API/job-log records.

## What the independent review establishes

The standard-library data reader fully reread all 384 regular ZIP members, totaling 105,205,803 payload bytes, and checked every member against the frozen SHA256/Git/CRC index. It did not extract or execute archived programs.

All 97 build source snapshots match the independently measured local preparation closure and the fixed published source identities. All nine required compiler/qualification files match their original frozen qualified inputs byte for byte. The original two subject compiler outputs are identical 6,352-byte ELF objects; the retained linked library is 17,648 bytes. The full 5,241-byte text and 352-byte ABI metadata agree across the object/library. The single export has parameters [u64,u64,u64,mutbuf], five register words, raw-u64 result, effect mask 12, contract 1, with no imports or nonempty relocations.

The original cap24 gate receipts, immutable bundle, gate output, complete gate text, seal value 15, GNU-only link command, and zero subject loads during admission remain bound. All 840 saved decoder rows account for every original text byte. The original body bound is 3,672 bytes; the unchanged requirement is **3 * (3,672 + 8) + 4,096 = 15,136 <= 65,536**. No stack analyzer or decoder ran in this review.

All **17,424 original native observations** equal the retained 2,178 model vectors at eight alignments, including complete raw-u64 arguments/results and complete physical roots/guards. All 34,848 started/returned journal records match their exact case/alignment order. The reader recomputed 1,319,208 compared bytes, 16,200 success returns and 1,224 raw EINVAL returns (18446744073709551594). The original saved report binds to the exact host report and rechecks 17,424 returns with zero new calls, loads, compilers or decoders.

## Reader history and execution boundary

- Discovery job `1a2a3bbb7a0-d253-1441e`: exit 0; complete stdout 199 bytes, stderr 0.
- Reader R1 job `1a2a3be3ff3-d253-14459`: exit 1; complete stdout 229 bytes, stderr 409. The reviewer omitted the original validator's nonzero-size condition and incorrectly rejected the zero-length allocated `.eh_frame` section. This is a retained reviewer failure, not a producer failure.
- Reader R2 job `1a2a3bf172e-d253-1446d`: exit 0; complete stdout 245 bytes, stderr 0. The narrow revision restores the exact original nonempty-section condition, records zero-size allocated sections separately, and uses a fresh output. The full forward/inverse delta and both original drivers are retained.

All reviewer phases performed zero project imports/functions, compiler/decoder/gate execution, subject loads/calls, guest or privileged actions. Existing CI results receive no local-machine execution credit. The independently completed local preparation (97 sources / 52 AST modules / Q9) remains separate; its planned local build/run/verify requests were not started.

## Remaining limits and decision

The retained CI evidence satisfies the same supplied-value mult_shift native acceptance scope; repeating local build/host/saved solely for duplicate call counts is unnecessary. Original ld, nm and objdump identities/streams are recorded, but their complete executable files are not ZIP members; current desktop versions are not substituted. ZIP permissions are archive observations, not independent proof of the original filesystem modes. Original outer CI authority/logs are supplied separately by root. This review does not rerun the original stack analyzer or make any kernel, hardware-clock, default-runtime, guest, or general Linux conformance claim.

No temporary signed transport URL, credential, or private download request is present in these review records.
