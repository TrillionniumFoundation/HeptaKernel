# Ordinary fstat CI author CLI correction

The first hosted ordinary five-object workflow failed before any HIA compilation. Run 51178209908, job 158065508301, passed the unsupported `--check` option to `tools/author_ext2_dir_fd_stat_owner_v1.py`. That exact published author supports `--write` and `--manifest`; its default invocation performs the complete read-only check.

The original stage returned exit 2 with empty stdout and a 199-byte stderr ending in `error: unrecognized arguments: --check`. The campaign remains FAIL. The original hosted archive/upload succeeded; that archive integrity result does not promote the failed campaign.

## Minimal source change

The CI command plan and the versioned Make fragment now call the author with no extra option. The author, HIA, ABI, compiler locks and all original qualification reports remain unchanged. A new CI regression test executes the exact planned author command, parses the real checked proof, checks the 1,336,192-byte owner / 4,096-byte output / 144-byte stat contract, and compares the complete source identities before and after execution.

Three source files change: the CI helper, the Make fragment and its CI test module. The independent six-object enumeration CI invokes its different R3 enumeration author, which does support `--check`; that exact invocation already passed in its own offline cohort.

## Actual red/green execution

The new smoke was first executed against the original helper in a separate before tree. It actually launched the original author with `--check`, obtained exit 2, and retained the complete parser stderr. That stderr is byte-for-byte identical to the hosted failure, SHA256 `9ea61aba251f9b46de20401ef7f63e047852123da8a19c517c3194aaa384df65`. The outer single-test process correctly failed.

Relative to the published inputs, the after tree changes only the two command lines and adds that test. All ten CI controls passed. The exact default author CLI returned exit 0 and reported both source_exact and abi_exact. The full before/after input identity maps were equal. The original deliberate exit-7 and timeout controls also retained their real streams. A Make source-target dry-run confirmed the corrected command without executing its printed pipeline.

Execution job `1a29fe72c06-d253-d69f` completed with exit 0, no timeout and no cancellation. This cohort ran two real author CLI attempts and two other ordinary Python process controls. It ran zero HIA compilers, admission gates, native subject functions, privileged operations or guests. It does not replace a successful hosted build; the subsequent ordinary push workflow must execute independently.

## Raw evidence and integrity

The capsule includes the complete 316 inherited CI input files, the three corrected source files, the new before-smoke test, the actual before/after process records and streams, exact driver text, original tool responses and the small hosted failure excerpts read from the original ZIP. Each included source and archive member is fully read back and checked by length, SHA256, Git identity and file mode.

The full original hosted ZIP remains a separate retained artifact. Its identity is 2,870,814 bytes / SHA256 `6b9220592b076a37394227291b662f743316146fc41d68bfb1eb3167d7d56202`; its inner 330-member XZ is 2,745,592 bytes / SHA256 `e775d6325fe9d48a26cb17cb3ef4adfecc91d14b890a96665e185dda560ea81e`. This small correction capsule contains the exact failure stage and its extraction/readback record, and does not claim to contain the full hosted ZIP.
