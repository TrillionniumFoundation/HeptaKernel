# Legacy getdents owned enumeration in HIA

Status: `CLEAR_SOURCE_ONLY_UNEXECUTED`.

The new `ext2_dir_fd_stat_enumeration_legacy_v1` source adapts the resident owned-directory enumeration protocol to x86-64 syscall nr78. Its two public entry points are `native_ext2_dir_owned_legacy_probe_v1` and `native_ext2_dir_owned_legacy_replay_v1`. Both require the exact pinned `native_ext2_dir_fd_dispatch` implementation from `ext2_dir_fd_stat_owner_legacy_v1`.

## Source change

Nine exact text changes preserve the original29-function HIA structure. Twenty-three complete functions are unchanged; the two public wrappers change names only. Four private functions change the selector and legacy record fields. The three selector guards require the full64-bit value78. The filename starts at offset18; its trailing NUL is checked at offset18 + name_length. Type is read at `record_start + record_length - 1` after the complete record has been bounded by the actual returned prefix.

The inode, cookie and two-byte record-length fields retain offsets0,8 and16. Record alignment remains `(name_length + 27) & ~7`. With names bounded to1..255 bytes, record lengths are24..280 and the final type read stays inside the4096-byte staging region. Padding is not interpreted.

## Owner transaction

A successful positive probe checks the actual candidate bytes, record cookies and complete expected FD authority, then restores the entire18560-byte authority interval before marking the protocol READY. Replay starts from that restored authority and checks the retained request, phase and sequence.

A nonpositive provider return goes directly to DONE with the provider's actual committed cursor and generation. Negative first-live and zero-result EOF transitions can therefore advance position. The ABI explicitly records this behavior. A changed cursor at terminal generation returns EOVERFLOW and cannot become positive READY. At MAX-1, restoring the provisional positive probe allows replay to commit one final transition.

Replay uses complete-record cookies for a reported copied prefix. It retains the full original raw count and verifies the actual replay result and authority. These source paths account for a caller-reported prefix; they do not perform faultable user-memory writes or the final user d_off patch.

## Preserved protocol and exact inputs

The416-byte protocol, saved128-byte request, sequence, phase transitions, complete backup/restore, owner/system root extents and exclusive immutable-image preconditions are unchanged. The protocol is a state machine under its caller preconditions, not an authentication mechanism.

The source author binds42 existing core inputs totaling1,289,966 bytes. Including the three new HIA/ABI/author files gives45 sources and1,381,950 bytes. This enumeration-core cohort is distinct from the owner reference/contracts cohort that also has45 files.

The ABI was transformed as raw text through10 exact windows. Twenty inherited top-level field bodies remain exact. In particular, the complete unsigned64 literal18446744073709551611 remains unchanged; the ABI was not rewritten through a lossy numeric JSON conversion. Eleven complete Python function bodies are retained from the source author provider.

The complete source history, derivation, source manifest and independent reviews are stored under `validation/native-ext2-dir-fd-stat-enumeration-legacy-v1-20261230/core-source-r1/`. All45 prior owner-core history members remain unchanged, alongside the new source and its evidence.

## Qualification still required

This increment has source and inventory review only. The readonly author has not run. A finite legacy enumeration reference/contracts package, actual HIA compilation and linking, machine-call ABI checks, compiled-stack bounds, native probe/replay, faultable user-copy completion and default-runtime integration remain separate work. The existing65536-byte stack budget with multiplier3 and4096-byte reserve is retained as a requirement, not inherited as a PASS. Full Linux acceptance remains HOLD.
