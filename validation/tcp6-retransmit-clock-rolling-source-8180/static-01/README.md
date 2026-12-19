# Rolling TCP/PIT clock: new static checker source

The new checker is **source-only, not syntax-checked or run**. A separate ROOT gate is required after complete review and preparation. The rolling HIA candidate and all old callers remain unchanged by this package.

## Complete fixed inputs

The ten-input manifest is `dc570021bc9a5f9629d3c9f0782ca260ac632033` (3646 bytes; SHA256 `3ebb528ed45643e830452652d320e1240746b5be483ae3198fb13a2b0c4a0ae2`). Its complete role files total 414,961 bytes: candidate, parent, original provider, ABI, complete derivation, invariants, consumer relations, source ledger, original TCP timer and old bounded elapsed-timespec view.

The method at `tools/check_net_tcp6_rolling_clock_source.mjs` is `d73adbc8b6239d205ca932b560ebe4fe77cfc086` (46348 bytes; SHA256 `c2d009759b41deb9c800bf3c2748c2d35418806f26a8e5cdc0b292cf48ea2921`). Every input is checked by complete byte count, SHA256 and Git blob hash. The method imports only Node built-ins. Its source-design record identifies the five I/O helpers copied exactly from the prior static checker; the new parser and source/integer checks do not import any project module.

## Source relationships

All 28 functions and the complete header/export list are compared. Four functions are reconstructed forward and backward; 24 complete bodies remain identical. The explicit `quota_to_capacity` field is consumed before f10's ordered edits: the 16 original offsets are checked, descending replacements produce the normalization, and inverse offsets account for the three-byte length change. Later edits are reversed before undoing normalization. The existing derivation is preserved.

The new strict scalar parser reads decimal constants directly as BigInt. It checks local SSA use, phi/return types and every direct call's declaration/effect containment. Operation type/effect rules apply to the four changed functions; recognized x86 I/O/MMIO syntax does not prove device semantics. Expected source inventory: 189 calls, 35 changed-function phi edges, 26 changed-function blocks.

Structural checks bind all six f10 capacity/limit forwarding edges, guards before its first port I/O, limit publication before magic, active E<L, terminal phase 3 and the active-only f13 reader. They retain the private call chain and complete original frame bounds through exact source identity. Record slots affect the address only; the stored previous epoch remains global. Eight qword fields, each represented by two write32 operations, and forty frame copies retain the complete 224-byte extent.

## Integer scope

All C=1..512 and every slot below C are enumerated: 131,328 capacity/slot pairs. Bounded epoch representatives include wrap points and near-u64-limit values. Three retained windows per capacity include a near-maximum window. Hashes are streamed; no lifetime-sized log is allocated.

These data checks supplement a general integer argument. Active 0<=E<L<=M, with M=UINT64_MAX-17, makes next=E+1 nonwrapping. For C>0, Euclidean Q=floor(E/C) has 0<=Q*C<=E and 0<=E-Q*C<C. The source's wrapped multiply/subtract therefore equal mathematical operations on this domain. The complete record ends no later than 5,488,768. The u64 epoch space is not exhaustively tested, and no compiler or machine proof is claimed.

The usable deadline requires A+T<L: terminal E=L enters phase 3 and cannot be a successful f13 sample. From zero, deltas 649 and 1215 require minimum limits 650 and 1216. Seven existing TCP deltas and upper origin boundaries form 42 arithmetic cases. Actual scheduling, successful rearm and normal device operations remain premises.

Both independent reader counters retain 1,048,576 limits. The final admitted increment may reach that value; later admission fails. NIC/rearm bounds, manual stop and ownership restrictions remain. Twelve bounded in-memory source mutations test syntax/type/policy rejection without using source-hash mismatch as the refusal. They do not alter original files.

## Consumer and physical boundaries

The prior consumer JSON records old two-argument preparation and linear readers. This checker binds that record; it does not reopen all fixtures named in the larger source ledger or adopt them for the new ABI. The frozen old elapsed-timespec view still uses quota<=512. Any separately introduced rolling elapsed converter is outside these ten inputs.

IF-clear, sole BSP, exclusive physical ownership, normal privileged operations, mapping/access and nonaliasing remain external premises. Split qword accesses are not atomic snapshots. No concurrent ring-reader protocol, wall-clock, nanosleep, infinite-liveness or whole-kernel acceptance is asserted. No default route is changed.

## Frozen future recipe

The separate recipe fixes a new root, clear environment, 128 MiB Node old-space budget and 30-second TERM timeout plus five-second KILL grace. Preparation comprises 13 regular nonsymlink single-link 0600 files: ten role files, method, manifest and recipe. The method rereads the 12 role/method/manifest files completely afterward. Stable stats exclude atime and retain integer fields as decimal strings.

Any final Node `--check` is separately authorized syntax-only preparation. It must not import or invoke this module. The actual method is limited to one invocation; failed or unknown dispatch consumes the gate. Complete original initial/session-if-any/terminal records, stdout/stderr, report or failure and whole afterreads must be preserved. A report without a successful external terminal is insufficient. Redirect-created stream modes are observed, not claimed as 0600.

Source package creation invoked no new checker, old method, HIA interpreter, compiler, native target, device or guest.
