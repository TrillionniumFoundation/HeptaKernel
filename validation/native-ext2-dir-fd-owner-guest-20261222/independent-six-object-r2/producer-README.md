# Six-object HIA directory FD guest evidence — 2026-12-22

Final R2 fresh execution and saved verification both passed. These are isolated
PC/Q35 guest fixtures, with no default kernel integration.

| Cohort | Phase | Subject compilers | Core gate compiler | Native gate calls | Guest boots | FD-owner calls |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| R1 | Fresh PASS | 12 | 1 | 1 | 8 | 172 |
| R1 | Saved FAIL | 0 | 0 | 1 | 0 | 0 |
| R2 | Fresh PASS | 12 | 1 | 1 | 8 | 172 |
| R2 | Saved PASS | 0 | 0 | 1 | 0 | 0 |

Each fresh cohort completely walks six original payloads (249 live records) and
the independent 1 MiB directory (1,026 live records) on both boards: 2,550
returned records. It reads 106,500 sectors through eight privileged HIA snapshots.

R2 saved verification re-observes eight original traces and 172 owner returns.
Its one new native operation is the original ordinary link gate; it launches
zero guests and invokes zero owner functions.

R1 saved verification refused Python tuple versus JSON list representation in
the stack proof. R2 only normalizes the complete recomputed proof before strict
comparison. The normalized old proof equals the original stored report exactly;
all other runner top-level AST nodes remain equal. R1 PASS and FAIL files remain
unchanged.

Five ordinary objects pass the unchanged gate as five objects, twelve ABI
records and five import edges. The privileged Kernel snapshot is separately
bound. All six original texts, every import rel32, all public exports, three
owner call sites, snapshot call site, ELF64 mapping and ELF32 conversion are
checked. The guest also emits the complete loaded native text.

All 1,336,192 context bytes, 4,096 output bytes, view guards and request are
compared on each return. State persists across init, open, partial/error return,
dup, shared cursor, rewind, full walk, close and reuse. Independent expected
outputs are never loaded into guest memory.

The six-object stack proof reaches 182 functions and 39,169 instructions:
18,360 native-chain bytes, 18,384 with observed caller debt, and 22,544 with the
guard and reserve, below 262,144. Complete decoder streams, instruction states,
the original analyzer inverse check and seven refusal controls are retained.

Eight trace-corruption controls reject changed returns, call sites, typed rows,
mirror, shared cursor, output guard, native text and truncation. They launch no
guest. No new filesystem mount, Linux syscall, e2fsprogs command or toolchain
bootstrap is credited.

## Archive and replay

The manifest binds every member to its original absolute path, size, SHA-256
and mode. There are no symlink or hardlink members. Every member is read back,
then all original files and the inventory are checked again.

The archive includes both fresh/saved cohorts, source inputs, commands and
streams, full traces, image bytes, stack reports, all four qualified compilers,
the complete pinned QEMU runtime, preparation/model failures, and stack-helper
diagnostic/refusal material. A small external original owner.so needed by the
stack diagnostic is separately mapped to its real original path. Python and
GNU binutils identities/commands are retained; host OS libraries are not an
embedded operating system.

Restore exact original paths and modes to replay absolute receipts. Never
rewrite old paths, hashes or PASS/FAIL values. The complete CLI and scope are in
docs/native-ext2-dir-fd-owner-guest.md.

summary.json separates final R2 qualification from historical totals.
manifest.json and readback.json establish archival integrity; archival PASS
does not substitute for guest execution PASS.
