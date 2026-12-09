# Native bounded `preadv2` / `pwritev2` composition

The independent native adapter implements ordinary x86-64 syscall numbers **327 and 328** for the existing stable user window, eight FD/OFD slots, and two bounded RAM inodes. The completed qualification compares all request, arena, user, and canonical state bytes; it also executes real Linux raw syscalls with the flags in **R9**. This is a standalone native qualification. It contributes **zero guest executions** and does not change the common dispatcher or any previously qualified `preadv` / `pwritev` source.

The new owner is a **separate, modified version**, `src/vfs_open_owner_rwf.hepta`, exported as `open_owner_rwf`. The original `src/vfs_open_owner.hepta` remains byte-identical and stays available to old routes. The new version never temporarily changes canonical OFD flags or cursor to emulate positional I/O.

## Fixed source and native ABI

The source reference remains the repository's Linux **7.3.4** commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, tree `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`. Original files and their identities are retained under `tests/linux_reference/preadv_locked/` and `tests/linux_reference/preadv2_locked/`. In particular:

- [`fs/read_write.c`](../tests/linux_reference/preadv_locked/fs/read_write.c) defines `pos_from_hilo`, the six-argument v2 syscalls, the sequential and positional entry paths, iovec import order, `rw_verify_area`, and append position selection in `generic_write_checks_count`.
- [`include/uapi/linux/fs.h`](../tests/linux_reference/preadv2_locked/include/uapi/linux/fs.h) defines the 32-bit `__kernel_rwf_t` and all nine flag bits through `RWF_NOSIGNAL`.
- [`include/linux/fs.h`](../tests/linux_reference/preadv2_locked/include/linux/fs.h) defines `rwf_t`, `kiocb_set_rw_flags`, capability checks, append conflict priority, and per-call NOAPPEND behavior.
- [`mm/shmem.c`](../tests/linux_reference/preadv2_locked/mm/shmem.c) retains the RAM-file read/write iterators and file operations, including `noop_fsync`; [`mm/filemap.c`](../tests/linux_reference/preadv2_locked/mm/filemap.c) retains the corresponding buffered-I/O source context.

The original raw URLs are recorded in the identities; each is bound to the full fixed commit, never a moving branch. The existing Linux source lock is unchanged.

| Saved request word | Native register | Meaning |
|---|---|---|
| 0 | RAX | Exact u64 syscall number, 327 or 328 |
| 24 | RDI | FD; the Linux lookup uses its low 32 bits |
| 32 | RSI | Iovec table address |
| 40 | RDX | Iovec count; low 32 bits |
| 48 | R8 | `pos_h`, ignored by the native 64-bit `pos_from_hilo` result |
| 56 | R9 | RWF flags; low 32 bits |
| 64 | R10 | Complete signed 64-bit offset |

R10 equal to all ones means **use the shared OFD cursor**. A successful positive transfer then publishes the new cursor and one OFD epoch increment in the final owner commit. Any other negative offset returns `EINVAL` before FD lookup. An explicit nonnegative offset preserves every FD and OFD byte, including on an append write.

The raw Linux transport is `tests/linux_reference/native_preadv2_oracle.c`. Inline assembly binds R10, R8, and R9 directly for the subject `syscall` instruction. It records the result, the original and aliased cursors, the entire resulting file, the complete 4,096-byte user page, and both descriptions' `O_APPEND` status. libc positional-vector wrappers are not used for subject calls.

## Flag semantics and error priority

The implemented RAM profile accepts the following flag bits, including their compatible combinations:

| Bit | Flag | Meaning in this bounded RAM profile |
|---|---|---|
| `0x001` | `RWF_HIPRI` | Accepted buffered RAM operation; no block-device polling claim |
| `0x002` | `RWF_DSYNC` | Accepted volatile RAM operation; no persistent-device durability claim |
| `0x004` | `RWF_SYNC` | Accepted volatile RAM operation; no persistent-device durability claim |
| `0x010` | `RWF_APPEND` | Select EOF for this write, independent of the stored OFD append flag |
| `0x020` | `RWF_NOAPPEND` | Select the explicit/current position for this write despite stored `O_APPEND` |
| `0x100` | `RWF_NOSIGNAL` | Accepted for RAM files, which do not exercise pipe/socket SIGPIPE behavior |

APPEND and NOAPPEND do not redirect reads. Neither changes the stored OFD flags. This state model has no append-only inode attribute; the separate Linux `IS_APPEND` / `EPERM` case remains outside the contract.

The RAM profile lacks the capabilities for **NOWAIT (`0x008`), ATOMIC (`0x040`), and DONTCACHE (`0x080`)**. They return the source-matched `EOPNOTSUPP` after earlier admission checks. These rejection observations are not credits for implementing nonblocking I/O, atomic writes, or cache eviction. General support for those flags remains **open**.

For a coherent, unpinned graph, ordering is:

1. Reject unknown syscall numbers and invalid external shapes without reading irrelevant roots.
2. Handle the R10 offset rule; other negative offsets precede FD errors.
3. Check FD and access mode, then the existing graph/execution-pin admission contract.
4. Import the entire descriptor table, preserving the old import order and single-vector range exception. Validate logical address ranges and the capped total length. This phase does not gather, read, or scatter iovec payloads.
5. Return zero for a zero logical total before checking flags. A bad logical address still fails import even when its vector length is zero.
6. Check resolved position plus the **full logical total** for signed overflow, before append overrides and before flags. The implementation performs this in the import-only admission; a zero total cannot overflow an already validated position.
7. Check unknown flag bits first (`EOPNOTSUPP`), then APPEND plus NOAPPEND (`EINVAL`), then the RAM capability exclusions (`EOPNOTSUPP`). R9 bits above bit 31 are ignored.
8. Only then determine EOF/capacity, gather the accessible positive prefix, execute positional RAM I/O, verify private scatter, and perform the final owner commit.

An invalid flag therefore precedes an inaccessible **payload** or EOF result, while a descriptor-table fault precedes flags. Empty calls do not seek an append descriptor, advance an epoch, or publish data.

## Composition and ownership

The root export is:

```text
native_vfs_preadv2_syscalls(request: readbuf, arena: mutbuf, state: mutbuf) -> u32
```

External roots are exactly **224 / 33,288 / 9,024 bytes**, separately allocated and non-overlapping. The first 4,096 arena bytes are the stable captured user page at `0x600000`. The ordinary 96-byte reply and the execution-pin suffix remain unchanged.

| Arena region | Start | Length |
|---|---:|---:|
| User page | 0 | 4,096 |
| Existing ordinary reply | 4,096 | 96 |
| Whole owner transaction | 4,192 | 8,408 |
| Owner request | 4,192 | 48 |
| Owner plan including new binding tail | 4,240 | 4,232 |
| RAM work state within the plan | 4,336 | 4,120 |
| Bound per-call flags and raw offset | 8,456 | 16 |
| Original positional RAM reply | 8,472 | 4,128 |
| Iovec plan | 12,600 | 8,256 |
| Private iovec verification request | 20,856 | 4,208 |
| Positional RAM request | 25,064 | 4,128 |
| Flat payload | 25,096 | 4,096 |
| Private user preview | 29,192 | 4,096 |

The owner request is `(phase, op, fd, amount, raw_offset, rwf_low32)`, with owner operations 5/6. Its new plan tail records both the original per-call flags and the complete raw offset, including the current-position sentinel. Final commit compares these saved words with the transaction request. Plan word 72 continues to store and verify the actual original OFD flags; word 80 stores the actual original cursor. The entire ordinary FD/OFD/inode identity remains checked.

For current-position calls, the owner derives the effective position from the real canonical cursor. RAM execution still uses the **true positional RAM provider**, whose response preserves the old bounded cursor and uses the inode epoch. The final owner validates that original response, the full RAM work image, the meaningful read payload, the original descriptor identity, and the new flags/mode binding before publishing the inode and, only when needed, OFD cursor/epoch. Explicit-offset calls perform no OFD stores. The state graph is exclusively owned for the duration of the call.

The old iovec verifier expects sequential-style private response headers. As in the qualified preadv adapter, only its separate private reply copy receives that translation. The original RAM response remains untouched and is independently checked by the owner. A write response defines four header words; its unused payload tail remains undefined scratch. Two actual write-tail perturbations are intentionally accepted and change only the two corresponding private scratch bytes, with complete visible state, user page, and file still matching the independent model.

The native import-only functions are copied from the eight-function closure of the original `vfs_iovec.hepta` import/range logic, with local symbol prefixes. They are internal to the new adapter, so no additional import-provider object is needed. The unchanged iovec object still performs the full plan/verification phases after flag admission.

## New owner version and exact inputs

The original owner is SHA-256 `b08e354beb9efc18f2773cd34a2635829e5be9b6c5238eaf2cf8f43493f1c5b8`. The new version is SHA-256 **`916787e6f95146c47398235a1d14dcba490a684b0ac89d8a28693b6b6eba7f2d`**. The complete reproducible unified patch is [`docs/patches/native-vfs-preadv2-owner.patch`](patches/native-vfs-preadv2-owner.patch); the builder verifies that it is exactly the difference between these two retained source files.

The adapter is SHA-256 **`87d025a21afee051b381fcfac2582dd2bde5d7216b5a97092e91415d498228b5`**. The qualified builder is SHA-256 **`794f0ebd26c9c4508f52c73a9f95dd09753f0c565577100831040b0c15999af6`**. Neither original providers nor original toolchain/source locks are changed.

`build_hia_vfs_preadv2.build_objects(...)` preserves the established builder API and produces adapter, new RWF owner, unchanged iovec, and unchanged positional RAM objects. `build_bundle(...)` adds the unchanged sequential guard. A later common integration needs only the **two new objects**; it can reuse the other exact objects. The previous owner export must remain bound to old routes. With the current common inventory, a later guest reaches the 24-object gate; compiled controls should replace selected objects rather than append two more. No common or guest integration credit is asserted here.

## Completed qualification

The final direct report is `build/native-vfs-preadv2-qualification-r1/report.json`, SHA-256 **`b0b92fd6621e3a10eb15e069e57eaa3d2b96f13cf6a39759eb41b691223ca98e`**. Complete originals are archived in [`validation/native-vfs-preadv2-composition-20261209`](../validation/native-vfs-preadv2-composition-20261209/README.md).

| Evidence | Actual completed count |
|---|---:|
| Full request/arena/state comparisons | **3,558** |
| Directed cases, including all 512 low flag combinations | 2,838 |
| Deterministic random cases | 350 |
| Pin-priority cases | 216 |
| Reused dirty-arena/shared-graph calls | 18 |
| Malformed graph/root cases | 136 |
| Actual Linux raw syscall comparisons | **2,622** |
| Separate protection-probe processes | **26** |
| Compiled adapter implementation controls detected | **13** |
| Compiled owner implementation controls detected | **6** |
| Compiled staged-byte/mode damage variants | **14** |
| Defined-field damage refusals with read-only publication roots | **54** |
| Allowed undefined write-reply-tail disturbances | 2 |
| Direct new-owner receipt executions | **492** |
| Frozen input files reread unchanged | **75** |

The 492 owner executions consist of 12 valid replays, 354 modified-receipt refusals, 72 stale-canonical refusals, 48 shape refusals, and six changes from current-position mode to an explicit offset with the same effective position. The latter cannot be dismissed as a position mismatch: the independently saved mode binding rejects them.

The owner controls actually omit current-cursor publication, publish a cursor for an explicit-offset call, ignore forced append, ignore noappend, or remove the flags/mode binding checks while presenting corresponding damaged transactions. The missing binding controls otherwise return normally and publish canonical state, proving that the successful production refusals depend on the final binding validation. A separate compound adapter control damages the original RAM position and omits final owner validation; its illicit user publication is detected.

Every native object is compiled twice with an empty PATH and checked for byte identity, then admitted, linked without unresolved imports, loaded, and compared with its original executable text. The exact final objects are:

| Object | SHA-256 |
|---|---|
| Adapter | `b1f8bb0a513d093bacec39c050c4afddb029a9df8dd5d2610a1758a57b5b006d` |
| New RWF owner | `350fe69acd3589bd46eebf00d16442d96393749f9e4beb7f7ad8b9f8185d8ccc` |
| Original iovec | `10eebda22bf6489bfc46abec04f5e4b8ee6698aac1e137616de24bd4926fd19a` |
| Original positional RAM | `3124ebe1ec78a66a23f9d1916015cc3f93500848588032f0d360806c4a9b86dd` |
| Original sequential guard | `26a1f7d929c568be19607a632ec180cb25a9fb266aad3111b027f3f48cc753b0` |

Full scratch equality uses Python orchestration of separately Core-compiled providers. It reuses the new owner's algorithm and the original provider algorithms; it is not a wholly independent implementation of those algorithms. The import-only scratch model is Python, and a separate Python object/vector model independently checks every visible state and user byte. The real Linux comparisons provide another independent result, whole-file, alias-cursor, OFD-flag, and complete-user observation.

The actual Linux host was **6.18.64**, not the fixed source kernel. That host accepted the tested NOSIGNAL bit. The report does not claim execution of Linux 7.3.4. It excludes finite-capacity/profile-only cases from Linux comparisons and records each excluded case by name.

## Reproduction and remaining scope

```sh
python -I -S -B tests/test_x86_vfs_preadv2_syscalls.py \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output build/native-vfs-preadv2
```

The optional make include is `tools/vfs_native_preadv2.mk`, with targets `build-native-vfs-preadv2` and `test-native-vfs-preadv2` and separate `NATIVE_VFS_PREADV2_*` output variables.

The archive keeps the first compiler-refused draft, the first build whose incorrect canonical span produced a harmless internal refusal, the corrected preliminary build, the complete earlier qualification whose Linux-output parser had the wrong stride, and the final successful campaign. Production HIA source was unchanged between the earlier complete model/protection run and the final run; the parser stride fix only changed the test harness. Earlier failures are retained and receive no final acceptance credit.

Full Linux acceptance remains **HOLD**. This work does not implement the general VFS, arbitrary address spaces, general faultable CPL0 copying, concurrent graph ownership, append-only inode policy, persistent storage semantics, asynchronous/device I/O, the three unsupported capability flags, or the new syscalls in an actual HeptaKernel guest. It does not modify or retry the blocked CPL0 fault-recovery lane.
