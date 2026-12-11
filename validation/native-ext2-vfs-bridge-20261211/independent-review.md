# Independent review: ext2 → resident native VFS bridge → CPL3 syscalls

**PASS within the bounded scope below.** No blocking correctness mismatch was found in the frozen bridge, the 110-call host qualification or the six-boot guest qualification. The previous syscall baseline's four source files remain byte-for-byte unchanged.

This review used retained ordinary functional evidence. It added no VM runs or provider calls and changed no implementation, raw artifact or Git reference. The retained host shared object was independently mapped only to inspect its complete native text.

## Exact evidence

| Item | SHA-256 |
|---|---|
| [Host report](host-report.json) | c1a81e6a02458e624a66654b2a90916fe56cca76dd578745867e4cfda0035a85 |
| [Guest report](guest-report.json) | 81f717df47b909918a4849c31720d0447c30bbe7efa4540de7ab3fdff0189184 |
| Guest manifest, 2,156 artifacts | 506c27a3c28b667a808071b6b6fc3bbe4e1fd4004e1a68aec0be053ae44d3b95 |
| Complete bridge HIA source | f51b9819262260a5b63b380f8252b780c89ac3575ae899b6d0cee50b10d7616f |
| Bridge ABI | 2c9e3147d1558cc2ed575d655545cf4ce9e15f6eddc6d481302879648001284e |
| Existing ext2 parser | bb09d10043b0bc4f664ab613094377d3f7deeeed92932948515e5babb11b8149 |
| Existing ext2 importer | 63811423240006faa71a8116b81e0e918575970f61d03e4e7f01300de1e71ea7 |

Authoritative reports were read from /tmp/heptakernel-ext2-vfs-bridge-host-r1/report.json and build/native-ext2-vfs-bridge-r1/report.json. The [machine-readable review](independent-review.json) retains source hashes, per-case disk/trace hashes, result vectors, FD/OFD histories, physical intervals and native-object bindings.

## Independent reconstruction

A separate Python standard-library ext2 decoder, ELF decoder and FD/OFD state machine reconstructed the results. No project expected-value/model/observer helper was imported, and host trace expected_* fields were ignored.

The decoder resolved disk directories and inode blocks, checked allocation admission, reconstructed holes and compared resulting file bytes with debugfs dumps. The 1 KiB sparse fixture has a punched 1 KiB hole; the 4 KiB fixture is entirely sparse. Original authored bytes are adjusted by the recorded punch before comparison.

All **110 host records pass**: 100 bridge calls, four native imports and six exact-length refusals. The replay compared 2,896,704 context bytes, 843,776 user bytes and 13,568 saved-input bytes. All **14,544 returned file bytes** agree with disk contents: 3,176 per populated-file run and 4,096 per empty/sparse run.

The four positive PC/Q35 guests at 1/4 KiB block sizes each complete 22 real SYSCALL/bridge/user-return cycles. Their result vector is:

0, 31, 1, 37, 19, 68, 4079, 17, 0, 4294967309, 0, 2, 3073, 0, 0, −9, 0, 0, 0, 16, 0, −38.

The 31-byte read and subsequent 37-byte read through dup share cursor 68. A 19-byte pread at offset 9 leaves the entire canonical state unchanged. Seeking to EOF−17 then reading returns exactly 17 disk bytes, followed by EOF. The full-width result **4294967309** survives stage-out, frame adaptation and CPL3 return. Closing and reopening resets the new description's cursor with the specified generation history.

The two missing-second-file cases independently establish absence of that entry, return ENOENT in the separate importer, preserve the **whole initial 13,536-byte context**, and never enter the user/bridge path.

| Independently checked guest observation | Total |
|---|---:|
| Real captures, bridge calls and completed CPL3 returns | 88 each |
| Returned file bytes | 12,772 |
| Complete bridge context bytes | 2,625,984 |
| Canonical state bytes within those observations | 1,750,656 |
| User page and neighbour bytes | 1,130,496 |
| Saved input bytes | 12,032 |
| Captured/updated/completion frame bytes | 29,120 |
| Complete CPL3 result pages | 24,576 bytes |
| Observed page-table entries | 18,432 |
| Complete DMA bytes | 221,184 |
| Complete snapshot bytes | 25,165,824 |

Only captured RAX changes in the raw frame; the same captured-frame pointer returns through the unchanged native terminal. Actual user registers, stack/segment selectors, IF/DF, GS state, callee-preserved registers, control registers and QEMU completion events agree. Both boot images freeze before all six distinct fresh disks are authored. Actual QEMU kernel/blockdev arguments bind those images; final disks and whole guest snapshots match.

## Native code and ownership

The new **2,523-byte** bridge uses the already locked disjoint.v1 compiler. Its roots are immutable saved128, exclusive mutable user4096, and exclusive mutable context13536. Context contains these adjacent ranges:

| Region | Offset | Bytes |
|---|---:|---:|
| Namespace | 0 | 96 |
| Packet scratch | 96 | 224 |
| Arena, including private reply96 | 320 | 4192 |
| Existing canonical state | 4512 | 9024 |

Every shape check precedes payload access. Namespace/packet sibling loans and packet/arena/state sibling loans are disjoint; each ends before parent reuse. The router's u64 result is retained separately from stage-out's u32 status. Physical nonaliasing, residency and exclusive mutable ownership remain caller preconditions; the function does not detect aliases or page faults.

The ordinary graph has **27 objects, 62 ABI records and 40 rel32 calls**, admitted by the existing 32-object gate. Six separately bound entry/device objects make **33 native objects**, totaling **1,026,808 bytes** of native object text. Every export/base, full text body and declared CALL relocation is bound to both ELF64 and ELF32 PT_LOAD bytes. The old 26 ordinary objects and six entry/device objects retain their baseline hashes.

All 173 guest source inputs, 171 native source inputs, 12 tool identities, seven compiler profiles and 2,156 artifacts were reread. The host source closure contains 140 inputs, including the formal ABI. Its shared object has 978,315 text bytes including alignment; the 27 object bodies total 978,108 bytes. Current mapped text matches the retained file. Both empty-PATH bridge compiler outputs are identical.

The fixture contains **seven assembly-to-native CALL sites**, including one bridge site. Four calls inside HIA are statically bound; they receive **no separate dynamic call-count credit**. Intermediate staging snapshots are not claimed.

## Physical boundaries

Both images have the following disjoint outer ranges:

| Region | Half-open physical range |
|---|---|
| RX load | [0x100000, 0x1fd000) |
| RW load | [0x1fd000, 0x29b000) |
| Live DMA, including guards | [0x3fffe0, 0x409020) |
| Device context, including guards | [0x4fffe0, 0x500120) |
| Snapshot, including guards | [0x7fffe0, 0xc00020) |

The actual bridge roots are saved **[0x1fd180,0x1fd200)**, context **[0x1fd240,0x200720)**, and user backing **[0x202000,0x203000)**. User VA 0x600000 translates to the last range. These roots are physically disjoint. Saved/context are supervisor-only; the user page is RW/NX and separate user code is RX. All 33 resident root/observation/stack/table ranges lie within the RW load and are mutually disjoint.

Every observed page table was checked, including supervisor RW/NX copy_pt[511] → 0x7ff000 for the snapshot's left guard. The five user backing pages are distinct. The broad identity map does not establish general kernel W^X.

User suffix32 is physically adjacent and also at logical VA 0x601000. Prefix32 is physically adjacent to backing and observed through its low identity alias. VA 0x600000−32 maps instead to physical 0x5fffe0; the prefix observation is **not a virtual guard immediately before the logical user view**. Physical nonaliasing and the recorded functional results remain valid.

## Error contracts and scope limits

The six allocated-buffer shape refusals return full-width −EINVAL without changing payloads. They do not qualify inaccessible pointers. Observed EBADF, ENOSYS and empty-file negative SEEK_END preserve canonical state and user bytes, while packet/arena scratch can change.

The ABI correctly promises no rollback for an unexpected packet/staging failure. Canonical state may already be committed before a later stage-out error. This internal failure path was not exercised.

Host traces retain payloads and canary booleans, not original guard bytes or allocation addresses. Host guard/nonalias evidence rests on frozen runtime checks and distinct live allocations; exact historical root intervals cannot be reconstructed. Guest guards and physical intervals are directly observable.

The bridge eagerly stages **all 4096 user bytes on every admitted call**, including zero count, EOF and syscall errors. The page is already mapped and resident. Fault recovery, lazy access, no-touch-on-zero and arbitrary caller ownership are not qualified.

This is a synchronous single-BSP private resident VFS with two files of at most 4096 bytes and explicit alpha/beta namespace aliases. Disk inode identities differ from resident IDs. It does not qualify an ext2 mount, per-read disk backend, persistent writes, generic process selection, scheduling, fork/exec, concurrency, DMA release/reuse or default-kernel integration.

Actual CPL3 cases cover legacy open, read, pread64, lseek, dup, close and an unsupported number. Direct CPL3 openat and the rest of the linked table are outside the evidence. Separate ordinary admission and entry/device text binding do not establish a general mixed-privilege linker. Unchanged parser hashes do not expand the prior raw-tree scope or imply Linux maximum-file-size equivalence. Full Linux acceptance remains **HOLD**.
