# Independent review: disk ELF → native loading → CPL3 resident VFS bridge

**PASS within the bounded scope below.** No blocking correctness mismatch was found in the frozen metadata wrapper, 24-call formal host qualification or eight-boot formal guest qualification. All 173 inputs from the previous bridge campaign remain unchanged.

This review reads existing ordinary functional evidence. It adds no VM runs or HIA provider calls, and changes no implementation, raw artifact or Git reference. The host shared object was mapped only to inspect its complete native text.

## Exact evidence

| Item | SHA-256 |
|---|---|
| [Metadata host report, r2](metadata-host-report.json) | 1d0c6ff3439ec761e3dae22c151af3771143f082053a027c0d1fbfcc73683df2 |
| Host raw calls.jsonl.gz | 1225289ae4d6445cd7014635a8c2911884746c63ccffa426eaae6ebc739c1d10 |
| [Final guest report](guest-report.json) | 521bc638b3edf42b16c0ed6928ba8aeac34bab14606a19f01dc879fc02aab9d4 |
| Final guest native build report | c880544e2f36b2fd00b5a20269200742c5773c4232605f3a26bc5beb6ef6021c |
| Guest manifest, 2,915 artifacts | 26d665d0f124778687f3f0c181637baa3c8c234f566088e05210b42fc010faa9 |
| New metadata HIA source | d43ba3291340e7302dd6b0925e5884a48ff78bde3a4abc35977a45d3bd207014 |
| Existing ext2 parser | bb09d10043b0bc4f664ab613094377d3f7deeeed92932948515e5babb11b8149 |

Authoritative reports were read from /tmp/heptakernel-elf64-load-metadata-host-r2/report.json and build/native-ext2-vfs-disk-exec-r1/report.json. The [machine-readable review](independent-review.json) retains source hashes, all case identities, exact nonce/hash values, FD/OFD histories, loader arguments, physical roots and native-object bindings. Large u64 values are represented in hexadecimal where needed to avoid JSON consumer rounding.

## Metadata contract and host replay

The new wrapper checks reply length **exactly 32 before image payload access**, returning positive status 32 on shape refusal. It then calls the original admission function. All **20,013 bytes** of that original body are preserved, apart from its first function definition being renamed elf64_metadata_admit.

On successful admission, it reads entry, phoff, phentsize and phnum from header offsets 24, 32, 54 and 56 before publishing any output. Four little-endian u64 fields occupy the entire reply. The two 16-bit header fields are zero-extended. Publication uses four eight-byte loops, not a hardware-atomic 32-byte store. Scratch remains untouched.

An independent host replay recomputed **all 24 calls**: 12 successes, six ELF refusals and six reply-shape refusals. It compared **295,364 complete guarded-root bytes**, including **9,216 guard bytes**, and all **384 successful metadata bytes**. Input, reply, scratch, allocation intervals and ABI arguments were reconstructed from raw records rather than their expected fields.

The successful cases cover four virtual bases, including 0x40000000, above 4 GiB and near the upper end of the lower canonical half; one to three PHDRs; and ET_EXEC/ET_DYN header admission. This is metadata admission coverage, not runtime ET_DYN loading. Exact refusal precedence and unchanged reply/scratch were checked. Historical host allocation addresses are process VAs; this review makes no host physical-page measurement claim.

The independently mapped **19,152-byte** metadata native text matches the retained file and both empty-PATH compiler outputs. Its text SHA is 8f8f982f30f7d672d2332913ac579ca3af6e39a3d465ae2ba416a45dfd377649.

## Actual disk program and observed execution

All three boot variants were frozen before any of the eight programs or disks were authored. The boot images contain no .user section or SYSCALL instruction; code, data, stack and ELF capacity begin as poisoned storage. Actual QEMU kernel and block-device arguments bind the recorded images and disks.

A separate standard-library ext2 decoder resolved /bin/init, /vfs/alpha.bin and /vfs/beta.bin directly from each backing disk, checking directory entries, inode/block allocation and file content. The executable is mode 0100755 and **4,352 bytes**. It matches its post-insertion debugfs dump. Both VFS files remain unchanged after insertion. The final disk authority is executable-fixture.json; manifest.json intentionally describes the earlier VFS-only fixture.

The disk program is independently assembled after freeze using the frozen syscall-stimulus template, with fresh code nonce/token and 256 data bytes. The review matches the actual linked program text to the executable's PT_LOAD bytes, decodes both immediates from machine code, and recomputes its 32 rotate-left-by-seven/XOR steps over the disk data followed by XOR with the entry.

| Successful guest | Native entry | Independently computed and observed execution hash |
|---|---|---|
| PC, 1 KiB ext2 | 0x40000100 | 0xd1c5a9cc9d2a4dfb |
| Q35, 1 KiB ext2 | 0x40000100 | 0xfc0c937454a36631 |
| PC, 4 KiB ext2 | 0x40000180 | 0x100b98291975ef3f |
| Q35, 4 KiB ext2 | 0x40000180 | 0x8d0117faedd75d9b |

The observed data also records the native initial RSP **0x40002f80**, AT_ENTRY, AT_PHDR **0x40000040**, the initially zero-filled BSS value, and the independent code token. All six words and the complete remaining data page match. Code remains unchanged. The complete prepared stack and its return-time modification from push/pop flags operations match.

Each positive guest makes eight recorded loader calls: ext2 stat and pread, metadata admission, two page plans, two page fills and one initial-stack construction. Every raw target, return address, argument root/length, result, RSP, IF/DF and callee-preserved register value matches the bound code and independent model.

The entry frame uses the **native metadata entry** and **native stack receipt RSP**. The original IRET terminal enters the disk code. Native stack output includes the expected argc/argv/envp termination and auxiliary vector.

Placement is explicitly bounded: two PT_LOAD entries; offset-zero RX code at 0x40000000; one RW/NX data page at 0x40004000; one stack page at 0x40002000. Assembly verifies that the first segment covers the complete PHDR table, then translates native phoff to CODE+phoff. This qualifies native metadata plus that placement policy, not a generic native virtual-AT_PHDR mapper.

## CPL3, VFS state and refusal stages

The four successful guests each complete 22 real SYSCALL/bridge/user-return cycles. The independently reconstructed result vector is:

0, 31, 1, 37, 19, 68, 4079, 17, 0, 4294967309, 0, 2, 3073, 0, 0, −9, 0, 0, 0, 16, 0, −38.

The first 31-byte read and the 37-byte read through dup share cursor 68. A 19-byte pread at offset 9 leaves the entire canonical state unchanged. Reading at EOF−17 returns exactly 17 disk bytes, then EOF. The full-width seek result 4294967309 survives bridge stage-out, frame adaptation and CPL3 return. Close/reopen generation and cursor histories match across all four guests.

All raw captured frames, saved inputs, whole 13,536-byte contexts, user pages and neighbours, returned register records and final roots were compared. Only captured RAX changes. Actual selectors, stack, flags, GS state, control registers and QEMU completion events agree.

The refusal stages have deliberately different contracts:

| Scenario | Guests | Imported state | ELF calls | User entry |
|---|---:|---|---:|---:|
| Missing second file | 2 | Entire initial context unchanged; canonical state remains zero; importer returns −ENOENT | 0 | 0 |
| Bad ELF magic | 2 | Successfully imported files remain published | stat + read + admission, 3 each | 0 |

Bad-magic metadata returns status 2, preserves the complete reply and scratch, leaves all code/data/stack pages unprepared, and performs no plan/fill/stack call. Its existing stat/read output and imported canonical state are retained. There is **no whole-boot rollback or zero-state claim**.

The disk program's final INT 0x80 is an observation gate. It is neither Linux exit nor execve.

| Independently compared final guest evidence | Total |
|---|---:|
| Native loader calls | 38 |
| Real captures, bridge calls and completed CPL3 returns | 88 each |
| Native frame adaptations | 176 |
| Returned VFS file bytes | 12,772 |
| Complete bridge context bytes | 2,707,200 |
| Canonical state bytes within those observations | 1,804,800 |
| User page and neighbour bytes | 1,146,880 |
| Saved input bytes | 12,288 |
| Captured/updated/completion frame bytes | 29,440 |
| Complete CPL3 result pages | 32,768 bytes |
| Initial/prepared/final executable page bytes | 294,912 |
| Full ELF envelope capacity, including untouched suffix | 524,608 bytes |
| Actual ELF file bytes observed across six loader paths | 26,112 |
| Observed page-table entries | 24,576 |
| Complete DMA bytes | 294,912 |
| Complete immutable snapshot bytes | 33,554,432 |

## Source, native text and physical bindings

The unchanged bridge graph contributes 27 ordinary objects and six separately bound entry/device objects. Five ordinary providers add parser, metadata, page-plan, page-fill and stack functionality. Their adaptation preserves each complete body except its public definition and profile/export header. The metadata wrapper separately preserves the original admission body.

The final ordinary gate admits **32 objects, 67 ABI records and 40 external rel32 calls**. Six standalone objects make **38 native objects**, totaling **1,130,290 bytes** of object text. The old 27 ordinary and six standalone object hashes remain unchanged.

All public exports share the expected object base. Every whole text body, declared relocation and all **12 assembly-to-native CALL sites** bind to both ELF64 and ELF32 PT_LOAD bytes for all three variants. The new helper's linked_binding and link_native bodies are identical to the frozen bridge helper.

The review reread **184 outer inputs, 181 native inputs, 12 tool identities, seven compiler profiles and 2,915 artifacts**. It also reread all 173 prior bridge inputs unchanged. The bridge's four internal steps receive no separate dynamic CALL-count credit or intermediate-staging snapshot claim.

| Region | Half-open physical range |
|---|---|
| RX load, normal/missing | [0x100000, 0x2156c4) |
| RX load, bad-magic | [0x100000, 0x2156d4) |
| RW load | [0x216000, 0x2cf568) |
| Live DMA, including guards | [0x3fffe0, 0x409020) |
| Device context, including guards | [0x4fffe0, 0x500120) |
| Snapshot, including guards | [0x7fffe0, 0xc00020) |

These outer intervals are disjoint. All **54 resident intervals** are pairwise disjoint within the RW load. Every loader call's three root ranges are disjoint.

Bridge roots are saved128 at **[0x216180,0x216200)**, context13536 at **[0x216240,0x219720)**, and user4096 backing **[0x21b000,0x21c000)**. Its logical user VA is 0x600000. Context still partitions into namespace96, packet224, arena4192 and canonical9024, at offsets 0, 96, 320 and 4512.

| User mapping | Physical backing | Effective user permission |
|---|---|---|
| Code 0x40000000 | 0x221000 | RX |
| Results 0x40001000 | 0x21e000 | RW/NX |
| Stack 0x40002000 | 0x227000 | RW/NX |
| Data 0x40004000 | 0x224000 | RW/NX |
| Copy 0x600000 | 0x21b000 | RW/NX |
| Copy neighbour 0x601000 | 0x21c000 | RW/NX |

All six backing pages are distinct. Stack guard 0x40003000 is absent. Every observed table entry was checked, including the supervisor RW/NX snapshot-left-guard mapping through copy_pt[511]. Every outer/resident range was walked through the actual observed CR3 hierarchy.

The logical user suffix guard is adjacent at VA 0x601000. The backing prefix is physically adjacent and observed through its low identity alias; VA 0x5fffe0 maps physical 0x5fffe0 instead. This does not qualify a virtual guard immediately before the logical user view. The broad supervisor identity map also does not establish general kernel W^X.

## Development record and remaining limits

The earlier smoke r1 was rejected **before launching a VM** because JSON key sorting changed standalone dictionary order while the object-path array retained baseline order. The final helper now binds the original tail array order and the standalone identity set. HIA source, ABI and host semantics did not change. Formal host r2 repeats all 24 calls under the final helper source closure. The first actual smoke VM and all eight formal guests pass.

The native bridge still eagerly stages the **whole mapped resident 4096-byte user page**, including zero count, EOF and errors. Faultable copy, lazy access and no-touch-on-zero are not qualified. Resident, immutable/disjoint input and exclusive mutable ownership remain caller preconditions; neither the bridge nor metadata wrapper detects aliasing or provides fault/concurrency rollback.

The VFS files remain private resident copies, each bounded to 4096 bytes with explicit alpha/beta aliases. This work does not qualify an ext2 mount, per-read disk backend, persistent writes, scheduling, generic process ownership, fork, arbitrary execve replacement, dynamic linking, concurrent execution, DMA reuse or default-kernel integration.

Call receipts are generated by the bounded observer and bound to real native call sites. The completion event independently records CPL3/CS/RSP/CR3, but there is no complete independent retired-instruction trace. Freeze timing is retained harness provenance, not external secure-time attestation.

No Linux exit, execve, full POSIX/Linux acceptance or Linux ext2 maximum-file-size equivalence is claimed.
