# Bounded owned preadv2/pwritev2 checkpoint

This checkpoint qualifies owned-page vector arrays and payloads for x86-64
`preadv2` (327) and `pwritev2` (328) in the resident disk-init profile. The
complete 1,024-entry importer is retained. The complete R10 word selects
explicit position or, only for all-one bits, the shared current cursor.
R9 uses its low 32 flag bits; R8 is preserved and ignored. Existing HIA RWF
owners admit and publish per-call APPEND/NOAPPEND effects without changing
persistent OFD flags. Sparse zero-prefix fault publication uses the admitted
effective position. Original frames, requests and execution-pin tails remain
unchanged apart from defined return fields.

The profile remains two resident files of at most 4,096 bytes, eight FD/OFD
slots, one process on one BSP, and stable mappings throughout a call. Linux
reference observations are separate from resident capacity and generation
policy. General filesystems, scheduling, SMP, fault recovery and full Linux
acceptance remain HOLD.

All 48 boots use one 77-object image, SHA-256
`915d035e7f8a85ab83d62273e4daf17e24d18f7122c0b114b3f963470b67f9b0`. They complete 1,480 actual SYSCALL entries and
returns. The mandatory synchronous boot proof passes with a 20,032-byte
bound, 64,192-byte required capacity and 65,536-byte reservation. The outer
context is 122,880 bytes; its retained VM prefix is 81,920 bytes. Relative to
the adopted arena image, 76 objects preserve all 2,156,648 native bytes, and
all eight shared providers preserve their exact bytes. Only the frame caller
changes. The high arena profile and strict edit-shape guard are bound into
the canonical build and its independent verification.

| Guest campaign | Boots | Syscalls / returns |
| --- | ---: | ---: |
| piov2-guests | 8 | 246 / 246 |
| piov-guests | 8 | 224 / 224 |
| iovec-guests | 8 | 224 / 224 |
| rw-guests | 4 | 116 / 116 |
| pio-guests | 4 | 150 / 150 |
| fstat-guests | 4 | 140 / 140 |
| stat-guests | 4 | 146 / 146 |
| path-guests | 4 | 122 / 122 |
| open-guests | 4 | 112 / 112 |
| Total | 48 | 1,480 / 1,480 |

The eight new boots include 64 preadv2 and 48 pwritev2 calls, 30 actual cursor
observations, ten F_GETFL status observations, and twelve full 1,024-entry
imports. Complete user/anonymous pages, canonical state, allocator/page-table
publication, return registers and all 40,960 bytes beyond the retained VM
prefix are compared. The observer reads guest memory and stops QEMU; it does
not change live memory or registers. It does not capture per-call kernel
state. Independent semantic and byte-level scratch oracles derive file sizes
from the actual disk fixture.

Six native caller campaigns pass 3,038 entries: 1,372 new RWF cases, 387
positioned-vector cases, 325 sequential-vector cases, 270 open cases, 582
retained caller-ordering cases and 102 pathname cases. The new suite uses the
real caller and twelve real file-provider objects. Host memory doubles serve
ownership/copy terminals; actual privileged copies are separately exercised
by the guests. The corpus includes full64 offset aliases, low32 flags,
zero-total and EOF order, overflow before flags, sparse first faults and
prefixes, aliases, OFD/inode generation exhaustion and complete pin retention.

The canonical build and all release campaigns retain their original process
exits, exact reports, sources, snapshots, native objects, commands, images,
proof, user programs, complete disks, memory dumps and observer output. The
earlier pre-arena development attempts are retained only under
`diagnostics/pre-arena/`; their 1,372-call result is not used for release
qualification. Every final campaign ran after the arena adoption and source
freeze. The implementation document was added after the 25 code/test files
were frozen and is included with the final source delta.

The original top-level runtime report records 324 source inputs. That list
does not declare the complete transitive build-binding dependency closure:
it omits six older VFS predecessors. Five complete originals already occur
in the native artifact snapshots. The remaining fd-flags sidecar's complete
SHA-256 was recorded in original common-VFS leaf reports, but its full source
bytes were absent from that artifact inventory. The explicitly supplemental
`binding-predecessor-supplement/` members add all six publication-pinned
originals, their original report/artifact anchors, and derived-body readback.
The supplemental copies were added after execution and match the recorded
identities and published Git blobs. Original runtime reports, native objects,
the 26 source files and qualification counts are unchanged. This supplement preserves
the reproduction inputs without claiming that this frozen build's declaration
code has been repaired; that repair belongs to the subsequent canonical build.

Each guest component was closed, fsynced and fully read back against its
complete index before retiring the exact raw duplicate. This final capsule
streams all verified component members directly into checked parts, without
re-expanding the raw campaign directories. Its 19,924
files contain 1,245,956,638 original bytes. Every final member
was read back against `original-file-index.json.gz`; absolute paths preserve
execution provenance and map to portable archive members. Tool binaries
remain external prerequisites with exact recorded identities.

Concatenate the 22 zero-padded `originals.tar.xz.part-*` files
in filename order. The result must contain 45,583,000 bytes and have
SHA-256 `bf504fd2b6295ecb4bccde5328dc4c0a8c8240db954426a12ef097e339aac33c`. Every part and the ordered concatenation
were checked. See [the implementation contract](../../docs/native-disk-init-owned-piov2.md)
for behavior, bounds and reproduction targets. The separately published
Linux reference retains its own target-kernel and host identities.

Run `python3 verify_capsule.py` beside the downloaded files to verify all
parts, the ordered archive, every indexed member, the source delta and the
canonical report bindings without extraction. This checks the published
bytes; it does not rerun compiler/guest campaigns or verify external tools.
