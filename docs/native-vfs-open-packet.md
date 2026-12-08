# Native immutable openat request packet

`src/x86_vfs_open_packet.hepta` constructs the exact request accepted by the
existing native openat owner. Its public HIA interface is
`(readbuf,readbuf,mutbuf) -> u32 effects(read,write,trap)`.

| Input | Exact size | Access |
| --- | ---: | --- |
| Original saved register block | 128 bytes | Read only |
| Canonical namespace | 96 bytes | Read only |
| Destination packet | 224 bytes | Mutable |

The constructor checks all three lengths before accessing any contents.
A wrong length returns status 1 without changing the destination. With valid
shapes it copies the saved registers to bytes 0–127 and namespace to bytes
128–223, then returns status 0. It does not decode a syscall, choose an inode,
change descriptor state or publish a file operation.

The two read views may overlap. The destination must be disjoint from both
inputs, and all regions must be accessible and stable for the synchronous call.
The entry does not infer ownership from numeric addresses or provide a runtime
alias detector.

## Existing native compiler profile

The ordinary Core compiler's default three-view entry does not admit two public
read-only parameters. This constructor therefore uses the already locked
[borrowed-view profile](native-hia-borrowed-link.md), which transports all three
pointer/length pairs in the six SysV argument registers. No compiler lock was
changed for this module.

The source is 2,605 bytes with SHA-256
`a0bb1ddfcb41151281741bbc55fcc5f28f86aca632b7cfe5f650034d5d31448b`.
The locally observed native object had SHA-256
`fdee90aa745e60351811048c84f0a10958aa31c827992fd80fc43159cff0bb02`.
Its 1,537 text bytes had SHA-256
`bc637e6acdd2acd94bf3504dd8ebcf6db9e973c373fa0722d72cf17a14a5ac14`.
The single object passed the existing native prelink gate with one typed export,
six register words and zero imports or external relocations.

The compiler can be reproduced using the existing
`bootstrap-hia-link-views` target. Compile this source through standard input
with that locked `compiler-rebuilt-2`; it emits an ELF64 object exporting
`native_vfs_open_packet`.

## Local execution observed before the environment failed

The completed local host campaign observed 294 guarded calls, including 264
successful copies and 30 shape refusals. It also checked 12 calls with all
addresses inaccessible, three overlapping read-only input arrangements and
nine normally returning compiled incorrect implementations. Complete accessible
pages, immutable inputs and destination canaries were compared.

A separate actual-exec guest replaced the two assembly packet copies with one
native HIA constructor call. Six PC/Q35 runs comprised two normal executions
and four controlled failures. All six reached an actual file-backed executable.
The normal pair observed 142 raw syscall captures, 16 packet constructions,
16 native openat calls and 36 native positional calls. Original saved registers,
namespace bytes, packet canaries, user bytes, complete canonical state and
selected return frames were checked. Controls removed an append flag or
corrupted the namespace tail after exec; the observer required exact byte,
state and user-fault differences.

These are the local results reported before execution storage filled and the
worker became offline. They are **not remote CI results**.

## Recovered complete original evidence

After the execution environment recovered, the original two reports matched
the hashes recorded before the outage. All 14 host inputs and 188 guest inputs
were reread, and the original three test/fixture files matched their archived
input copies. The production and control objects, complete text, linked images
and all 30 guest frame/state/trace/log streams also matched their report hashes.

The [archive recovery receipt](../validation/native-vfs-open-packet-20261208/archive-recovery.json)
records the successful restoration. The complete host r2 and guest r1 output
directories are retained in
[qualified-artifacts.tar.gz](../validation/native-vfs-open-packet-20261208/qualified-artifacts.tar.gz),
with all 1,443 regular files independently reread and hashed through the archive.
The adjacent index lists every original relative path, size and SHA-256.
The earlier recovery-summary.json remains the historical record of the initial
source-only publication; its unavailable-evidence limitation is now resolved.
Recovering these bytes did not add or repeat any native executions.

The original host and actual-exec guest harnesses are now committed. Run
`make test-vfs-open-packet test-guest-native-vfs-open-packet` with the locked Core,
kernel, raw SYSCALL and borrowed-view compiler variables and qualified QEMU.
Both targets require fresh output directories. The dedicated workflow contains
the exact bootstrap and invocation commands; a queued run is not a CI pass.

The broader kernel still has explicit assembly bootstrap and transport,
bounded memory/file policies and unfinished Linux requirements. Full Linux
acceptance remains **HOLD**.
