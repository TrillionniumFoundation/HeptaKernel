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

## Recovery and evidence limitation

This commit preserves the exact subject source, whose recovered bytes match
the SHA-256 read before the environment failed. The full local reports, original
test harnesses, compiled objects, guest images and raw captures remained on the
offline execution filesystem. The archive command failed before process
creation, so no successful archive receipt exists.

The machine-readable
[recovery summary](../validation/native-vfs-open-packet-20261208/recovery-summary.json)
records the two original report hashes and observed counts. It is a summary,
not complete independently reviewable qualification evidence. The unavailable
test harnesses were not reconstructed from approximate memory. This recovery
commit therefore does not add a packet Make target, claim current guest
adoption, or mark an acceptance obligation verified.

Restore the original files and verify their recorded identities, or execute a
new independently retained campaign, before treating the local run as reusable
qualification evidence. The broader kernel still has explicit assembly
bootstrap and transport, bounded memory/file policies and unfinished Linux
requirements. Full Linux acceptance remains **HOLD**.
