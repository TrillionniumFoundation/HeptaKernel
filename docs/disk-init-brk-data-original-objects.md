# Original compiler objects for brk data admission

The inactive brk data-admission sources now have two repeatable original
compiler outputs each. The ordinary source was compiled twice by the fixed
released views compiler, and the composed VM source was compiled twice by
the fixed released VM compiler. All four compiler commands returned zero,
with empty stderr and byte-identical output within each pair.

This milestone qualifies the saved source-to-object compilation and exact
object/ABI observations. It does not activate the new entry, invoke either
subject or any imported provider, link a runtime, install task authority,
or qualify physical mapping effects. The pre-existing active entry behavior
is not changed by preserving these inactive objects.

## Exact source and object identities

| Item | Ordinary admission | Composed VM admission |
| --- | --- | --- |
| Source Git blob | `5475f38c9feb2a88aeb4843bc3d260ecaa99e7f7` | `b19f834962788e8d6168590d6b1a7778eff1c545` |
| Source bytes | 27,869 | 250,709 |
| Object Git blob | `d5d2bc873c051019d4a66261ae1205dcbeb369e1` | `bd0954740f63be5c23dab2ccdba4771d3fd6af10` |
| Object bytes | 18,360 | 166,520 |
| Complete text bytes | 17,247 | 158,989 |
| Metadata bytes | 352 | 5,472 |
| Metadata records | 1 export | 6 exports and 11 imports |
| External CALL relocations | 0 | 19 |

The ordinary public entry is `native_disk_init_brk_data_admission`, with two
readonly views, four machine argument words, u32 result and effects10. Its
metadata is `HIALVW01`, contract1, in `.hia.abi`. Its emitted public wrapper
occupies text offset 17,166 through 17,247.

The VM source preserves its original five public roles and adds
`native_disk_init_brk_data_syscall`. That new entry has one readonly view and
one mutable view, four machine argument words, u64 result and effects30.
All seventeen `HIAVMW01` records retain contract3 in `.hia.vabi`. The new
entry's public wrapper occupies text offset 158,910 through 158,989.
The original six-word roles and their imports retain their declared shapes;
the new entry is not used to relax an existing effect or privileged-import
allowlist.

## Original producer and invocation evidence

The ordinary compiler is 810,457 bytes with SHA256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.
The VM compiler is 885,855 bytes with SHA256
`e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b`.
The pipeline copies those exact original bytes into isolated output folders;
the original retained toolchain files are not modified.

The fixed adapter is Git blob
`3acc9dd9f3e2998df2983951d228e396127a60d1`. Its only process path is the
unchanged original compiler-call helper, invoked twice per source with an
empty PATH and `LC_ALL=C`. It does not invoke a linker, prelink gate,
disassembler, provider, subject, native-library loader or guest.

The complete original report is Git blob
`473d0e45b409c95a9ae62451f437532706fab8fa`, 186,098 bytes, SHA256
`f255aef3d387f585739d8f28b190189eaf54ba8fc678b7d308b8190b0a8d89f2`.
The report records all four actual compiler commands, their original stdin
identities, complete stdout and stderr identities, and the exact saved
objects. It binds the complete original 43-file views and 555-file VM
toolchain inventories before and after those invocations.

## Independent output review

A separate readonly reviewer parsed both original object files without
importing the build adapter or its object observers. It checked:

- All eight ELF sections, the full ELF header, complete section table and
  exact end of file, including all producer padding and string tables.
- Every public and undefined symbol, its binding/type/value/size, and the
  complete emitted public-wrapper suffix.
- Every field and zero-padding byte of all 352 and 5,472 metadata bytes,
  deriving parameter/result/effect/call counts from the frozen HIA source
  and comparing them with the authored ABI and original report.
- All nineteen VM relocations as original E8 CALL operands, with PLT32 type,
  addend −4, zero displacement placeholder, declared import target, unique
  relocation offset and exact per-import call count.
- Both entire stdout objects against each other and the saved `original.o`,
  all four empty stderr files, and the exact two invoked compiler copies.
- The complete set of 35 original output files, totaling 3,337,907 bytes,
  including their recorded file modes, all 14 copied source-catalog files,
  and all 19 original report input identities.

The independent output report is Git blob
`542e5984d47bc27ac76365202ff76cd6767529ba`, 41,483 bytes. Its historical
598-file toolchain inventory comparison is anchored to the earlier
independent adapter review, which had actually read every member and then
reread all 618 input identities. The output review does not claim to have
run those compiler processes itself or to have repeated that large inventory
read as a new producer qualification.

The original VM observer reports the exact privileged-import role boundary
and explicitly leaves physical ownership unproved. The independent reader
preserves that distinction. Complete object bytes and metadata binding do
not prove all instruction value semantics, syscall behavior, memory safety,
current-task identity, synchronization or live mapping correctness.

## Preserved pre-execution corrections

The adapter was independently reviewed before compilation. The review caught
an error path that could leave an unverified PASS receipt after a final
write/readback error. The final adapter removes a prior receipt first,
protects secondary inventory and FAILED writes separately, and removes a
partial failure receipt. It also explicitly rereads every original command
stream and checks each saved object against both complete stdout objects.

A subsequent readonly review found that the frozen source-review receipt
uses `STATIC_SOURCE_REVIEW_PASS`, while an intermediate adapter expected
`PASS`. The final adapter checks the actual fixed schema, exact status and
empty blocking-finding list, retaining the original review bytes and hash.
That rejected readonly reviewer attempt and its source are preserved. No
compiler, adapter main or subject was invoked by that failed reviewer check.

## Complete raw evidence custody

The evidence archive preserves all 35 original files as raw bytes, including
the two compiler copies, four command pairs, both objects, full report,
authored source snapshots, frozen source review and original selection data.
It additionally preserves both independent reviews, their reproducer
scripts and the earlier review history. The tar archive uses content-addressed
members to avoid duplicating identical bytes; its custody index retains each
logical original path, mode, size, SHA256 and Git blob identity.

Raw JSON is copied without parsing and reserializing it for transport. The
new custody manifests are separate records. Archive creation reads back
each member against the complete original bytes; transport parts are read
back remotely and reconstructed before their archive identity is accepted.
The archived compiler and object bytes are evidence data, and the exporter
executes none of them.

Four original compiler calls belong to the retained qualification pipeline.
Independent output review, archive construction and remote byte verification
add zero compiler, linker, prelink, subject, provider, library, source-model
or guest entries. Runtime activation and full Linux acceptance remain HOLD.
