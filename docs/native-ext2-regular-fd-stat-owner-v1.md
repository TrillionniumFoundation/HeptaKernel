# Explicit ext2 regular descriptor metadata, version 1

This is an additive ordinary source and independent-model candidate. It adds an
explicit kind 3 binding and `native_ext2_regular_fd_open_v1` to the directory
fstat owner. The original kind 1 in-memory descriptors retain their existing
semantics. This candidate has not been compiled, loaded, linked into a kernel,
or used in a guest. Its source/model evidence confers no stack or default-runtime
qualification.

## Interface and state

The source is `src/ext2_regular_fd_stat_owner_v1.hepta`; its generated contract
is `compatibility/native-ext2-regular-fd-stat-owner-v1-abi.json`.
The three original exports and both imports retain their names and signatures.
The fourth export takes an image read buffer, a mutable context buffer and a
mutable output buffer: three buffer pairs, six register words, u64 result,
effects 14 and contract 1 in the existing Disjoint profile.

The context remains exactly 1,336,192 bytes and the output exactly 4,096 bytes.
The 8,992-byte canonical state at context offset 704, its mirror at 9,696, the
request, reply, stage and coordinator scratch retain their original layout.
No ext2 inode is placed in a canonical carrier or reserved word.

The typed OFD rows are eight 64-byte records starting at offset 192:

| Word | Meaning for kind 3 |
|---|---|
| 0 | Kind value 3 |
| 1 | Current canonical OFD generation |
| 2 | Canonical carrier 1 |
| 3 | Explicit external ext2 inode, 1 through UINT32_MAX |
| 4 | Logical size, 0 through INT64_MAX |
| 5–7 | Zero |

The associated canonical OFD must be read-only, non-append, live and referenced.
The complete original header, canonical, mirror, generation, reference-count,
free-row and reserved-word guards remain active. Initialization still adopts
preexisting canonical OFDs as kind 1. Reinitialization of an initialized owner
remains invalid.

All owner operations require exclusive use of the context and one unchanged
complete image throughout each ext2 binding lifetime. The mirror detects
observable state mismatches; it does not prove that a caller never bypassed
the router or replaced the image. This candidate adds no image identity token,
mount namespace, pathname lookup or physical grant.

## Explicit regular inode open

`native_ext2_regular_fd_open_v1` uses the request's full u64 inode at offset 24
and low 32 bits of flags at offset 32. It ignores the request syscall number.
It is an inode-based, regular-only entry; the original directory-open function
is preserved byte for byte.

Admission proceeds in this order:

1. Exact context/output shapes; otherwise EINVAL.
2. Complete owner binding validation; otherwise EIO.
3. Reject nonzero access bits or unknown low32 flags with EOPNOTSUPP.
4. Reject O_DIRECTORY with ENOTDIR before capacity or image admission.
5. The unchanged read-only allocation plan: lowest free FD and OFD, original
   EMFILE and selected-generation EOVERFLOW ordering.
6. The complete original ext2 superblock/all-group and inode admission.
7. An admitted directory inode returns EISDIR. Symlink, unsupported inode
   flags/types and invalid inode errors keep the original parser precedence.
8. Decode the admitted regular logical size.
9. Publish a read-only canonical descriptor, the kind 3 inode/size binding and
   refreshed mirror.

Only O_CLOEXEC has an effect among accepted flags. High flag bits are ignored
by the existing low32 boundary; high inode bits are never truncated.
All validation precedes publication. Every refusal preserves the entire image,
context and output. A successful open changes the selected canonical FD/flag/OFD,
the selected typed row and mirror. Canonical inode payloads, request, header,
output and coordinator scratch remain unchanged.

## Size and metadata boundaries

Regular logical size may be zero, unaligned to the filesystem block size, larger
than the declared volume, or sparse. The directory-only requirements for a
nonzero size, alignment, a 1 MiB maximum and size within the volume are omitted
only from the new regular metadata helper.

The complete existing inode parser still applies its actual size rule:
a zero high word with low word below 2^31 is admitted, or revision 1 with
LARGE_FILE and a high word below 2^31 is required. The resulting value is in
[0, INT64_MAX]. A value at or above 2^63 returns EIO. The candidate does not
weaken this rule or infer readable data blocks from logical size.

For nr5, kind 1 returns EOPNOTSUPP without consulting the image, kind 2 uses the
unchanged directory fstat helper, and kind 3 uses the new regular helper. The
regular helper revalidates the complete superblock/inode profile, requires a
regular type and exact equality with the stored logical size, reads all metadata,
then publishes exactly the first 144 output bytes. A changed bound inode type or
size returns EIO. Every outcome preserves the complete context; errors preserve
the complete output, and success preserves its remaining 3,952 bytes.

The x86-64 stat layout and policy remain those in the
[original fstat contract](../compatibility/native-ext2-dir-fd-stat-owner-v1-abi.json):
device 1, rdev 0, the inode's complete mode and link count, UID32/GID32 with
overflow 65534 for an invalid raw ID, signed 32-bit seconds, zero nanoseconds,
raw 512-byte i_blocks units, and zero padding. The canonical carrier supplies
none of this metadata. The same preserved parser functions and their exact
source identities are recorded in the new ABI.

## Lifecycle and refused operations

Close, dup, dup2, dup3, descriptor flags and generation exhaustion retain their
complete original functions and error order. Aliases share one OFD and one typed
binding. A surviving OFD refreshes its generation/carrier; freeing its final
alias clears the entire 64-byte typed row before later reuse.

Kind 3 seek returns EOPNOTSUPP for every offset/whence. It never falls through to
the canonical in-memory seek implementation. Kind 3 getdents returns ENOTDIR;
read/write/truncate remain unsupported. Kind 1 seek still uses its original
canonical data size. Kind 2 cursor and provider transactions are unchanged.

The independent reference projects admitted kind 3 rows into private kind 1
copies only to reuse the original tuple-state lifecycle oracle. After one
unchanged operation, it restores the inode/size on each surviving same OFD;
freed rows remain entirely zero. This is a model composition argument, not
mutation of old modules. It relies on the actual old operation boundary:
no single old operation frees and then reallocates the same OFD.

## Exact derivation and evidence

`tools/author_ext2_regular_fd_stat_owner_v1.py` pins the complete original
218,788-byte directory fstat source. Of its 121 functions, 119 remain complete
and unchanged, including the directory-open and initializer. Only
`dfo_bound` and the dispatcher gain the declared kind 3 branches. Four new
functions bring the source to 125. Removing the new functions/export and
reversing the exact two function deltas recovers every original source byte.

The regular fstat helper also has its own complete inverse to the original
directory helper, including the exact unchanged metadata-publication block.
Its declared differences are regular type admission, regular size handling,
EIO for a mismatched bound type, and removal of the now-unreachable
directory-limit error block.

The first source/model run passed 17 controls: nine source mutations and one
wrong original pin were rejected; 189 new golden cases (71 success and 118
refusal), all 335 previous memory/directory cases, and two continuous pure-model
flows of 42 steps were checked. The flows include five complete typed-row
cleanups. All 319 copied original inputs were reread with their full bytes and
modes unchanged. A subsequent ABI wording-only revision distinguishes kind 1
memory from kind 3 regular in the inherited documentation; the first run and
its original sources remain preserved separately.

Run the final source/model controls in a new output directory:

```sh
python3 -I -S -B tests/test_author_ext2_regular_fd_stat_owner_v1.py --output /absolute/fresh/output
```

The optional `--baseline` argument is for the private source-copy receipt
retained with the evidence, not a requirement for a clean checkout. The final R3
source/model run again passed the same 17 controls under an explicit execution
observer, with no forbidden execution event observed. Its guard rejects
subprocess creation, ctypes loading and the listed OS exec/spawn/fork audit
events; a caught refusal still prevents qualification. Standard-library ctypes
initialization occurs before the observer and is not a subject load.

A separate focused control invoked five real APIs and confirmed refusal before
their operations, then checked eight explicitly synthetic audit events and
sticky rejection. Those rejected attempts are recorded separately from the
clean R3 run. The earlier R1/R2 zero-execution fields were static declarations
and are not retroactively labeled observer measurements.

The test captures observed project path readers, full source snapshots and a
final complete reread. Its observer covers the reviewed Python closure and
enumerated events; it does not claim interception of arbitrary Python I/O or
every possible native-call mechanism.

The new owner declares four exports and two imports. Replacing only the owner
in the existing five-object composition would require 13 ABI records and eight
exports; the six-object enumeration composition would require 16 records and
ten exports. The external relocation counts would remain five and six,
respectively. These are proposed graph contracts, not measured machine-code
results. A future combination with the independently versioned owner-stack
optimization needs its own complete inverse, new compilation, whole-object
binding and measured stack analysis. No old five/six-object stack result is
inherited here.
