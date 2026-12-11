# Native ELF admission and metadata publication

`src/elf64_load_metadata.hepta` adds a HIA metadata owner around the existing
ELF admission implementation. Its explicit reply supplies the admitted entry
address and program-header fields without assembly interpreting header bytes.
This is static image admission; full Linux acceptance remains HOLD.

The original `src/elf64_load_segments.hepta` stays unchanged. Its complete
20,013-byte body is retained in the new module, with only the first function
definition renamed to a private admission entry. The new header uses the
existing `hepta.hia.program.link-views.v1` compiler. It is one object with local
calls and one public export, preserving the disk graph's ordinary-object count.

## Interface and publication

```text
elf64_load_metadata(image:readbuf, reply:mutbuf, scratch:mutbuf) -> u32
```

The caller owns physically disjoint, resident roots throughout the synchronous
call. Image remains immutable. Reply must be exactly 32 bytes. Scratch may have
any length and is untouched by this retained path. Shape checks do not establish
pointer provenance or page ownership.

| Reply offset | Width | Native value |
|---|---:|---|
| 0 | 8 bytes | ELF `e_entry` |
| 8 | 8 bytes | ELF `e_phoff`, a file offset |
| 16 | 8 bytes | Zero-extended ELF `e_phentsize` |
| 24 | 8 bytes | Zero-extended ELF `e_phnum` |

All fields use little-endian u64 encoding. An incorrect reply length returns
status 32 before image-payload access or reply/scratch writes. The complete
retained admission logic then executes. Any ELF refusal returns its unchanged
u32 status and preserves every root.

After success, HIA reads all four fields before writing any reply byte. Four
bounded eight-byte stores publish the reply and return 0. No fallible provider
call separates the reads from publication. This guarantee assumes resident,
stable, exclusively owned storage; it is not a concurrent transaction or a
recoverable copy into unmapped memory.

## Entry and program-header placement

The admitted `e_entry` is a virtual address. `e_phoff` is a file offset and must
not be used directly as `AT_PHDR`. The caller must prove the complete header
table lies inside an admitted file-backed PT_LOAD interval, then derive the
virtual address using that interval's file offset and virtual base.

This owner does not choose physical pages, create page tables, compute general
AT_PHDR mappings, replace a process or implement execve. Existing native page
planning/filling and initial-stack construction consume its metadata under an
explicit placement policy. Admission u32 statuses are distinct from Linux
syscall errno encodings.

## Formal host qualification

The actual-repository host campaign passes 24 native calls: 12 successful
metadata publications, six ELF admission refusals and six exact-reply-length
refusals. It compares all 384 successful metadata bytes. Every call retains
the actual three-root addresses, complete before/after root contents and raw
guard bytes; refused calls preserve reply and scratch. All 127 source inputs
and tool identities are reread. The native/shared/loaded 19,152-byte text is
fully bound and unchanged through execution. Optimized Python is refused.

The host report SHA256 is:

```text
1d0c6ff3439ec761e3dae22c151af3771143f082053a027c0d1fbfcc73683df2
```

The full raw trace SHA256 is:

```text
1225289ae4d6445cd7014635a8c2911884746c63ccffa426eaae6ebc739c1d10
```

This host evidence does not establish disk I/O, CPL3 entry or process replacement.
The final host-r2 source set includes the corrected serialized-build verifier.
That verifier preserves link order from the baseline object arrays independently
of dictionary key order; both saved-JSON reread and sorted-JSON roundtrip pass.
The earlier host-r1 and compile-only records remain development history.
The separate disk-execution campaign supplies those composition observations
within its stated bounds. The ABI contract itself grants no runtime credit.

```sh
make test-native-elf64-load-metadata \
  HEPTA_COMPILER=/absolute/path/to/core-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/absolute/path/to/views-compiler \
  NATIVE_ELF64_LOAD_METADATA_OUTPUT=build/metadata-host
```

Use a fresh output directory. The existing native ext2 syscall CI reproduces
the pinned Core and view compilers before invoking this host target.

The [disk-execution capsule](../validation/native-ext2-vfs-disk-exec-20261211/README.md)
retains this host-r2 and its independent review alongside the eight guest boots.
The [composition contract](native-ext2-vfs-disk-exec.md) distinguishes admitted
header metadata from the remaining bounded virtual-placement policy.
