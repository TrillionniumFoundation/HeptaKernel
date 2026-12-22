# Contiguous PMM native host qualification — 2026-12-22

The final host campaign compiles `src/pmm_contiguous.hepta` twice with the
locked native v8 compiler and executes the resulting closed ELF object through
its ordinary SysV entry. The native function performs contiguous physical-page
claim and release over the existing PMM bitmap format.

| Observation | Final campaign |
| --- | ---: |
| Actual subject machine-code calls | 30,418 |
| Successful claims or releases | 5,095 |
| Invalid reply shape | 8 |
| Invalid request shape | 9 |
| Unknown operation | 4 |
| Invalid arguments | 22 |
| Invalid PMM state | 83 |
| No complete aligned free run | 14,287 |
| Invalid release range | 10,910 |
| Complete request/reply/state bytes checked | 3,943,319 |
| Surrounding guard bytes checked | 5,840,256 |
| Independently compiled error variants detected | 3 |
| Saved cases rechecked without new native calls | 30,418 |

The source SHA256 is
`6b4159b9f6b2716b9c04745be32fd3f22e81ef14195dd2e504be9c4dcbd0936d`.
The 23,672-byte object SHA256 is
`9b4fb5878e6154ef55acb7305516fca0b39823c47233f8f32938400254b46ec7`.
Both subject compiler invocations emit identical bytes. The three compiled
controls separately reverse bitmap publication, admit a reserved-page release,
or apply alignment to an arena-relative index; each fails the independent
whole-buffer checks.

The compiler was rebuilt from a clean sparse checkout of locked Hepta commit
`f33d8da316de8fdf27b504371f1a5310997ff548`. Its B1/B2/B3 generations match the
locked image, and both subsequent standalone rebuilds match compiler SHA256
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`.
The original bootstrap report and receipts are retained alongside the exact
compiler executable. The bootstrap retains its declared B0 Python/ld boundary.

## Retained artifacts

`host-report.json` is the original final campaign report.
`host-evidence.tar.xz` retains all 32 original host campaign files and six
compiler artifacts. It includes exact source and harness snapshots, compiled
objects and shared libraries, complete compressed before/after traces, compiler
stderr, subject output and the three control failures. `host-manifest.json`
binds every archive member by size and SHA256 and records successful independent
archive readback. The archive is 388,788 bytes and its SHA256 is
`b981117a0d66e4c5d56e991c91f41b3b983c36d7d05b5cee0805255235548a71`.

The two earlier successful development campaigns are separate. Their counts
are not added to the final campaign, and they are not duplicated in this
delivery. The HIA source and emitted object did not change between them;
the final harness adds raw guard retention and explicit numeric-boundary cases.

After extracting the archive into a fresh directory, verify the retained data
without loading any ELF or executing any candidate function:

```sh
python3 extracted/host/test_pmm_contiguous.py --verify-saved extracted/host
```

The saved verifier checks source/harness/toolchain identities, object/library
identities, every trace record, all before/after roots, actual guard bytes and
the reported count for every status. Its result adds zero native calls.

## Scope

This qualification covers a serialized single-arena allocator, not concurrent
access. The caller must hold exclusive ownership or its external PMM lock,
authenticate the arena and allocation ownership, retire mappings/references
before release and initialize physical pages before exposure. The component
changes PMM metadata only. It does not access the physical page contents.

Default-kernel installation and guest execution are not claimed by this host
report. The parallel QEMU campaign has separate artifacts and observations.
The whole-Linux memory-management gate and full rewrite acceptance remain open.
