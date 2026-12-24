# Five actual original Linux UAPI exports

The fixed Linux source `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` and root tree
`d07c331ebf5acbde9ebf9caea9eac6e33b07ad77` were used with 14,542 materialized
tracked leaves and original Kbuild/scripts. The genuine original
`headers_install.sh` and rsync output path was used. The original tool pilot
exported 1,025 x86_64 headers; the first gate admission incorrectly required
an absent optional `arch/Kbuild` file and was corrected against the actual
pinned tree before the qualified runs (not a Linux export failure).

| ARCH | Lexical physical header candidates (selected sources) | Installed headers | Traced physical inputs | Traced original generated inputs |
|---|---:|---:|---:|---:|
| x86_64 | 1,007 | 1,025 | 1,007 | 18 |
| i386 | 1,007 | 1,025 | 1,007 | 18 |
| arm64 | 977 | 996 | 976 | 20 |
| riscv | 975 | 999 | 973 | 26 |
| arm | 975 | 993 | 973 | 20 |

All five initial/cold exports have byte-identical installed headers and
source/generated provenance maps, and each initial/cold target compile
probe has byte-identical real target relocatable ELF bytes. The x86_64 and
i386 header export trees are identical even though their consumption probe
objects are different architecture widths. Original writer commands, source
physical/Git and generated input SHA-256 identities and actual target
compiler/linker identities are preserved. No external replacement compiler
or libc headers were used. Five new unit tests and four actual CLI refusals
(missing original UAPI header, missing rsync, host GCC disguised as target GCC,
unsupported ARCH) passed with no successful report on refusal.

The physical candidate omissions in each observed export are explicit in
`summary.json`: none for x86; original `include/uapi/linux/a.out.h` in ARM64;
`a.out.h` and `kvm_para.h` in RISC-V; `a.out.h` and `kvm.h` in ARM. These are
observed Kbuild export selections, not lost source files or invented
implementation gaps.

The six archive parts concatenate to one 2,103,608-byte xz archive with
1,179 original/derived evidence members. It preserves all 5,038 installed
header memberships as 1,095 unique exact header byte contents, 35 unique
actual generated input byte contents and both target probe objects per
architecture. The installed headers retain their original upstream license
notices and the exact pinned `COPYING` is included. Only local path prefixes
in derived logs are normalized; original raw command stream digests remain
in reports. The offline replay independently checks archive parts and members,
all header membership bytes, generated input identities, source path/Git
bindings, and actual compiled target ELF identities.

```sh
python3 validation/linux-uapi-export-evaluated-20261224/replay.py
```

For a new actual upstream run see `docs/linux-uapi-export-evaluated.md`. This
qualifies five requested ARCH profiles in four physical source directories,
not the entire Linux UAPI, not all header compile possibilities and not
runtime Linux/HIA behavior. `inventory_complete=false` and
`full_rewrite_complete=false` are unchanged.
