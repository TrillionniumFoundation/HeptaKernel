# Sparse checkout source provenance checkpoint

WIP: no qualification is claimed at this checkpoint.

The planned host-only exporter enumerates every tracked leaf and directory from
the pinned immutable Linux tree, without asking Git for every blob size or
expanding the sparse checkout. It retains modes, object IDs, raw path bytes,
and root-tree identity. An independent readback reconstructs every tree hash.

Kconfig definition locations are physical-line lexical candidates in tracked
files named Kconfig or Kconfig.*; immutable blob reads are restricted to this
explicit candidate set. Arch syscall table paths and UAPI header paths are
source candidates only. None of these indexes evaluates Kconfig, proves an
ABI, resolves driver IDs, or measures implemented Linux behavior.

Pinned Linux commit: `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
Pinned root tree: `d07c331ebf5acbde9ebf9caea9eac6e33b07ad77`.

`inventory_complete=false` and `full_rewrite_complete=false` remain unchanged.
All existing source-family identities, syscall obligations and full-acceptance
gates remain unchanged.
