# Prefix archive budget correction

The new source is staged at tools/transport_vm_account_guest_prefix_budgeted.py.in. The published4a7e module stays at its original path. ACTUAL_BINDING remains None; there is no guest or capture qualification in this package.

The original lossless archive operations were correct about bytes and modes. Its budget adapter, however, accepted numeric totals without proving that the actual campaign was inside the counted task or that its files appeared in the global inventory. The repaired charge takes the canonical campaign root, checks task containment, matches every present campaign file and the module's own source to the same inventory, and recomputes count/sum/pending/128 MiB. All ten old charge call sites supply that root.

Five complete function-context substitutions reverse to the whole original source. Twelve of17 definitions are unchanged. In the other four archive/write/materialize/release definitions, only the charge call argument changes. Compression, strict gzip/USTAR validation, all byte identities, original modes, exclusive fresh writes and release ordering are unchanged. Original96/64 MiB/128 MiB/65536-byte limits remain.

A complete persistent gzip and manifest must match every raw file before release. Persistent originals are never deleted here. Each raw file is checked again immediately before removal, and the surviving bundle is read again afterward. On a filesystem error during release, some redundant raw copies could already have been removed; the complete persistent bundle remains. The enclosing reader must never release an unfinished or failed review prefix.

The callback remains responsible for completeness of unrelated setup and checkout files. This module mechanically verifies its campaign/source paths and the inventory arithmetic. Future whole-workflow budget acceptance remains null.

The baseline26 authored tests and the first failed test report are retained unchanged. That first test attempted to mutate a0500 file; the corrected baseline method mutated a0600 member. The repaired module passed those26 cases plus11 new callback-contract controls,37 total, in a separate recorded data-only invocation. New controls cover an unrelated task root, missing campaign/source rows, size/mode mismatch, and incorrect count/sum/pending/limit. Two authored sparse files exercise a real128 MiB logical-size budget without a large memory buffer. All cases use constructed data; they do not execute HIA, a guest, or a capture workflow.
