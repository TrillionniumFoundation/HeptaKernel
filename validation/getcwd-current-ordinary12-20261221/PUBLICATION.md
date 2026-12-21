# Publication transport for ordinary current102

The published compressed archive is distributed as 13 ordered slices of at
most 1 MiB in parts-1m/. archive-parts-1m.json records their exact order, sizes,
SHA256 values, Git blob identities and the full concatenation identity.

archive-parts.json preserves the producer's original two larger slice records.
The local byte readback checked both original slice identities directly from
the single downloaded archive before making the smaller publication slices.
No payload was downloaded twice or recompressed.

Reassemble the files in the order listed by archive-parts-1m.json, verify each
part's bytes and SHA256, and verify that the concatenation is 12,705,556 bytes
with SHA256 e2071b176016582160c1dda82cc60dfe0b5d937f03572193947394985cc514f2.
Then follow README.md and keep both Python verifier files beside each other.

The complete ordinary manifest and the complete fresh/native/tool manifests
are inside the archive. The full original archive remains retained locally.
local-readback.command.json, its complete stdout/stderr and status, the
download receipts and local-delivery-receipt.json preserve the independent
local artifact checks. Local readback verified all 3,170 archive members and
their exact byte identities. It executed zero compiler, native-oracle,
ordinary-oracle or guest commands.

This publication retains 12 actual ordinary boots and 12 independent saved
oracle replays, with 308 ordinary syscalls/returns and zero getcwd calls.
Whole-Linux acceptance remains HOLD.
