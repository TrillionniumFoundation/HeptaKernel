# Ordinary copied-value local joint — byte-segment scalar packing replacement

This is a host-only replay of the already reviewed six-object swap4 joint
(#438 `2bf8c2b16ba66228045247cf0e4055461cf391d6`). It substitutes just the scalar
packing/unpacking object (locked index 6) with the independent v1 byte-segments
candidate (#438 `80f9b1c6085367913cfc4b83f19a4b6c069ed4a5`). The other five
exact object identities, original input lock, caller and all four guard
fixtures remain unchanged. The original and substitute never co-link.

Both original swap4 libraries match their previously reported bytes.
The old and new packing object's ABI section is byte-identical. All four
profiles (two variants × two link orders) satisfy the original 13/13 strict
16 KiB gate before any candidate code executes. Eleven unchanged exports
retain their exact raw stack bounds; the revised scalar entries use the
previously qualified 14344/15688 engineering bounds (within the unchanged
16384 limit, not claimed to be smaller than the prior scalar object).

Each cold replay observes 6656 actual composed calls, 128 actual guard
calls and 32 real guard faults across the four profiles with the original
16 KiB stack and 4 KiB caller reserve. Original 128-row/1664-call
composition receipts and all guard receipts match the prior report.
The two independent reports are byte-identical, SHA-256
`bbe161b7a67c1bd895ac902879c097485e239489e9144bc194b032529d6fe445`.

Replay with `tests/linux_ordinary_array_packing_taus_byte_segments_joint_v1.py`
and `--compiler <locked compiler> --report <output>`. The source roots
default to a combined checkout; separate exact-source roots may be supplied
with `--joint-root`, `--sort-root`, `--packing-root`. These paths contain
only the already approved source/fixture identities.

This is an anonymous synthetic caller-owned copied-value experiment;
not a kernel, device, hardware/register, actual random-number generator,
policy, production or whole Linux qualification. No prior source or lock is
replaced. Whole Linux remains HOLD. Performance is not measured by this replay.
