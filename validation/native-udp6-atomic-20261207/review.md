# Independent source review

Reviewer: the separate `/root/vfs_exec` task agent. This was a read-only review
of the atomic-fragment implementation delta against
`fdeaa79c89061908e0ac5aebf02013d3a8f63f93`; it did not add experiment counts.

Reviewed UDP6 source SHA-256:
`a7f2dd7a4b4ecc2e8b571b566025256ad1581e636fabec4f8ea06bc2c91767d4`.
The composed endpoint contains that complete function body unchanged.

Result: **no blocking issue found**. The reviewer independently checked:

- IPv6 Next Header 44 dispatches to the atomic UDP6 parser.
- The 70-byte span check precedes UDP loads at offsets 62 through 69.
- Mask `0xfff9` rejects all nonzero fragment-offset bits and the M flag while
  ignoring both reserved flag bits.
- Requiring IPv6 payload length at least 16 prevents subtracting eight from
  admitting an underflowed layout.
- Input end is `54 + IPv6 payload length`; output end is `54 + UDP length`.
  Capture and output-capacity checks use their respective ends.
- The checksum includes 32 address bytes and UDP starting at offset 62,
  excludes the Fragment header, and uses the UDP upper-layer length.
- After address/port exchange, source offsets at or above 54 gain eight;
  all copied bytes remain below the validated input end.
- The response omits the Fragment header and sets Next Header 17 and the
  corresponding reduced IPv6 payload length.

No source modification was requested by this review. This review is a bounded
correctness argument for the changed parser and copier; it does not establish
general IPv6 reassembly or whole-Linux compatibility.
