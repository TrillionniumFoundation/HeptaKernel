# Isolated synthetic code-unit to seven-bit byte mapping

The original pure helper at source pin 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d
takes an array of LE16 code units, masks each to 7 bits, preserves a zero
unit, maps nonzero nonprintable values to exclamation, and writes a
trailing zero. This intentionally naive historical projection is not
general Unicode conversion and does not parse any actual data record.
Three original source identities lock the exact extracted function,
classification macros, and full original _ctype table. The C adapter
uses isolated aligned copied words on the checked little-endian host.

The bounded ordinary HIA view accepts 0..128 even input bytes and
exactly input count+1 output bytes, all shape checks before any write.
The copied input and output buffers must be disjoint. Two exact #438
canonical typed providers handle LE16 reads and isprint classification,
with two actual PLT32 relocations in the caller. The two cold sets of
three ordinary ELF objects are byte-identical and link in opposite
order. Original C O0/O2/UBSan, independent Python and both native links
agree for 73,728 rows including all 65,536 isolated u16 values and
327,617 code-unit observations per link. Embedded zeros, control
substitutions, terminator, canary checks, 306 no-write shape refusals,
two missing-provider links, two compiled wrong same-symbol providers,
zero-unit print bypass, empty-input bypass and typed mismatch controls
are recorded.

    python tests/test_linux_blk_utfseven_v1_native.py --compiler /path/compiler --original /path/upstream --build /path/build --get-provider /path/linux_unaligned_fixed_v1.hepta --print-provider /path/linux_ctype_v1.hepta

Only synthetic copied character arrays; no metadata, disk/partition
parser, repair, device access or production integration.
