# Bitreverse actual native qualification

The frozen bitreverse observer ran exactly once and returned exit 0 in original tool chunk `6ec8c3`. It performed one GNU11 GCC build and one native invocation, with no new HIA compilation or guest entry. Both commands returned exit 0, both stderr streams were empty, and the original cleanup records are closed with empty signal/reap lists. The native stdout is exactly the pre-frozen 309-byte result.

The finite result contains 395,376 primary cases and 395,376 involution calls: 790,752 HIA entries. It also records 395,394 independent bit-position oracle evaluations and 1,054,850 selected original Linux reference evaluations. Every 8-bit and 16-bit value is covered along with widened-u32 narrowing families, explicit 32-bit boundaries and fixed-random inputs. These counts are calls, not unique inputs. The original generic32 signed-promotion path was not compiled or called.

The reused 4,456-byte object is `fc42def1b39910329950cc059416bdd0f36a6733`. The actual native ELF is 21,912 bytes, `5b559a72cf04706782d3d1e3c8a042e5b647f003`. The unchanged saved-byte checker `01b61a4b0b6a8ca7f95101918f857e283508a296` confirms the whole 2,625-byte HIA text, all 992 metadata bytes, three common export placements, the absence of object relocations and the native nonexecutable stack. This check evaluates bytes only.

## Complete originals and custody

`new-originals.tar.gz` and its canonical B64 contain all 19 new members: the exact native image and four streams/report, the frozen native sources and preflight receipt, the original terminal, the linked-byte result and data-execution receipt, and the exact sealer. All original member modes are preserved. Whole gzip CRC, TAR headers, complete member bytes, final zero padding and canonical B64 inverse were checked, then the full remotely read B64 was decoded with the already fixed byte helpers and all 19 identities/modes were checked again.

The prior complete 47-member compile archive at `validation/linux-bitrev-original-compile-8180` remains unchanged and is referenced in custody. The new archive does not duplicate the 45 prior task originals or the 49 original qualification files. All 114 preflight physical rows, the six tool executables and both helpers are read back in full before and after sealing. Final recorded inventory is 128 files, 58,518,731 bytes; adding the 256,000-byte inflated TAR charge gives 58,774,731 bytes under the unchanged 128 MiB cap.

Raw native and archive Git blobs were created from exact base64. Full canonical B64 text was read back and decoded to verify every byte; this is not described as a direct UTF8 binary fetch. Original reports and streams are unmodified. ABI/docs/proof updates have complete original and replacement contexts in `qualified-documentation-relation.json`; the HIA, C fixture, reference and actual object remain unchanged.

## Scope

This packet proves the recorded finite native component results and exact saved linked bytes. It does not establish a kernel caller stack, guest behavior, architecture overrides, a hermetic host SDK, or whole-kernel Linux acceptance. Only ROOT publishes repository refs. No completed compiler/native invocation was repeated.
