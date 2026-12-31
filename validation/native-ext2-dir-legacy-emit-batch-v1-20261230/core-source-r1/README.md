# Resident legacy ext2 directory coordinator: core source

This increment adds `native_ext2_dir_legacy_emit_batch_v1(image: readbuf, context: mutbuf, output: mutbuf) -> u64` in `src/ext2_dir_legacy_emit_batch_v1.hepta`, its ABI and its exact source author. The public ABI has six physical words, effects 14, and the unchanged 1,312,896-byte resident context.

The original linearizer and snapshot providers remain unchanged. The new coordinator calls the pinned LP64 legacy emitter, which places the name at byte 18 and the type at the final byte of each record. Existing directory validation, literal disjoint loans, scratch geometry and cursor publication are preserved through an exact reversible three-symbol transformation of seven complete functions. The original coordinator and its nr217 consumers remain unchanged.

The cursor follows actual iteration state: a refused first live entry retains the first-live position after leading deleted entries; a successful prefix uses its last emitted cookie; an empty remainder publishes the snapshot EOF position. Image bytes, reserved control words, output padding and unused output suffix keep their respective original contracts. Scratch is not promised to roll back after a later refusal.

## Source evidence

- The core manifest binds 31 files, 423,053 bytes: 28 unchanged inputs and three new source files.
- All 28 existing paths were read in full at the publication parent and match the frozen identities.
- The derivation records all 36 changed lines, seven complete function maps, three original word helpers and six exact original Linux regions.
- The complete history retains 39 members, 542,937 logical content bytes.
- Independent review and root text comparison both found the core ready as source.

## Execution status

The core is prepared and unexecuted. Independent hand cases, source contracts and their documentation are being prepared separately. No new compiler, decoder, HIA target, host test or guest execution is credited by this source publication. There is no new FD/OFD integration, nr78/default-runtime adoption or stack result. The primitive stack gate remains 65,536 bytes. Full Linux acceptance remains HOLD.

The retained legacy and ext2 references have distinct explicit Linux commits; this bounded composition does not assert whole-version equivalence. The existing 74-file standalone legacy-native campaign and its 43 qualified tools are unchanged.
