# Thirteen-root restoration: exact original multiline binding

The active new99 Inspector collector `4d1ba2c9e583d99728cd1abed120b80520850d18` contains one `ACTUAL_BINDING` assignment whose JSON literal includes 45 line feeds. The previously reviewed restorer `da3398cc2c4fc0a74a28f76dcdd9a573fb247f9a` rejected line feeds before parsing that saved literal. Reformatting the value onto one line would violate its later whole-file source equality check.

The candidate restorer `932aa1eb468d5b687b221d378e076dd5fd525201` removes only that newline prohibition and corrects the diagnostic. Strict JSON parsing, the exact three binding keys, all eight original file identities, and complete reconstruction of original template `59ac4a9ed7d39c2d4c25a57718211bca5b1786b6` into the active collector remain unchanged. All 35 other complete top-level definitions remain byte-identical. The original Inspector collector, workflow and objdump process are unchanged.

The complete source relation records both text directions and the exact original multiline literal. The separate metadata delta updates the source identity in the catalog, layout source header, outer member table and both physical source copies. The new source is 19 bytes shorter. The 271-role layout and 48 outer members are unchanged; its known lower bound decreases by 38 bytes to 13,351,382 bytes. This is a partial static lower bound, not a completed workflow budget result.

The original `.in` Inspector template path continues to contain the original `59ac` bytes. The bound Inspector collector may use a separate staged alias; its active `.py` bytes remain `4d1`. No source-path substitution is introduced here.

This package is a source correction and JSON/byte comparison only. No candidate module, restoration process, Inspector, objdump, Analyzer, compiler, linker, native entry or CI run was started. All future actual Inspector outputs, custody receipts and complete payload-budget gates remain pending. The original graph parent CI failure is preserved. The original source and metadata are retained under history paths.
