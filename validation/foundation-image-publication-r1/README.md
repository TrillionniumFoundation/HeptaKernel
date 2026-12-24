# Foundation image publication: controlled contract qualification

The two foundation image recipes now write a unique temporary file beside the target, require successful nonempty output, and rename it to the final path. This prevents a failed linker or format conversion from leaving a partial image that a later `make` can accept as current. Existing image bytes are preserved for failures before the successful rename.

## Implemented changes

- `Makefile`: stage `build/kernel.elf` and `build/kernel-multiboot.elf` in unique same-directory temporary files, clean up on exit and HUP/INT/TERM, reject empty output, and depend on `Makefile` itself. Original linker flags, thirteen object inputs and conversion flags remain intact.
- `tests/test_foundation_image_publication.py`: extract the actual two production stanzas into isolated fixtures and exercise them with real `make` and shell/file utilities plus controlled byte-writing `ld`/`objcopy` replacements.
- `.github/workflows/verify.yml`: run the ordinary contract controls and retain their report.
- `docs/build.md`: document image publication and the local verification command.

## Actual result

All 12 test methods passed, with zero failures, errors or skips. The campaign executed 64 `make` invocations and 58 controlled tool invocations. It checked 24 pre-commit refusal cases, four negative controls against the previous direct-write rules, and six incremental no-op observations. Cases cover first and existing targets, partial-write failure, empty successful output, no-output failure, HUP/INT/TERM, retry, Makefile changes, original arguments and normal successful output.

The root review bound the complete original request, start, durable exit and stdout/stderr records, and read all 20 evidence files (927,103 bytes across 32 pages). It independently checked all 64 observations and 58 tool argument lists. This verifies the image publication rules with controlled output writers. It executes no actual compiler, linker, payload or guest and does not report a hosted CI result.

The dynamic wrap Makefile-change test also refreshes its linked input; the direct wrapper prerequisite on `Makefile` is separately asserted from the exact production rule header. Preservation is qualified before the successful rename.

## Evidence

`root-final-review.json` records source identities, measured results, 281 root checks and qualification limits. Six explicit public envelopes retain each safe original report as an unchanged `original_text` string, with original byte count, SHA256 and Git blob identity. `private-retention.json` binds the complete operational captures to owner-only project files without publishing host paths or raw process requests. `root-row-map.json` binds every published source and evidence row.

Run the contract test through the target documented in `docs/build.md`. The source-family, syscall and whole-system gate statuses remain unchanged: this increment fixes a build-publication blocker within the full Linux rewrite program.
