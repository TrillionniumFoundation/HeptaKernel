# Current owned-getcwd source and static-image checkpoint

This increment supplies the explicit 102-object image builder, the current
observer and metadata routing, the corresponding guest harness, and a source
build entry point using the existing thirteen compiler profiles. The image
retains the complete original 101-object prefix and appends the owned caller.
The default producer remains unchanged.

## Observed results at this checkpoint

| Check | Observed result |
| --- | --- |
| Original offline contracts plus current-image, guest-harness and source-build controls | 289 tests, all passed; 19 commands, no guest execution. |
| Actual current-image R2 build and independent saved CLI | Passed; all 102 objects, complete old binding and separate owned metadata checked in both images. |
| Current-image R2 static stack requirements | Boot 65,056 / 65,536 bytes; syscall 184,048 / 262,144 bytes. |
| Actual-byte and descriptor controls | 13 mutations rejected by the recorded original or additive binders. |
| Clean source preparation | 586 files, 11,887,058 bytes; 10 source-build boundary tests and CLI preflight passed. |
| Clean source build with thirteen compilers | Not executed at this checkpoint. Source preflight has zero native-build credit. |
| Current 102-object guest campaign | In progress at this checkpoint; no result is credited here. |

`link-r2-execution.json` retains the authoritative successful process status,
exact linked-report identity and saved-verifier command/readback. Its linked
report is 6,484,585 bytes with SHA-256
`40edc3f00f5e4facaf94960ac4126623b8806336c00078a5a73e48f2fe61128c`.
The existing 553 canonical source inputs were checked unchanged.

`actual-controls-r2.json` retains the complete 13-control report, including the
mutated image identities and exact rejection owners. The first control attempt
ended with signal 9 and is not counted as a pass; its retained process record
does not identify the cause. The successful second attempt uses the original
raw-object, metadata and callback byte binders; it does not replace the complete
original 101-object verification performed by the R2 build and saved CLI.

`offline-tests.tar.xz` contains every stdout/stderr stream and the original
19-command report, with a complete member manifest. The adjacent receipt records
the archive hash and independent full member readback. These are ordinary host
tests; their synthetic object fixtures carry no HIA or kernel execution credit.

`source-preflight.json` binds the nine-file source overlay and its input closure
to main commit `3f5051943e085cf420893d7228876ec66c60d475`. It is evidence of source
preparation, not of a completed fresh compiler build.

## Remaining integration work

Complete the current-image guest campaign and its saved replay, execute the
clean source build, and requalify the complete default transport/fault/callback
proof chain on the resulting image. The default command, cached producer,
mixed-profile gate and Linux compatibility remain separate open gates. All
unsupported qualification flags remain false and whole-Linux acceptance is
`HOLD`. Full native/guest evidence is retained remotely and will be delivered
as its own lossless archive rather than inferred from this checkpoint.
