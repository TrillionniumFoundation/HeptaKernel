# Runtime107 boundary CI and original runtime105 image regression

GitHub run [52919359209](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52919359209), job `163835472816`, completed successfully on source commit `3f3b5eccbcb210ed7e6414c212cddbf54201c3e3`. This directory records a subsequent full byte and mode readback of its original uploaded artifact.

## Verified results

The six unchanged boundary suites passed **100 tests**: checkpoint restoration 28, CI process management 12, archive handling 14, qualification 25, saved-record reading 9, and execution clock handling 12. The additional original runtime105 image regression passed **seven checks**. Its original ELF64 and ELF32 images, owner object, component report, baseline images, runtime object, and original failed report/trace were read back unchanged. The former ELF32 parser assertion is reproduced by the unchanged component reader; the corrected image-specific reader accepts the same complete owner text and metadata in both images.

The real provider import completed with **256 pinned local source files**. The original report includes its observed boot ID, time namespace, offsets, Python identity, and source identities. These are actual CI observations, not values inferred from another machine.

All **7,184 frozen source files**, totaling **175,300,068 bytes**, were read from the uploaded ZIP and independently checked against their recorded byte count, SHA-256, Git blob identity, and mode. The three workflow sources under `.github/workflows` are present. This closes the specific source-transport omission recorded by run `52914476603`; that older result remains unchanged.

## Preserved evidence

The original uploaded artifact is `runtime107-boundaries-52919359209-1` (ID `18312586826`), **47,512,147 bytes**, SHA-256 `521b20ee1091a1598ac51589dcdb83675e0a6cc473c673ab051feb8e01be9dc9`.

`original-evidence.tar.xz` preserves all original non-source artifact files and the three workflow source files: **38 members**, **13,640,096 uncompressed bytes**. It includes the full frozen-source index, every original command stdout/stderr stream, the actual clock observation, all ten original image inputs, and the seven-check regression report. Its **709,948 bytes** have SHA-256 `f6b496a15e05b8431aea9b3c8da324389ddb429073e04a70ab0181a9f6bbe80e`. Every selected member was read back after packing with exact bytes and mode.

The complete frozen source payloads are retained by their original Git blob identities at the cited source commit; they are not duplicated in this selected archive. `original-evidence.index.json` identifies exactly which original files are packed. `readback.json` records the complete source verification.

To repeat the readback after downloading the original GitHub artifact:

```sh
python3 -I -S -B docs/evidence/runtime107-boundary-ci-52919359209/readback.py \
  --archive /absolute/path/to/runtime107-boundaries-52919359209-1.zip \
  --output /absolute/path/to/a-new-readback-directory
```

The reader pins the original artifact identity and requires a fresh output directory. It reads archived data and emits a selected evidence archive; it does not execute the generated kernel or compiler.

## Qualification boundary

This run performed **zero HIA compiler invocations, zero native subject calls, and zero guest executions**. The seven image checks validate the corrected image-text reader and original inputs. They do not establish complete runtime105 composition, its four full stack proofs, the runtime105 guest matrix, runtime107 integration, or a complete Linux replacement. Those are separate pipeline obligations. The default runtime is unchanged by this evidence commit.

