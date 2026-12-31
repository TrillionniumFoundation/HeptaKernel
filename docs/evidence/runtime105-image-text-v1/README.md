# Runtime105 ELF image binding repair

The production build at commit `8bd1e280a7b1a701ca1186ce79c20a4be2b29b24`, [run 52903257961](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52903257961), completed its runtime104 replay and produced both runtime105 images. Composition then failed because it sent the ELF32 boot container to the component's ELF64-only shared-library parser. Guest qualification had not started.

## Repair

`tools/build_disk_init_user_entry_runtime_v1.py` now binds the original ELF64 component object into a runtime destination through the existing runtime image reader. The component's ELF64 reader and shared-library contract remain byte-for-byte unchanged. Object exports, the absence of external relocations, the complete original text, its address bounds, and the complete ABI metadata remain checked.

The replacement returns the same binding dictionary for the real ELF64 image. The ELF32 binding differs only in the destination file identity and describes the same original code bytes and address.

## Observed regression

`tests/test_disk_init_user_entry_image_text_v1.py` ran seven read-only checks against the actual two runtime105 images and the original owner object. It reproduced the original ELF32 assertion at the original reader, checked both corrected bindings, compared complete exports and ABI metadata, and reread all selected inputs plus the unchanged failed report and traceback.

The original invocation, report, stdout, empty stderr and original failure traceback are committed alongside this note. The first observed run exited zero in 3.63 seconds.

`original-inputs.tar.xz` is a 239,004-byte selection of ten original files. Its SHA-256 is `52dc72ae0f1cf25f47c7f986e6d4b8acf427faae79751cfa95de26e039c804e8`. The index records each member's bytes, mode and SHA-256 and identifies the full original CI archive. No original report was edited.

The runtime107 boundary workflow now verifies and unpacks this fixed input selection, then executes the actual seven-check regression on subsequent relevant changes. Its exact Bash block also ran locally against a fresh extraction and exited zero; `portable-invocation.json`, `portable-report.json` and both raw streams preserve that run.

For a standalone replay from the repository root:

```sh
image_replay_root="$(mktemp -d)"
tar -xJf docs/evidence/runtime105-image-text-v1/original-inputs.tar.xz -C "$image_replay_root"
python3 -I -S -B tests/test_disk_init_user_entry_image_text_v1.py \
  --inputs "$image_replay_root/diagnostic-inputs" \
  --failure "$image_replay_root/failure" \
  --output "$image_replay_root/result"
```

These checks execute no HIA compiler, native kernel subject or guest. They do not replace the complete runtime105 composition, four stack proofs or guest qualification. The original failed build remains failed, and full Linux acceptance remains HOLD.
