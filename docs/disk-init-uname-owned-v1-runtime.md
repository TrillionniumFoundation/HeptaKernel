# Owned-usercopy uname: static runtime composition

This candidate connects `native_disk_init_uname_frame_v1` to the existing disk-init callback entry. It retains the complete 101-object runtime and appends the new User-view caller and the ordinary `native_uname64_initial_uts_v1` identity owner. The resulting candidate contains 103 native objects.

This is a **static integration result**. Its terminal build status is `LINKED`; it does not qualify guest execution or adopt the candidate as the default runtime. `runtime_qualified`, `guest_qualified`, `default_runtime_integrated`, `default_runtime_adopted`, and both mixed-profile gate claims stay false. The existing independent uname component/guest report supplies an already compiled identity-owner object; its guest observations are not observations of this 103-object candidate.

## What changes in the image

`arch/x86_64/disk_init_uname_owned_v1_boot.S` changes exactly one direct callback call in the original assembly: the old `native_disk_init_usercopy_frame` target becomes `native_disk_init_uname_frame_v1`. The original caller remains at native inventory position 75. The appended caller is at position 101 and the identity owner at position 102, using zero-based positions.

The new caller retains the raw-frame, user-root, and context-root bounds of 160, 4096, and 122880 bytes. Its User-view object contains 21 ABI records and 38 external rel32 calls to 20 imports. Nineteen imports preserve the previous provider ownership. The existing usercopy plan and transfer each acquire one additional call site; the only added provider is the ordinary initial-UTS owner. No new privileged import is introduced.

The linker preserves the original object order and all original metadata. The new caller's metadata goes to `.hia.uabi.uname_owned_v1`; the identity owner's metadata goes to `.hia.abi.uname_initial_uts_v1`. The original `.hia.uabi` remains exclusively owned by the original caller. The two new metadata selectors use singleton `/proc/self/fd` patterns, checked against the actual sealed input descriptor inventory. This prevents the linker script from opening or reordering an object as an implicit additional input.

## Source derivation and retained proofs

`tools/author_disk_init_uname_owned_v1_runtime.py` derives the assembly, linker template, syscall-stack checker, and callback-stack checker from pinned repository sources. The assembly must reverse exactly to the complete original source after restoring its one call target. The stack checkers preserve the complete original proof bodies, with explicit changes for the selected caller, the 103-object inventory, and their own schemas. Original stack margins are retained.

`tools/build_disk_init_uname_owned_v1_runtime.py` first calls the existing complete runtime101 verifier and the new caller's saved compilation reader. It requires the same qualified User-view and disjoint compilers used by the baseline, deterministic repeated compilation of both appended objects, and the identity owner's admitted ordinary object graph.

The builder then assembles the derived observer and links its 103 native inputs from immutable sealed descriptors. It binds every original native object's complete relocated text by rerunning the original 101-object linked binder on both new images. Additional checks bind every byte of the two appended text sections, every new rel32 target and call count, all metadata sections, the complete allocated observer and all its relocations, the normal saved-register return sequence, and ELF64/ELF32 symbol equality. It checks nonoverlapping text intervals in original input order.

The original boot and fault stack proofs remain in use. The derived syscall and callback proofs cover the selected new caller. The original bootcall and timercall aggregate metadata proofs retain their original inventory scopes; they are not relabeled as a new 103-object mixed-profile admission gate.

## Reproduction

Use a complete fresh baseline created by `tools/build_disk_init_runtime.py`, a successful `tests/disk_init_uname_frame_v1_build.py` report, and an existing uname report containing the compiled `ordinary.objects.initial-uts` object. Keep their referenced source snapshots, tools, reports, and object files available. Incomplete old reports are rejected.

```sh
python3 -I -S -B tools/author_disk_init_uname_owned_v1_runtime.py --check
python3 -I -S -B tools/build_disk_init_uname_owned_v1_runtime.py \
  --baseline-runtime-report /absolute/runtime101/report.json \
  --candidate-report /absolute/owned-uname-build/report.json \
  --owner-report /absolute/uname-component/report.json \
  --output /absolute/new-static-runtime103
python3 -I -S -B tools/build_disk_init_uname_owned_v1_runtime.py \
  --verify-only /absolute/new-static-runtime103/report.json
```

The output directory must be new. Failed attempts keep a `FAIL` report and their available logs; reruns use a new directory. Saved verification checks the complete recorded input closure, repeated caller-compilation outputs, source snapshots, tools, native images, sealed descriptor derivation, metadata, all journalled command arguments and output streams, and static proofs. It does not boot or execute the candidate.

The guarded static reader adds explicit refusal of subject compilation, native loading, relinking, and guest execution. It permits only the saved `nm` and `objdump` tool identities as child processes. It also exercises 15 altered claims or artifacts, including metadata ownership, text bytes, provider addresses, descriptor seals and selectors, original object order, the saved linker command, and execution/adoption claims:

```sh
python3 -I -S -B tests/test_disk_init_uname_owned_v1_runtime_static.py \
  --runtime-report /absolute/new-static-runtime103/report.json \
  --output /absolute/new-static-readback.json
```

A successful static build closes the source, ABI, provider, relocation, metadata, and stack-binding work for this candidate. Runtime acceptance, real owned-usercopy page-boundary observations, and default adoption remain open until separately authorized and qualified execution supplies evidence for this exact image.
