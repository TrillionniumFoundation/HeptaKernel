# Fresh runtime120 complete prepared shared-VM consumer

This new consumer applies the original complete 35-case prepared shared-VM matrix to newly compiled and independently admitted runtime120 images. The original cases, run_case, observer, QMP reader and 19 saved-control functions retain their function objects, globals and complete source identities.

The complete actual fresh campaign and independent saved replay now pass: **35 guests, 372 returns, all 17 required saved refusals and both allowed hardware A/D variations**. The final thirty data tests also pass against these newly captured raw journals. The earlier 34-case heap/scalar result retains its own independent qualification.

## Required matrix

| Group | Guests | Completed returns required |
| --- | ---: | ---: |
| Full 24-call plan: PC/Q35 × variants a/b | 4 | 96 |
| PC positive prefixes 1 through 23 | 23 | 276 |
| Missing second executable, malformed ELF and bad layout on both boards | 6 | 0 |
| PC low RAM and Q35 module overlap | 2 | 0 |
| Total | 35 | 372 |

The matrix interleaves heap transitions with retained identity, umask and VFS calls. It includes the original mmap-empty, unmapped-munmap and mprotect-refusal cases. It preserves both block sizes, RAM variants, initrd inputs, high-number/high-argument cases and all prefix observations.

The saved campaign must replay every captured result and all original 19 controls: 17 expected refusals plus two accepted hardware A/D variations. A control must enter the original observer exactly once. Its complete changed dump must differ from the original only by the specified byte or full 64-bit word and exact original mask. Both original and changed artifacts are bound before and after comparison.

This is separate from the 17-scenario/34-guest heap/scalar campaign and the production entry's legacy 24-guest suite. A passing 35-case result does not establish the full successful anonymous allocation, mprotect and scalar-usercopy workload coverage of that default suite. Default selection and full Linux acceptance remain false/HOLD.

## Fresh admission boundary

The provider is the independently tested fresh120 heap provider, reused without changes. It binds the complete fresh build and saved admission, both exact ELFs, complete loaded native text and metadata, the actual physical binding and the four original strong stack gates. The original build's 120-object count alone cannot qualify an image.

The current independently admitted source images originate from:

| Report | Bytes | SHA-256 |
| --- | ---: | --- |
| prepared-runtime120-fresh-r1/report.json | 6,884,141 | de87f9aa4ffc0d1f076093822b2740b7b719eb2fdeaaba2a2b88deef43a567f3 |
| prepared-runtime120-saved-r2/report.json | 947,128 | b6a7912e9dbeeffb85575c25bd035c55a05e46209fd60b20f60828b45f07e77f |

These reports retain their existing qualification and original identities. This new consumer creates new guest observations; it does not relabel an old guest report or rewrite a historical builder receipt.

The fresh build performs 244 HIA compiler invocations and four ordinary gates. Independent saved admission performs 124 HIA compiler invocations and four ordinary gates. The guest consumer performs no HIA compilation or host native subject call. It invokes the exact source-bound read-only metadata Python worker twice; complete saved replay and controls invoke it three times. Those ordinary interpreter launches are counted separately.

## Complete saved custody

Each case preserves the unmodified original case and machine report, original launch command, source/object/linked user program, syscall plan, read-only disk identity, optional module, raw stdout/stderr, debug and hardware logs, exact CPU/PIC text, QMP journal and every memory dump. Saved replay recomputes the original observation and requires a complete canonical equality with the recorded result.

The new QMP check first executes the original strict journal reader. It then requires exactly one capabilities command, one terminal quit and a one-to-one correspondence between every pmemsave command and all retained dumps.

The original runner also saves four pre-stop inputs under user-memory-prediction: low memory, extra metadata, boot request and boot work. These legitimate inputs are included in that correspondence. Their fixed physical ranges, full artifact identities, monitor responses and prediction.json are checked. The original independent allocator recomputes all six initial user pages from the retained loader inputs; observed native pointers do not supply the prediction. A live-user capture cannot omit these four files. An arbitrary extra dump is still rejected.

Fresh and saved source checks use the unchanged r3 source-only controller importer. Repository .py bytes, hashes and modes are checked before and after execution; unknown files and .pyc/.pyo authority remain forbidden. Saved replay completes the qualified source/data dependencies inside its normal cold entry under the frozen guard. The 683 source inputs comprise the existing 679 heap-controller dependencies plus the three new consumer files and the original shared-VM saved reader.

On failure, launch requests and completed observations are recorded separately. An empty results list is not a claim of zero QEMU launches. Guest execution counts are qualified only after complete machine/observation success.

## Implemented files and data-only checks

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| tools/run_disk_init_prepared_runtime120_shared_vm_guest_v1.py | 28,265 | 6678ae36394404c47455b52a0e6d092dad70cb521dc9047ead9692f7f2b0ead3 |
| tools/check_saved_disk_init_prepared_runtime120_shared_vm_v1.py | 10,044 | ee088571f014b388a3bb4d4096bf16b90cc71787f95f98d9bd2c9eb7e9d86580 |
| tests/test_disk_init_prepared_runtime120_shared_vm_v1.py | 20,845 | b911f4ccb8703b4e17fc602ff5cbe32cd73143e3816873f509943db612f97a45 |

Thirty ordinary Python tests passed with no skips. They cover the complete ordered matrix, all 19 original control masks/outcomes, full-word and full-buffer mutation boundaries, source/scope binding, paired QMP messages, raw snapshot correspondence, forbidden writes, missing/extra dump commands and valid prediction custody.

The data-only run also reread all 34 previously completed r3 heap/scalar QMP journals and all 136 corresponding prediction input dumps. This checks the actual original transport behavior, including the legitimate early prediction dumps. It does not replay those cases as shared-VM qualification and performs no new guest, HIA compilation or native subject call.

The source review receipt is read-only-audits-r1/fresh120-shared-vm-consumer-r1/review-final.json, 18,701 bytes, SHA-256 398c19d89ab660ae6c161023192e4ac7488bc410ab561b4befc0300ae0e6358d. It retains the 683-member input manifest, original-function binding, both candidate test logs, precise pending commands and unchanged identities of all four published heap-consumer files.

## Reproduce the complete campaign

After restoring the 13 original profiles, separately qualified contract-11 compiler and pinned QEMU, build and independently admit fresh images using the dedicated fresh120 builder/checker. Then run:

~~~sh
python3 -I -S -B tools/run_disk_init_prepared_runtime120_shared_vm_guest_v1.py \
  --mode full \
  --build-report "$evidence/fresh/report.json" \
  --saved-admission "$evidence/saved/report.json" \
  --qemu-runtime "$evidence/qemu/runtime" \
  --output "$evidence/shared-full"

python3 -I -S -B tools/check_saved_disk_init_prepared_runtime120_shared_vm_v1.py \
  --report "$evidence/shared-full/report.json" \
  --output "$evidence/shared-saved"

python3 -I -S -B tests/test_disk_init_prepared_runtime120_shared_vm_v1.py \
  --build-report "$evidence/fresh/report.json" \
  --qemu-runtime "$evidence/qemu/runtime" \
  --qemu-qualification-report "$evidence/shared-full/report.json" -v
~~~

No external warming or original-reader replacement is required. The source/ELF/report identities are reread around actual observation and saved controls. The published heap/scalar consumer and original 542-source build closure are unchanged.

## Dedicated CI

[.github/workflows/prepared-runtime120-shared-vm-fresh-v1.yml](../.github/workflows/prepared-runtime120-shared-vm-fresh-v1.yml) supports manual dispatch, push to main and pull requests. Its 751 exact trigger paths cover the 683 consumer inputs, original build/admission tests and restoration closure, fixed profile/QEMU capsules, and this workflow/document. The sparse checkout covers every named input. There is no whole-repository source glob.

The workflow retains the existing ubuntu-24.04 runner and pinned checkout/upload actions. Compiler/QEMU bytes are validated against immutable manifests; current Python and host-tool identities are captured in the actual reports. A runner label is not presented as a byte-level OS image pin.

The workflow must complete fresh build, independent saved admission, complete 35 guests, complete saved replay and all 19 controls, the 30 ordinary tests with actual captures, and final source/restoration readback. Its final receipt separates the 368 admission compiler invocations/eight ordinary gates from the zero-compilation guest consumers and their two-plus-three metadata workers. It verifies 35/27/8/372, 17 rejected/two accepted controls, the same fresh image/admission, preserved raw custody and HOLD/default/legacy-scope flags.

The existing mode-preserving archive helper archives and rereads the entire evidence directory. CI uploads the verified .tar.gz and its complete .tar.gz.index.json with additional compression disabled. If that process fails, raw files are retained only as diagnostics, without a claim that ordinary directory upload preserves executable modes.

A hosted result and any eventual production/default selection require their own actual evidence. The implemented workflow and data-only checks alone do not close those obligations.

## Actual execution and complete retained archives — 2027-01-02

The root execution ran the frozen three-file consumer without changing any original runner, observer, control or source dependency. The fresh stage completed in 833.494876854 seconds and saved replay in 84.867606549 seconds; both exit with status zero and empty stderr. The later thirty actual-capture data tests completed successfully with no skips. Those tests, archive creation and archive reread add no HIA, native-subject or guest execution.

| Original report | Bytes | SHA-256 |
| --- | ---: | --- |
| Fresh 35-guest report | 23,011,247 | 92b848bfda03095dcf9eb5fce18b789300557af49927db29b624748a4e336219 |
| Independent saved report | 384,407 | 52b11cac87e24140b71b27b471df05d189738361c061409e5bc86f7b1c37c267 |
| Root execution receipt | 3,892 | 89fdb43fb9add8916371fd1757d343526144f47532982dfe851ba6cc98d77234 |
| Archive/readback receipt | 6,655 | 7510a4ce609b6459d74c5c67c9f0f85078413308b6c8428396cf076f9cef5b13 |

All original reports remain byte-identical after saved controls, final data tests and complete archive verification. The two local archive roots are separate from the already bound compiler, QEMU, build and admission roots.

| Complete archive | Members | Bytes | SHA-256 |
| --- | ---: | ---: | --- |
| prepared-runtime120-shared-vm-fresh-r1.tar.gz | 6,556 | 46,045,768 | 71b923f6afe210c23670c4053230e9e59680646dd65359558e6c4b773bd8743c |
| prepared-runtime120-shared-vm-saved-r1.tar.gz | 454 | 10,450,203 | 0f4328ecbb6e8f703ec426ff936b3351792a8230d2f65130da8c610f51ad707d |

Each archive passes complete payload hash, size, mode and link readback. The committed [execution receipt](../validation/prepared-runtime120-shared-vm-fresh-v1-20270102/actual-execution-r1.json), [archive receipt](../validation/prepared-runtime120-shared-vm-fresh-v1-20270102/archive-readback-r1.json) and [source review](../validation/prepared-runtime120-shared-vm-fresh-v1-20270102/source-closure-review-r1.json) retain the original paths and identities. The new hosted workflow will supply its own newly built images, guest captures, final archive and independent result; no hosted result is inferred from this local pass.
