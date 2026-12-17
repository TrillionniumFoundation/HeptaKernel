# Original brk MLOCK outline author check

This development-branch workflow is prepared to run the frozen text author once in `--check` mode. It does not execute the HIA source. At source delivery, the new runner and workflow have not been parsed or run in Python, Bash, YAML or CI; no text-author result is claimed.

The fixed author is `d9ef4d124fcb44ea71c0714dd9e4b4c90b0b9984`. Its source inputs are the exact eleven entries in `compatibility/disk-init-brk-mlock-stack-inputs.json`, and its five expected products are the frozen HIA, ABI, source proof, document and input catalogue. Independent source review `3e6f2bf19c28e9fe696ccd15e42a4952a6ee194a` is also a fixed input.

## Process and file boundary

`tools/check_disk_init_brk_mlock_stack_author_ci.py` permits exactly one child: the existing Python text author, invoked with `-I -S -B`, an empty PATH, the fixed checkout as both input and output root, and `--check`. The author compares the five repository products and writes only a receipt to the fresh evidence directory. The runner never imports a project module and never starts a model, compiler, linker, provider, native library, kernel image or guest.

The runner first checks eighteen fixed raw files and records its own bytes and the workflow bytes, for twenty source inputs. It requires the author's original receipt bytes to equal its captured stdout. That receipt must report exactly eleven original inputs and five checked products, with every original identity, source-only counter and readback field intact. All twenty repository files are then compared with their saved before-call copies; stdout, stderr and receipt are read again.

The fresh evidence directory is `build/brk-mlock-stack-author-ci`. Its `run` subtree contains the twenty original input copies, two original streams, the original author receipt and the CI receipt: twenty-four regular files after a successful check. The CI receipt uses `heptakernel.brk-mlock-stack-author-ci.v1`; a successful text-only check has status `PASS`, one `author_process_starts`, eleven `original_author_input_count`, five `checked_product_count` and twenty `source_input_count`. All HIA-model, compiler, linker, provider, native-subject, library and guest counters remain zero.

## Evidence transport

The byte-only archive code retains the reviewed anonymous-map author wrapper's complete file inventory and USTAR/gzip member readback behavior. It preserves the original raw JSON and all integer bytes. It does not rebuild historical JSON through JavaScript or substitute a summary for a receipt.

The archive, archive manifest and CI report are also emitted in numbered base64 log parts. Each part holds at most 4096 base64 characters; the FILE header gives the original byte count, SHA256, Git blob identity and part count. The prefixes are `HEPTAKERNEL_BRK_STACK_AUTHOR_FILE_V1` and `HEPTAKERNEL_BRK_STACK_AUTHOR_PART_V1`. A reader must reconstruct every part in order and verify the complete bytes. An interrupted log export is a failed CI result even if the separately verified original author receipt remains available as historical evidence.

On an export or final readback error, the runner removes the new unverified CI receipt before writing an explicit failure record. It retains the child's original receipt and streams; it never retries the author automatically. File creation uses exclusive creation and removes only files newly created by the same failed save operation.

## Workflow scope

The workflow triggers only on pushes to `codex/hia-shared-vm-8180` affecting one of the twenty exact source paths. It grants only `contents: read`, pins checkout/setup-python/upload actions, uses Python 3.12, checks out the triggering commit and saves artifacts for fourteen days. There is no schedule, main-branch trigger, manual dispatch or runtime activation. The job limit is ten minutes; the single author child has a 120-second timeout.

A successful future result qualifies deterministic text reproduction of this exact five-file candidate. It does not qualify the VM compiler, native object, original 17640 ordinary source model, final link graph, component stack budget, assembly caller, MM authority or Linux compatibility. In particular, the full-root stack estimate with old children remains 74,224 bytes against the unchanged 65,536-byte boot budget until the separately developed component changes receive their own machine qualification.
