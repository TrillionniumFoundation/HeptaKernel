# Native object inspection and default regression checkpoint

This checkpoint closes the default `make test` failure caused by inspection
commands rewriting native compiler output. The original failed object, the
faulty and corrected inspection results, the narrowly regenerated objects, and
the successful default regression are retained together. Linux replacement
acceptance remains **HOLD**.

## Defect and correction

The original regression stopped in `test-elf64-page-fill` with a whole-file
reproduction mismatch at byte 63. GNU objcopy 2.44 was invoked as:

```sh
objcopy --dump-section .text=output.text input.o
```

With no separate output ELF argument, this invocation rewrites `input.o` in
place. Starting from a fresh compiler output, it reproduces the original failed
object byte for byte. The ELF section-string-table index changes from 4 to 5
at zero-based offset 62, and section metadata also changes. The extracted
`.text` bytes remain identical, so comparing only `.text` would miss the cause.

The fix supplies an explicit discarded output ELF:

```sh
objcopy --dump-section .text=output.text input.o /dev/null
```

All 32 affected Makefile commands use this form. Both corresponding calls in
`tests/test_net_checksum_stream.py` also use it; that test now asserts complete
object and shared-library identity after inspection. Existing reproduction
comparisons remain intact. The repository call audit retained in
`reproduction/remaining-call-audit.json` confirms that the other inspected
Python and workflow calls already provide a separate output argument.

Only two existing compiler outputs were proven contaminated:
`build/elf64-page-fill.o` and `build/elf64-page-fill-unsafe.o`. Their failed
originals are preserved, the unsafe dump reproduces their contamination, and
they were regenerated with their original Make rules. No broad cleanup was
used to erase the failure.

| Evidence | SHA-256 |
| --- | --- |
| Fresh `elf64-page-fill.o` | `90bced428b2a2b86c96f8f70a1415e0818e36f0d2d6512c811185df2ba6d47f7` |
| Original failed object and reproduced unsafe dump | `2d7ee9638847b613d21a91867e18ff7927788e5509879c847452c86fa326f50a` |
| Unchanged extracted `.text` | `55e7a273259dd94247c99f13b720d76cc2ad246ed6470227984518ec1f483bf5` |
| Ordinary pinned native compiler | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |

## Executed regression and exact source binding

The following command finished with exit code 0 in 202.66 seconds:

```sh
make test HEPTA_COMPILER=.toolchain/compiler/native-compiler \
  QEMU=.toolchain/bin/qemu-system-x86_64
```

Before the run, 1,439 source, build-rule, test, compatibility, and workflow
inputs were copied and hashed. Every recorded input was reread after the run;
none changed. The exact executed Makefile has SHA-256
`ecb502cb7244c3f1488b553a2f0146006fa7165377e1fda6ba64a43a7e38aa14`
and is archived at `default-regression/inputs/Makefile`. The complete input
inventory is `default-regression/inputs.json`. This binds the result to the
retained candidate instead of a later working tree or commit. Optional direct
user-write gate includes added later are outside this recorded Makefile.

The actual command output contains 172 direct test-script invocations covering
111 distinct scripts, plus one `python3 -m unittest` command. These are command
counts, not individual assertion counts. The inventory is retained at
`default-regression/test-invocations.json`; the full executed stdout and stderr,
the dry-run graph, and the process receipt are retained beside it.

The separate checksum regression also passed 9,265 prefix checks, 2,423 finalize
checks, 11 refusal cases, and three compiled mutation controls. Its complete
output and process receipt are under `reproduction/checksum-fixed.*`.

This is a default regression checkpoint. Optional component campaigns have
their own evidence. Neither default success nor the number of archived build
files establishes full Linux coverage, a fully native production kernel, or
closure of the full replacement acceptance gates.

## Archive and independent verification

`complete-evidence.tar.xz` retains 4,551 regular files containing 311,940,100
uncompressed bytes. The compressed archive is 12,567,032 bytes with SHA-256:

```text
64f95015d62225061835523089b19c75e8bc69cae4b246ddb52afd0c801fd2b2
```

The archive namespaces are:

- `reproduction/`: original failure log, failed and fresh objects, unsafe and
  corrected dump outputs, source and Makefile copies, the patch, contamination
  audit, regeneration receipt, repository call audit, and checksum result.
- `default-regression/`: all frozen inputs, input inventory, expanded graph,
  original stdout and stderr, command inventory, and successful process receipt.
- `retained-build/`: available compiled objects, libraries, ELFs, images,
  metadata, traces, and selected guest-run directories. Some are retained
  cached or independent component artifacts; their presence is not a claim
  that the default command executed them.

The manifest records every member's bytes, hash, mode, and original path. The
standalone verifier uses only the Python standard library, rejects duplicate
or unsafe member paths, verifies the complete archive inventory, and checks
every member's bytes and mode. It requires neither the compiler nor QEMU:

```sh
python3 -I -S -B validation/native-object-inspection-20261209/verify-evidence.py
```

For a verified extraction into a new directory:

```sh
python3 -I -S -B validation/native-object-inspection-20261209/verify-evidence.py \
  --extract /tmp/heptakernel-object-inspection-evidence
```

`--originals` additionally rereads original workspace paths. That check was
executed successfully during packaging and its receipt is
`archive-verification.json`; it is optional when verifying a fresh checkout.
Packaging did not rerun tests or synthesize missing observations.
