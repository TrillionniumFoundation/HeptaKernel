# Time64 ordinary object builder draft for review

New code path: tests/linux_time64_values_v1_build_support.py.
Private preparation root: /home/qian-qi/.heptakernel-active-6caa/linux-time64-values-v1-objects-r2/HeptaKernel.
Subject source checkpoint: cfe666dd78c11bb8017004c1b0b05b002a1672b5.
Independent-model checkpoint: 2a0bb629bd5da64da57e772ecace95bbf64774ad.

## Current stage

Source text, AST, whole-function copies, exact files and executable bytes only. No import of this builder, author check, qualifier, compiler, gate, decoder, subject library, native harness or guest is performed by preparation. The complete draft must be reviewed before any build command is launched.

## Original algorithms

The draft copies seven entire functions from tests/ext2_typed_openat_v1_enumeration_build_support.py, Git9d390a612d6167c4afa048bb528c754096808cf9, SHA d2dd6e39400b05def616c8962d2b48fcc6d59404ecf850cc5d8cd0075b5eb772:
inspect_object, text_bindings, admit_and_link_static, measure_stack, command, files, local_imports.
Each is compared in full during source binding. The original module is provenance data and is never imported; no old multi-object graph or ownership/lease module is imported.

Direct helper modules are the original ELF/ABI parser, sealed-object transport, hia_view_prelink24, original Disjoint validator and complete stack analyzer. The ordinary Core qualifier preserves the complete Core-only prefix from linux_dirent64_batch_support.qualify; only the separate Views qualification is omitted because there is no Views subject. Disjoint.validate_compiler is unchanged. The exact original report still controls every compiler-source input. Two Core files and seven Disjoint files form the nine direct tool qualification files; the complete original reports and original candidates are retained byte-for-byte, without rewriting their historical paths or PASS fields.

The subject remains the pinned Disjoint HIA, 12 functions/60 blocks/262 IR statements, under unchanged payload limits128/1536/8192. ABI admits exactly five public exports and no imports; the original gate receives one object/five records/zero rel32. All5 complete export graphs must pass required=3*(body+8)+4096<=65536. No larger stack, function capacity, ignored return path, or partial-export qualification is introduced.

## Intended reviewed build boundary

After separate authorization, a fresh CLI:
python3 -I -S -B tests/linux_time64_values_v1_build_support.py --core-compiler <Q/core/native-compiler-rebuilt-2> --disjoint-compiler-dir <Q/disjoint> --output <fresh-output>

It would perform two byte-identical Disjoint subject compilations, one unchanged Core admission-gate compilation and one original admission-gate call, static linking/nm, and one complete-text objdump/stack analysis covering all five exports. Every source and direct qualification file is reread with bytes and permissions; no new bootstrap occurs. The fresh report then applies the same complete saved-artifact checks using that actual measured stack. A separate saved CLI repeats the complete stack measurement once.

Important loader distinction for root review: the copied original admission gate uses its existing gate.so loader and C.CDLL(None) only for its read-only-input transport. The time64 subject library is never loaded or called. The fresh CLI therefore needs explicit authorization for that original ordinary gate boundary; this draft has not executed it. If the task's CDLL prohibition is absolute including the gate, this command must remain unexecuted until root resolves that boundary. No alternate loader or bypass is proposed.

## Intended saved boundary

python3 -I -S -B tests/linux_time64_values_v1_build_support.py --verify-report <fresh-output/report.json> --output <fresh-independent-audit-output>

It would reread all original sources, modes, original compiler receipts, subject/gate artifacts, complete text/metadata and original process evidence, then launch exactly one read-only objdump. No compiler, admission-gate invocation or CDLL is permitted in this saved phase. All original bytes/modes remain unchanged. Audit output must be disjoint from the graph directory.

Both modes require -I -S -B and assertion-enabled Python. The explicit task-private TMPDIR must be outside frozen source/tool inputs. No execution is planned before root review. A proposed outer build budget900s/1.5GiB/nice5 preserves the prior ordinary environment; individual subject compiles retain120s, original gate30s, linking/nm60s, decoder60s. These are budgets, not observed times.

## New raw evidence observation

The original seven functions and analyzer are unchanged. An explicitly scoped subprocess.run observer records original argv, environment, stdin, return/timeout/error and raw stdout/stderr for the original helper calls. The original subject compiler command already records its own streams. For the original decoder's text=True call only, the observer captures subprocess bytes with the same argv and timeout and supplies the same universal-newline decoded strings to the unchanged parser. The original full temporary .text input is saved before cleanup. This instrumentation is new code requiring review, not inherited qualification.

An audit hook records actual process events and restricts executables to the exact qualified compiler/tool paths. Only the original gate library and its libc transport are admissible loads in a fresh build; none is admissible during saved verification. Unknown launches remain unknown on failure. Compiler/gate/decoder counts come from actual command/process records, not planned counts. Original failures and partial streams remain on disk.

The source-control and independent model suites are not rerun by this builder. Their bytes are declared inputs, but their prior results are not recounted as new tests. There is no syscall/clock hardware/physical memory/default-runtime/whole-Linux claim.
