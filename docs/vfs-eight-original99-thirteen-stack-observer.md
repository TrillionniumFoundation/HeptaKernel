# Eight replacements with the original 99-object linker and thirteen-root stack analysis

This is a source-only observer. It consumes complete original compiler reports and bytes, performs one future static link and one future readonly disassembly with the pinned original tools, and applies the unchanged original Analyzer to all thirteen requested roots. No new result or complete-workflow budget pass is claimed here.

## Invocation and input plan

Run the frozen source as UID/GID 1000 with `/usr/bin/python3 -I -S -B <driver> --plan <plan>`. The parent supplies HEPTAKERNEL_DRIVER_BYTES, HEPTAKERNEL_DRIVER_SHA256, HEPTAKERNEL_DRIVER_GIT_BLOB and the corresponding three HEPTAKERNEL_PLAN variables. The complete source and complete runtime plan must match these six values before a tool starts.

The template schema is `heptakernel.original99-eight-replacement-thirteen-plan.v1`. Its six top-level fields are schema, source_checkpoint, files, budget_roots, output and library_directory. The checkpoint placeholder is null until the parent binds the actual immutable publishing commit. Each file row contains only path, mode, bytes, sha256 and git_blob. All 174 paths and their mode 0600 are fixed. There are 158 known identity rows and exactly sixteen future rows: views3_report and the candidate/stdout1/stderr1/stdout2/stderr2 rows for original15, original19 and original21. The parent may fill only these sixteen identity triples and source_checkpoint; it must preserve all other fields and bytes. Distinct stream files remain distinct physical files even when their contents are empty or equal.

The repaired source identities are f303efcc03894bd48ee6207d51e2c3af37f1acfb for original15, e614c437791bdf994099308a4d5610e255460174 for original19 and dcd41badf439f24d0174a825032960c18f24b495 for original21. The new views3 observer is 9b5edda29c87b30b7830cce6f7c01bcc10eec29e. Their static existence does not qualify a compilation.

The six disjoint physical roots are task, checkout, parent, views3, saved and preparation. The output is the fresh task/artifacts/stack13 directory. Every file in every root, the runtime plan, the actual Python executable, all setup files, input archives, sources, object and stream copies, and output files participate in the 128 MiB physical budget. The known role byte sum is only an input-plan subtotal. Runtime accounting uses fresh lstat sizes before every persistent write; phase checkpoints perform full stable byte reads. No prior output directory is modified if admission fails.

## Original evidence and replacement admission

The fixed cb143 views4 report remains FAIL. Only its original04 pair is admitted: both commands must be complete, started, exit zero, within the original 120-second bound, with the same pinned source and byte-identical complete object/stdout and empty stderr. Its original15 failure remains recorded.

The fixed 11155 profiles4 report supplies original18, original20, original22 and original26. All eight complete original calls, source and compiler identities, canonical object metadata, and full streams are checked. These five already compiled objects are not recompiled.

A new views3 report must qualify exactly six commands in the original15/19/21 pair order, with the repaired source identities and original views compiler. The old 42c02 refusal and any unknown remote attempt cannot satisfy this gate. Whole-report status, zero native/Analyzer/guest entries, all original toolchain readback claims and exact observer identity are required. Each candidate and its four original stream paths must be physically distinct.

All 99 parent objects are fully read and compared with the fixed c21a report using the original byte readers. Exactly 91 are retained and eight replaced. Each replacement must preserve its complete public metadata section, import/export declarations, export ownership and imported CALL multiplicities. The resulting public graph must retain 111 exports, 96 typed import records and 136 external E8 rel32 relocations. No changed physical call order is mislabeled as unchanged.

## Frozen algorithms and original tool execution

The source relation contains fifteen full assembly fragments. Eight whole function definitions are byte-for-byte copies: elf; metadata; object_record; signature; parse_elf; actual_relocations; load_original_model; analyze_roots. The original four Analyzer pins, thirteen ROOTS, four metadata PROFILE entries and terminal signatures are also copied whole. The three complete original source files and remaining model/policy sources are preserved as exact support aliases.

The original linker, objdump, loader and nine dependency files are fully pinned. Only three private executable copies are made; inert input tools and libraries are not changed. The loader is called with --inhibit-cache, --glibc-hwcaps-mask '' and the exact private library directory. Two original --list calls must show precisely the complete transitive dependency paths and bytes before the single linker and objdump calls. An unrecognized loader display or non-private dependency fails closed; this source package has not observed a new loader result.

The original static-link flags remain -shared --no-undefined -Bsymbolic -z noexecstack -e 0, followed by the same 99-role object order. The linked image is ET_DYN with entry zero. Both symbol tables, all public definitions, every object's complete text, every declared E8 rel32 operand and all four concatenated metadata sections are checked. Runtime relocations, weak or undefined symbols and executable sections other than the complete .text are rejected. The image is never entered.

The original objdump output is preserved in full. Every address, instruction byte span and final byte of .text must be covered exactly. The decoded Instruction mapping passed to the original Analyzer is unchanged. Derived JSONL records use the same serializer, but are streamed into one deterministic gzip member with mtime zero, without an uncompressed disk copy. Immediate full gzip readback verifies EOF, CRC, size, SHA256 and Git blob identity of the original uncompressed JSONL, and records the compressed identity separately.

## Boundaries, failures and output

The four tool commands are bounded to 60 seconds each under a 600-second observer deadline and a 2 GiB address-space limit. Each persistent file is limited to 64 MiB. Direct linker output reserves its maximum while the process is active. Complete starts, argv/environment, results and available binary streams are retained. Every failure kills the owned process group even if the leader already exited; the original ten-second cleanup bounds leader reaping, process-group disappearance and complete pipe EOF handling. Success requires the group to be absent and both parent pipe handles to be closed. If closure cannot be confirmed, original partial files are retained and final output identities are withheld. The full current byte budget and direct-output reserve are checked again immediately before Popen, after the start record and empty streams exist. No automatic retry is permitted.

The unchanged analyze_roots computes all thirteen roots with the original 262144 internal bound and original 3 * incoming + 4096 <= 65536 component criterion. Its two historical description literals, 130 and all_96_objects_byte_bound, are retained in a separate legacy field while the outer receipt states the independently measured 136/99 interface. No Analyzer rule is changed. A failed capacity check still saves the complete analysis report and all earlier outputs.

There are 24 success output paths. Full input identities and modes are re-read after observation. The final parent receipt and later exporter archives need their own measured budget accounting; the source does not assume their sizes or promote a partial physical subtotal to a whole-workflow PASS. The ROOT controller may subsequently rename external roots into the final artifact without making duplicate input copies.

This remains component stack evidence. It does not qualify external assembly caller debt, IRQ/fault nesting, live locks or CPUs, MM authority, guest execution, or complete Linux runtime safety. Those results remain absent.

## Preserved source correction history

The original b44 candidate and intermediate e933 remain immutable historical sources. The final candidate changes only the complete run_command definition: owned-process-group closure and a budget recheck immediately before launch. The other 42 top-level definitions, including all eight original analysis functions, remain byte-for-byte unchanged. The independent process-group finding is retained with the complete forward and inverse source relation. The source timing gap is not evidence of an actual cap overrun, and no new tool run is claimed.
