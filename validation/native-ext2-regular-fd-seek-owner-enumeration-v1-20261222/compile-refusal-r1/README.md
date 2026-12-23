# First B7 typed regular-file seek graph refusal

This capsule preserves the first fresh ordinary six-object build attempt. The authoritative desktop job `1a2a0a15bb3-d253-e444` exited 1 without cancellation, timeout, or truncated streams. The original report remains FAIL.

Exactly three HIA compiler processes started. `enumeration.compile-0` and `enumeration.compile-1` returned 0 and produced identical 50,640-byte objects. `owner.compile-0` then returned 2, with empty stdout and stderr. Its input is the frozen 243,447-byte typed regular seek HIA, SHA256 `5e303118e204cc4c3dcc07c3c1ce3a031eb960d2a8d2c4d7e58d9eb5d54f0873`, Git `e40342b2c6b53370c38e89e48b943ec933fe09d2`. The saved owner input and current source are byte-identical.

The original qualified Disjoint compiler is 853,923 bytes, SHA256 `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07`. Every HIA subprocess used the original empty-PATH invocation. No compiler, source, or lock was changed in response to the refusal.

The build did not reach the prelink gate, native subject link, or any stack measurement. Actual native gate calls, subject calls, privileged operations, physical accesses, and guests are all zero. This evidence records a compiler refusal; it does not establish a stack failure or the reason for the compiler's exit code.

## Preparation and provenance

The new private root copied all 345 frozen source files and all 43 qualified tool files with complete byte and mode equality, then added only its 34,956-byte builder. The builder Git is `f8eea64617457ca34065480d6e02509dd4da5bb3`; it is derived from published B6 builder `8a906138455260884fb06e653f9a5177eef60a77`. The complete module inverse succeeds. Only source_binding and source_paths change; the other 17 functions, including all seven complete original verifier functions, remain byte-identical.

The source/qualifier preflight job `1a2a09fc138-d253-e41c` passed before compilation: 336 declared inputs equal 336 actual source reads, 167 modules, and 43 qualified tools. Its audit rejects executable workloads and source/tool writes. This source-only result is retained separately from the subsequent compile refusal.

The seven new subject source files were published at `4a8eb24b09804864754bce3a85bad6116eb82e37`. Their previous source/model controls do not substitute for a successful HIA compilation. The original 65,536-byte stack policy remains unchanged and untested by this stopped build.

## Complete preserved records

The capsule includes the complete failed graph directory, all 346 physical source files, all 43 qualified tools, source preparation and preflight reports, the independent read-only refusal observation, and original durable command/status/stream records for preparation, preflight, first build, and inspections. Original successful and refused compiler streams are retained verbatim.

The five recorded jobs are the initial read-only source inventory `1a2a09c995f-d253-e3ba`, private source preparation `1a2a09e915c-d253-e3f7`, preflight `1a2a09fc138-d253-e41c`, actual failed graph `1a2a0a15bb3-d253-e444`, and read-only refusal observation `1a2a0a33934-d253-e47c`. Only the graph job failed; its original exit and stderr are preserved, not rewritten.

Packaging executes no HIA compiler, gate, subject, or guest. Every regular archive member is read back in full and compared by bytes, SHA256, Git identity, and mode. All original source, tool, report, and stream files are then reread unchanged. Archive-integrity PASS does not change the graph's FAIL result.

No retry, default runtime adoption, or full Linux acceptance is claimed. Source-level diagnosis and any later corrected build must use a separate cohort.
