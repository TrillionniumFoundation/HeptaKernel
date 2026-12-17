# Saved union CI50000915540: original export-limit failure

The official run50000915540 at source `e5387ba877754e7ac9e9bee2425f6b5690c82e73`, job154126731537, completed with conclusion **failure**. The original API records and complete28,806-byte job log are retained unchanged. The review step failed; the subsequent source-clean check and artifact upload succeeded.

The original log includes a child stdout summary labelled `SHARDED_UNION_DATA_REVIEW_PASS`, with1,190 original cases,2,380 original source entries and a168,303-byte review identity `823ce1a64aadb39bd65e3862da7be05b7db6ade0`. That summary is preserved as an observation of what the child printed. This delivery has not recovered the full child report or the complete inner archive, so the summary does not substitute for their required byte custody.

The parent subsequently emitted its original export-failure record. Its error is: `whole log export would exceed fixed bound; complete artifact retained`. It reports one saved-reviewer process start and zero source-model, compiler, linker and native entries. The fixed24MiB encoded log-export guard rejected the complete planned transport before any file/part markers were emitted. No limit was raised and no workflow or reviewer was retried.

The official artifact17093873143 was uploaded with size38,189,989 bytes and API digest `7a5c8228a5b5dee2baed6e0e81942aa3ce99b5646c360ec90154141b81acd9f6`. The read-only download tool returned a file reference, recorded separately without its signed URL. This is an observed download-reference result, not an independent read or hash of the ZIP contents. Root is handling access to those unchanged original bytes.

The original failure cannot be relabelled as a complete successful CI. A future data-only recovery may establish custody of the actual saved child report and archive while retaining this failed parent result. This package contains only original log/API evidence and explicitly scoped observations; it executes no HIA, model, reviewer, compiler, linker, provider or guest, and changes no refs.
