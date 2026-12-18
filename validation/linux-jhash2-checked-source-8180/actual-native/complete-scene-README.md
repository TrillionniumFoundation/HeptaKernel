# Checked Linux jhash2 — actual native and complete saved bytes

The unique ROOT native campaign passed: one GCC build and one native invocation, both exit 0 with empty stderr. Its full 126,680-byte stdout equals the frozen expected stream before final-summary parsing. It observed 37,680 HIA returns, including 37,632 calls with actual backed views and 48 separately labeled no-backing FFI probes; the fingerprint is `421df80eeb91700c`. No compiler, GCC, native, or guest process was rerun for this packet.

The fixture covered 2,520 vectors, 15,120 ordinary returns, 22,176 short-view returns, 336 huge-length backed short-view returns, 24 zero-length FFI returns and 24 short-view FFI returns. It made 2,528 complete Linux-reference calls and 2,520 independent bit-oracle checks. Eight negative controls passed. Source-preservation comparisons covered 308,281,344 bytes. Every HIA result was compared as u64, including the status bits.

## Complete saved image check

The unchanged pure-data reader `98925a97737ca1b04286aa2765f2c80c0ca2baa3` compared the complete 7,073-byte HIA text and 352-byte metadata section with the saved native ELF. It checked the exact public export at object offset 6,990, size 83, zero HIA imports/relocations, and non-executable stack. The native is 29,888 bytes, SHA256 `6bd84a8f4b3014768d74c8815bfea66a5ce8752f30dec01020eb11cf966ebd3e`, Git `089e5b677e40c611e9ac0eeeddb11946d1228ee2`. This saved-byte proof does not execute the image.

## Custody and budget

The complete 23-member files-only USTAR/gzip archive contains 17 original native-scene files and 6 sealing/evidence files. Original modes are recorded, including the 0755 native and 0644 original report. Gzip CRC/ISIZE, TAR headers and checksums, every member's complete bytes/mode/three identities, and canonical Base64 inversion passed. Raw gzip and native binary were created as Git blobs; complete remote binary verification uses fully fetched canonical Base64, without claiming a successful UTF-8 binary fetch.

The original compile scene is referenced by complete READY `0f16f0f8932042da1ee7623b2334b89c9685c28a`; its archive and the 49 qualification files are not duplicated here. All 130 preflight physical input files, 42 original compile files, 13 compile-seal files, all 59 qualification-parent files, and all 49 recovered qualification files were reread with matching full identities and modes. Six host executables and two unchanged helper files were also checked. These are current recovered copies with explicit recovery provenance, not a claim that the earlier missing workspace survived.

Post-receipt physical inventory was 61,925,630 bytes; logical TAR adds 552,960 bytes. Including a 4 MiB control reserve gives 66,672,894 bytes below 128 MiB. The custody JSON records the earlier pre-receipt physical sum; the original sealer terminal in `custody-data-execution.json` records the final sum including that custody JSON. Inventory accounting is not a real-time quota or a full dynamic host dependency closure.

## Preserved history and documentation

The earlier source-only ABI/doc bytes are retained under `source-history/`. The current ABI and document change only observed evidence and qualification status; `actual-documentation-relation.json` records four ABI and three documentation contexts with full forward/reverse equality. HIA source, C fixture and Linux reference are unchanged.

A data-controller comparison accidentally re-encoded the expected stream at every byte, was terminated, and discarded its uncommitted V8 stores. A following lookup then failed before any linked check. `data-controller-history.json` records both. The corrected saved-data read and linked check passed; no subject was repeated and no original file was changed. A later publication-only ASCII spread conversion exceeded the JS call-stack limit; its exact exception and bounded-chunk correction are separately preserved in `publication-assembly-history.json`. It made no filesystem or Git mutation and invoked no subject.

This packet establishes finite native semantics and complete linked bytes for checked jhash2 on the stated x86-64 little-endian LP64 borrowed ABI. It does not qualify byte jhash, fixed-word variants, all-input empirical behavior, kernel integration, guest acceptance, or a hermetic host SDK. ROOT remains the sole ref writer.
