# Original successful boot101 CI artifact custody

This packet preserves the official artifact from original run 50274393089, job 155064525688, head 4939a0371fe7395458fe2385d8fee8f73277adbd. The official run API reports completed/success. Its artifact 17220293209 is exactly 21,209,048 bytes with SHA256 eb148e7070c2ea72a5f6677d292b317009cdee875e9ae4ec1866968e10d48b89. The artifact was requested once through the official GitHub download tool, then read as ordinary data; no target was rerun.

## Complete recovery

All 197 ZIP file members (43,044,327 uncompressed bytes) passed complete CRC, path, mode and byte-identity checks. All ten nested original gzip/USTAR archives were decoded and every member was compared against its original ZIP counterpart. Exactly the 175 original run files were materialized with their original modes at /workspace/scratch/8180d1087e74/boot101-original-zip-custody-03/saved/run. The original executable files were read only.

The complete ZIP is recoverable from original-artifact.zip.parts/manifest.json and all 27 ordered part-XX.b64 files. Each part is canonical Base64 with exactly one final newline; both its encoded and decoded identities and original offset are fixed. Decode each separately, concatenate the raw pieces in order, and verify the complete ZIP identity. Every part was created in Git and fully read back. The entire ZIP content identity is a95ec807ad506a93be47e82972a137fd55cb7580, but no raw whole-ZIP Git blob is claimed: the whole Base64 create request exceeded the connector request-size limit. Bounded parts preserve precisely the same bytes without another download.

## Original results

The original run/report.json is preserved without reserialization, as are observations/object-admission.json, whole-link-binding.json and runtime-bindings.json. The original report status is BOOT101_ASSEMBLY_LINK_AND_WHOLE_BYTES_PREPARED. The full ZIP also retains all original commands, streams, inputs, products, environment and packaging receipts. The local saved image identities are guest.elf 30413b97d09f5d18ca7a86bc55f5f3b8bbbd3ace and guest32.elf 750b24c8416ca2116d97efe2a7638fe3a70af9a4. These actual bytes happen to match the earlier failed attempt's image bytes; this packet binds them to the new successful original report and does not rewrite prior failures.

The source methods, execution receipts, complete original API run text, structured artifact-list response and file reference are included. Ephemeral signed download URLs are intentionally omitted. No compiler, linker, objdump, Analyzer, native entry, boot or guest was invoked by custody work. The independent saved-data semantic review and future external-caller/guest qualification are separate; source and artifact success do not establish those unexecuted results. Both prior failed CI attempts remain unchanged.
