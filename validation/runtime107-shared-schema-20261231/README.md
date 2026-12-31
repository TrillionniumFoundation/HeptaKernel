# Runtime107 shared configuration schema correction

This source change fixes one invalid field lookup before the original runtime107 qualification workflow runs. It does not qualify runtime107.

## The observed shared schema

The original failed runtime105 run 52919358826 produced a complete BUILT report with 105 native objects, runtime_qualified=false and zero guest executions. The unchanged report SHA256 is f6d4c6372b35f02d4bc690b960a52bcd4a026061a951c0ba5fb5d352a9060b47. Its already committed fixture is tests/fixtures/runtime105-provider-preflight-v1.tar.xz, SHA256 0707d5d4e05e801aff1b55ba95ea46b50cfb39d572e77f38aabe467f91086a4b.

The anonymous configuration proof contains 39 fields including physical_views, and does not contain physical_binding. Runtime107's cold binding reuses the exact pinned paging configuration constructor. The constructor, cold wrapper, runtime107 builder and provider forward the same nested configuration relation. The physical binding belongs to the memory/paging wrappers.

The provider change preserves equality of memory, paging and top-level physical bindings, and separately requires equality between the paging configuration proof and the direct anonymous configuration proof. The old provider is retained verbatim as tests/fixtures/runtime107-provider-before-schema-fix.py.txt. The inverse check confirms this is the only provider source change.

## New actual execution on AI395

The earlier cloud scratch receipts were lost during executor replacement and are not claimed as recovered. The authoritative execution preserved here was newly run on AI395 using its Python 3.14.4 interpreter; its identity is recorded in execution-v1/execution.json.

The actual isolated command python3 -I -S -B tests/test_disk_init_uname_runtime107_shared_schema_v1.py exited 0 with 11 checks. Those checks bind the 39 actual105 fields to the shared constructor, verify exact source forwarding/pins, reproduce the old assertion's KeyError on original data, accept the corrected relationships, and reject six relationship mutations. Only exact comparison ASTs are evaluated. Running the same test against the unchanged historical provider exited 1 because the corrected assertion pair is absent.

The report is still labeled runtime105, remains byte-for-byte bound to the original report hash, and is not used as a synthetic runtime107 BUILT report. This test does not invoke the full runtime107 provider, recursive image verifiers, compilers, subject native code, or guests. It does not reverify any image or stack. Full Linux acceptance remains HOLD.

## Existing CI integration

The existing runtime107 boundary workflow and the existing full runtime107 workflow now run this shared-schema test in their original boundary test loops. The boundary push filter also covers both fixture inputs. Two YAML documents and their 17 actual Bash blocks were parsed successfully; original stdout, stderr, argv and exit codes are retained. Exact inverse comparisons limit the workflow edits to those three requested spans.

The original successful runtime105 checkpoint selector, original runtime107 graph/object counts, two ELF images, all four stack proofs, and 30-case qualification campaign remain unchanged. The full runtime107 workflow is not executed by this local metadata check. The exact candidate source is still frozen before provider import by its existing archiver.

## Complete small evidence capsule

evidence.tar.xz contains the complete shared fixture, exact provider before/after, test, shared constructor sources, original and changed workflows, new execution streams, workflow syntax streams, original durable host job requests/exits, provenance, and this capsule's packer plus unchanged strict archive reader.

The archive has 117 indexed members and 647437 payload bytes. Every member's bytes, size and mode and the complete single XZ stream/tar ending were read back by the unchanged strict reader. Archive size: 372652 bytes. Archive SHA256: 1c9338769d8137c90e2ff6c064aa4adfb4290a07e8abfc76acf9d10fbd6c255a. The separate index identifies every file. This capsule is a shared-schema source/metadata receipt; it is not a runtime107 successful checkpoint.
