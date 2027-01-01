# Runtime108 qualified consumer source closure

The runtime108 hosted workflow now stages the complete qualified consumer
source set before constructing the execution clock. The existing runtime105
report, its 617 source inputs, the 82-file runtime108 overlay and all compiled
runtime objects retain their original bytes.

## Failure and exact dependency boundary

Hosted run 53147108130, job 164577738208, completed the 108-object build and
then failed while freezing its execution bindings. Its original
runtime105 consumer expected an anonymous-configuration field named
physical_binding that is absent from the preserved report. The already
qualified consumer instead checks equality of the memory, paging and physical
bindings, followed by equality of the paging configuration and anonymous
configuration.

The failed run checked out original commit
3f3b5eccbcb210ed7e6414c212cddbf54201c3e3 and overlaid the 82 new files.
The provider is outside both that overlay and the 617 frozen build inputs.
It is read by the later execution-clock and guest consumers.

Comparing the actual successful runtime108 consumer snapshots with the
617 + 82 source set gives:

| Consumer | Additional paths | Changed bytes in the existing intersection |
| --- | ---: | ---: |
| Four new production guests | 12 | 0 |
| Original 24 retained guests | 17 | 0 |

The union adds 17 files. Sixteen retain exactly the original checkout bytes.
Only tools/disk_init_user_entry_runtime_provider_v1.py changes:

| Version | Bytes | SHA256 |
| --- | ---: | --- |
| Original checkout | 6651 | af59c00ab124d35991972939a41765176fddbf3268132c4006ffe29e78c5dca3 |
| Qualified consumer | 6674 | 013ae621e9e20b685fff220f4e5f16a1e1ad7548a27cb55a9f0e0192bb6408cc |

The full source set is 716 paths. The separately staged Make fragment is
also protected by the existing overlay reader.

## Staging contract

compatibility/disk-init-getrusage-nochild-v1-consumers.json binds every
original and qualified file by byte length, permission mode and SHA256.
Before making any change, the new helper verifies the existing overlay
receipt, all 617 original sources, all installed overlay files, the complete
consumer manifest, all 17 candidate inputs and all 17 destination preimages.

Every destination must be either the exact original checkout file or its
already qualified version. An unknown preimage is refused before output
creation. A successful installation preserves both original and qualified
consumer copies. Progress snapshots, the final report and failure records
use distinct create-only paths. The helper checks the original overlay again
after installation and supports independent --verify-only readback.

The workflow preserves the new helper and manifest with its entry sources,
stages the consumers before toolchain restoration/build, and checks the
consumer receipt in its final always step. This change does not rewrite
frozen build reports or change the 108-object graph.

## Actual staging validation

The isolated validation used the exact original 6907194-byte runtime105
report, its saved 617 source files, the exact original 17 consumer texts,
and the pinned qualification container. It performed nine CLI commands:

| Operation | Actual outcome |
| --- | --- |
| Existing 82-file overlay installation | Success |
| Complete 17-consumer installation | Success; one changed file |
| Independent saved verification | Success |
| Modified installed provider | Refused |
| Modified candidate provider | Refused before output creation |
| Unknown destination preimage | Refused before output creation |
| Modified original source | Refused before output creation |
| Modified base overlay file | Refused before output creation |
| Already qualified installation into a fresh receipt directory | Success; zero changed files |

The source report and protected source set remain unchanged. This validation
performed no HIA compiler invocation, native subject call or guest execution.

Two earlier attempts remain in the evidence archive. The first fixture
incorrectly expected mode fields in the historical report; the corrected
fixture checks actual saved-file modes. The second exposed create-only JSON
writer reuse; separate immutable progress, final and failure paths resolve
it. Neither failed attempt is counted as a successful staging campaign.

## Published evidence and qualification scope

validation/runtime108-consumer-staging-v1-20270101 contains the complete
three-attempt fixture archive, member index, exact commands, stdout/stderr,
independent root readback and the original failed hosted log.

The archive contains 3437 regular files and 87079050 uncompressed bytes.
Its 6985740-byte compressed form has SHA256
1dd8f9b5cfca71a1286cd1156bedb0b82516139e475afa28c006632d93a0a26a.
Every file's bytes, mode and SHA256 were read back on both the execution host
and the publication host. The corrected workflow passed YAML parsing,
ordering checks and bash syntax checks for all ten run steps.

The previously qualified local 24 retained + 4 new + 3 control guest matrix
is unchanged. The corrected hosted workflow must earn its own subsequent
build and guest results. This source-staging validation does not supply
that execution credit. Default runtime adoption is separate work, and
full Linux acceptance remains HOLD.
