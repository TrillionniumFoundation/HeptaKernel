# Existing common-entry regressions after native iovec integration

All eight existing guest targets passed on PC and Q35 after the native readv/writev composition joined the common bundle: **48 actual guest runs**, with 16 normal histories, 26 detected wrong implementations and six refused private-memory probes. Their original case matrices are unchanged from the published base. The new iovec-specific guest lane is separate and is not counted here.

| Existing target | Guest runs | Normal | Detected control | Refused probe |
| --- | ---: | ---: | ---: | ---: |
| [unified-router](unified-router-r1/README.md) | 8 | 2 | 4 | 2 |
| [close-range](close-range-r1/README.md) | 4 | 2 | 2 | 0 |
| [legacy-open](legacy-open-r2/README.md) | 2 | 2 | 0 | 0 |
| [dupfd-query](dupfd-query-r1/README.md) | 4 | 2 | 2 | 0 |
| [unified-replace](unified-replace-r1/README.md) | 10 | 2 | 6 | 2 |
| [dense-seek](dense-seek-r1/README.md) | 4 | 2 | 2 | 0 |
| [status-flags](status-flags-r1/README.md) | 10 | 2 | 6 | 2 |
| [write-user](write-user-r1/README.md) | 6 | 2 | 4 | 0 |

Every target was invoked through its Make rule with explicit locked Core, kernel, capture, views, subviews and disjoint compiler locations and absolute QEMU launcher/binary paths. The ordinary common bundle has 18 objects, 37 ABI records and 21 external relocations. Adding its unchanged packet/staging objects gives 20 objects, 40 records and the same 21 relocations. The write-user lane additionally retains its existing direct-user helper, giving 21 objects, 42 records and 22 relocations. Each retained control keeps its original behavior and is admitted by the separately qualified 24-object gate.

## Complete raw evidence

The eight raw archives preserve 16287 original files (624070643 bytes before compression). Their combined archive size is 19656020 bytes. Every member was read back and rehashed. Each group retains the exact invocation, complete logs, native objects, boot images, raw captures, private-state observations, source derivations, compiler identities, full original report and a member-by-member SHA-256 index.

The earlier two legacy-open runs remain archived separately. The final matrix uses only its r2 run, after the driver began freezing its own Make recipe in both parent and worker. The two runs have identical complete production-object bytes; only the driver hash and newly added Make input differ. There are 50 actual guest runs including that retained history, with 48 in the final matrix.

## Source consistency

source-binding.json compares all 260 unique frozen inputs across the eight groups, rereads them from the isolated checkout and binds them to the published source tree at 0e7bd9a153de7d9d2f10dd568096b1ad4ef4f862. The explicit integration/driver files and unchanged base files are checked separately. No shared input changes between groups. The separate existing-host test driver is not in these guest dependencies; its object-count correction therefore does not invalidate the first group.

The scope is the affected existing common-entry guest paths, including their actual execution and established failure controls. It does not qualify arbitrary user address spaces, concurrent ownership, a different faultable-copy compiler profile or the whole candidate. Full Linux acceptance remains **HOLD**.
