# Workspace RAM R2: complete ordinary host PASS and original evidence

This is a distinct complete R2 execution of source `32b7b55f0fd7b96668c02fc1b6ea99e44662ed72`, after the earlier executor became unavailable. The original static objects were restored from their complete verified archive in `5aa88f2`; that restoration is not a fresh compilation.

## Actual result

The closed host command returned exit 0 in **94.95918279000034 seconds**. All **5,209 attempts and normal returns** completed: 1,068 admit and 4,141 check, across 24 categories. The journal includes 192 actual address reuses, 14,367 allocation identities and 5,129 lifetimes. Complete before/after payload (630,725,770 bytes), guards (3,727,104 bytes), actual addresses and all four journals were read back through strict EOF with zero additional subject calls. Final live roots are zero. Pure preparation separately completed in 8.70654916499916 seconds with zero subject calls.

The full source preflight preserved 22 complete original helpers, six complete original static workflow steps, all 173 native source bindings and three actual object pins. [host-report.json](host-report.json), [host-command.json](host-command.json), [prepared-report.json](prepared-report.json) and [preflight-report.json](preflight-report.json) retain the original records.

## Complete originals

The archive contains **694 payload files / 690,751,620 bytes**, including every original journal, complete source/native/prepared outputs, closed commands and preservation inputs. Original bytes and regular-file modes were fully checked. The archive is **463,740,108 bytes**, SHA-256 `4e1fcb1a9a0309d83950c3e4e8c75d127f5cb3e99a322ba73a3baf36dc55041f`, Git blob `e95f233452d6e798934ce6228cfb9c5c82485942`.

[packed/index.json](packed/index.json) inventories **148 ordered 3 MiB packs**. They reconstruct the complete original archive and all **885 original 512 KiB partitions**, checked against [the original partition index](packed/original-512k-parts-index.json). The 885 separate binary files are not duplicated in this tree. The packs are the complete bytes, not a reduced sample. [git-delivery.json](git-delivery.json) binds all delivered files.

From this directory in a checkout, concatenate `packed/pack-*.bin` in lexical order to a fresh output archive, verify the exact byte count and SHA-256 above, then inspect or extract the tar.xz into a new directory. The embedded `MANIFEST.json` gives each archived payload identity and mode. [pack-archive.py](pack-archive.py) records the actual lossless packing and original-partition verification algorithm.

[post-preservation-report.json](post-preservation-report.json) additionally binds every exposed report to its original frozen manifest entry, compares the convenience gzip manifest with the exact tar manifest, and checks qualification against this R2's original reports and closed commands. [pipeline-final.json](pipeline-final.json) contains the actual pipeline closure. The preserved scripts are historical reproduction inputs with their original local paths.

## Scope and previous attempt

R1's 135.366318-second PASS observation remains separately recorded. Its original raw journals were not recovered. R2 does not rename or reconstruct R1. This ordinary allocated-buffer qualification does not establish physical allocation, zeroing order, leases, active page-table installation, guest behavior or full Linux compatibility. Overall acceptance remains **HOLD**, `full_rewrite=false`.
