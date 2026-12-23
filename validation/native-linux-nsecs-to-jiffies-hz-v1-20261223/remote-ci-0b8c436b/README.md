# nsecs_to_jiffies_hz — original hosted CI evidence

This directory preserves fixed commit **0b8c436bd1ba16cdee4b0f5f298287e4c9a5c099**, [workflow run 51411525722](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/51411525722), job **158856650238**, and artifact **17695403336**. The latest complete official jobs response records all 19 jobs completed successfully.

## Original ZIP and complete saved-data readback

The original artifact is **12,936,234 bytes**, SHA256 **8c03657133e6eb446a72c9f3565113547de0fc817f9a0a2c0cbaf11699deb6f1**, computed original Git identity **cbb0d8e2d6b3691e1ccc1542e176e461312af085**. All **368 members / 346,816,495 uncompressed bytes** were read to completion with ZIP CRC checks and complete SHA256/Git identities. The largest member is **71,896,632 bytes**.

The explicit data-read limits were **512 members, 72 MiB/member, 384 MiB total payload and 1 MiB streaming chunks**. These limits govern saved artifact reading only. No compiler, admission, loader or stack limit changed. Original ZIP and index bytes/modes/stable metadata were equal before and after reading. ZIP member mode attributes are preserved as received; they are not an independent attestation of the original hosted filesystem.

The unique public reader job was **1a2a45a2a15-d253-152ac**, authoritative exit **0**, complete stdout **364 bytes**, stderr **0 bytes**. The public process record includes the exact request, start, terminal and full streams. The reader is a 22-edit complete forward/inverse derivative of the previously published clockevent reader, with its entire identity function unchanged. A preliminary in-memory construction rejected an ambiguous two-occurrence replacement; it started no remote request and changed no files. The final delta explicitly binds both occurrences.

Seven original stage reports are retained byte for byte with their ZIP permission bits. Full-width JSON/JSONL integer text remains in the original ZIP unchanged. No archived code, source test, model, compiler, decoder, gate, library, native function or guest was executed during this audit.

## Lossless publication in two ordered parts

The complete ZIP create request received HTTP 400 because its 17,248,312-character base64 body exceeded the connector's 16 MiB request limit. That original failure is retained in [original-artifact-parts.json](original-artifact-parts.json). The complete ZIP Git identity above is **computed**, not a successful whole-file create receipt. Both raw byte parts below have actual successful Git create receipts.

| Order | File | Bytes | SHA256 | Actual Git blob |
|---|---|---:|---|---|
| 1 | original-artifact.zip.part-001 | 8,388,480 | 4242c66637c8770eae025dcf4436e434044ae35cbff0eb150e249a1fa1166824 | df199bec36997351546757daafc575bea42d696c |
| 2 | original-artifact.zip.part-002 | 4,547,754 | 2a21f0acee537390d9009d29b38b18cbc348b1792e5fca119f7d163a79d360e1 | 26fc9839ce56b4d40f349b40de6614ab908ac811 |

Concatenate these unchanged parts and verify the official ZIP SHA256. These commands only reconstruct and hash data; they do not execute archived payloads.

```sh
cat original-artifact.zip.part-001 original-artifact.zip.part-002 > original-artifact.zip
printf '%s  %s\n' '8c03657133e6eb446a72c9f3565113547de0fc817f9a0a2c0cbaf11699deb6f1' 'original-artifact.zip' | sha256sum -c -
```

All 198 version-bound transfer pages and the exact two-part concatenation were verified against the complete original ZIP. One read-only page request returned a connector internal error; its original response is retained and that same page was read successfully under the same file version. The original source, model and native jobs were not restarted.

## Original recorded results

| Stage | Actual recorded outcome |
|---|---|
| Source entry | 21 tests, 27 declared/actual reads, 14,828 vectors; PASS |
| Shared source controls | 154 controls / 240 explicit inputs; PASS, no machine execution |
| Ordinary build | 2 subject compiles, 1 original admission gate call; 1 object, 2 ABI records, 0 relocations, 2 exports |
| Build loading boundary | 0 subject load attempts, loads or calls |
| Native campaign | 14,828 cases across offsets 0–7, **118,624 actual completed calls**, one sealed library load |
| Calls per export | nsecs_to_jiffies64: 108,416; nsecs_to_jiffies: 10,208 |
| Complete observations | 118,624 observations and 237,248 journal rows; **8,960,048** root/guard bytes compared |
| Original saved replay | **118,624** rechecked calls; 0 new compilers/decoders/loads/calls |
| Standalone stack | Required **14,416 / 16,432 bytes**; original **65,536-byte** budget unchanged |

All **99 build source rows** match the complete corresponding ZIP snapshot bytes and fixed-commit Git contents. Reported modes match ZIP attributes. All **28 build artifact rows** and both host output rows match fully read members. Native report → build report and saved report → native report identity bindings match.

The original static-link report retains the exact GNU ld argv including **--hash-style=gnu**, actual ld.bfd/nm identities, sealed admitted-object binding, complete linked text equality and empty undefined-symbol list. Original compiler/gate/decoder streams, binaries, and observations remain in the ZIP. This audit does not repeat their execution or claim an independent new stack analysis.

## Scope and raw retention

The native report retains **full_linux_acceptance=HOLD**, **default_runtime_integrated=false**, **syscall_complete=false**, and **guest_executions=0**. This evidence does not complete a hardware clock, syscall or default runtime.

The full 65,395-byte original job log, complete GitHub MCP API responses, latest 19-job response, and fixed workflow bytes are included. The initial download retained three 17-byte tool text acknowledgements. Those working files and the original download receipt remain unchanged; the complete structured MCP objects are separately preserved as the public API records. Their names distinguish the complete responses from the acknowledgement-only files.

Private signed download URLs, network-transfer request, private connector response and private transfer job are excluded. No main reference, repository source, workflow, original report or previous qualification was modified.
