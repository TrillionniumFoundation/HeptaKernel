# Local executable-image plan qualification

The ordinary private materialization component passed complete local
qualification at candidate **1180d2538e5c0d992ab38027c7f4335956a01803**,
content tree **0aea376e078dd98c87a34a1795c0362eb5180cbf**.

This is local executor evidence, with no GitHub Actions success claim.
The worktree's HEAD remained main base
cc58073ab279f8ad483cfa2938867a76d5f2f04d; its complete staged content was
checked against the candidate tree. All seven new files were read back
byte-for-byte from GitHub. The exact workflow receipt assertions also
passed locally, adding no owner or guest calls.
The [local provenance receipt](../compatibility/evidence/disk-init-exec-image-plan-local-1180d253/local-receipt-report.json)
explicitly records github_actions_execution=false.

## Exact inputs and original graph

| Input | SHA-256 |
| --- | --- |
| Production HIA | 63f9fd67b2334ecf8a3916c9037d494e496791809c91e0331e5663fa020fb59b |
| ABI | 48bfd330b1e60758fa9ce8568dc597c9a525b3e06b5d8c5749dfd286641d911c |
| Corrected host harness | 49d594107657c476fe9d923ba7c40f9f5ba2da5f1dc95fe12a7e1bd595541e84 |
| Core compiler | 87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54 |
| Borrowed-view compiler | 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 |
| Disjoint-view compiler | f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07 |

The [native report](../compatibility/evidence/disk-init-exec-image-plan-local-1180d253/native-report.json)
is COMPILED. The unchanged native gate admitted **7 objects, 16 ABI
records, 10 relocations, capacity 24**. The new caller has 15,428 native
text bytes; both exports bind to the same whole caller. Six whole original
provider objects, all ten relocations and the exact 5,344-byte concatenated
ordinary metadata sections remain bound.

Each applicable native object was compiled twice with empty PATH. This
task consumed existing, strictly validated released compiler outputs; it
does not claim newly executed bootstrap generations. The dedicated
workflow reproduces all five original compiler qualifications separately.
No privileged provider object is loaded by this campaign.

## Fixed stack policy

| Export | Transitive bound | With caller return slot | Required bytes |
| --- | ---: | ---: | ---: |
| Prepare | 13,880 | 13,888 | 45,760 |
| Validate, including complete recomputation | 15,176 | 15,184 | 49,648 |

Both preserve the 65,536-byte reservation and 3x+4096 policy. These are
standalone ordinary bounds, not runtime callback, fault, IRQ or
architectural entry/return qualification.

## Actual normal-return campaign

The [host report](../compatibility/evidence/disk-init-exec-image-plan-local-1180d253/host-report.json)
records **PASS: 3,336 attempted and normally returned owner entries**.

| Attribution | Calls |
| --- | ---: |
| Original seven-object campaign | 3,253 |
| Original graph witnesses | 32 |
| Separately compiled caller controls | 32 |
| Separately compiled provider fixtures | 19 |
| Total | 3,336 |

There were 847 prepare entries and 2,489 validate entries. The original
graph accounts for 3,285 calls. All caller controls returned normally with
oracle-visible differences; all provider fixtures matched their complete
specified effects. Each of the 51 variants passed the original
7/16/10/capacity-24 gate. No native machine-code patch was executed.

The bound original graph and model admit 2,101 FD-plan paths, 2,042 metadata
paths, 1,908 layout paths and 1,891 page-owner paths. These are **admitted
path counts**, not independently instrumented provider entry counts.

The complete replay checked 3,336 guarded-root records and corresponding
attempt/return pairs:

- 285,119,812 terminal payload bytes; complete before-and-after payload
  bytes total 570,239,624.
- 1,172,608 guard bytes.
- 1,080 root reuses whose addresses and bytes came directly from earlier
  normal returns, without a host reset.
- 34 original-graph shape refusals, with every declared extent backed by
  a complete valid owned allocation.

The replay added zero native calls. It covered the original request,
canonical state, both full candidate extents, staged FD/OFD graph and
release packet, metadata, stack request, scratch, all five private pages,
page work, headers, allocation tails and every guard.

## Deterministic short-copy witness

Checkpoint e851a5467ac2ce4c7566f3e9abb1b238442b63a1 first passed a complete
3,336-call local campaign. Independent review then found a conditional
test weakness: if the candidate's random final byte were zero, copying
4,095 bytes could match a correct 4,096-byte copy after the output clear.

Commit 9ea6495267a5d4cfe3950f394ee10ceac720a939 fixes that legal witness
byte to 0x5a. Production HIA, providers, ABI, capacities and counts are
unchanged. The entire campaign was rerun with a fresh seed. All current
counts and PASS statements above refer to that corrected run.
The [prior e851 report](../compatibility/evidence/disk-init-exec-image-plan-local-1180d253/prior-e851-host-report.json)
is retained separately and excluded from current qualification credit.

## Complete retained artifacts

The canonical archive stores every original file verbatim, including the
compressed call trace:

| Property | Value |
| --- | --- |
| File | 1180d253-verbatim-local-qualification.tar.gz |
| Compressed bytes | 324,257,805 |
| SHA-256 | 167adad942821122ecfaaf95b40636324a7f07fa654188f01555826c0c27de0b |
| Archive members, including manifest | 1,409 |
| Original files | 1,408 |
| Original file bytes | 385,959,194 |

Every member was read back against its original SHA-256, all original
inputs were reread unchanged, and the durable copy was checked against
the complete archive hash.
The [verbatim manifest](../compatibility/evidence/disk-init-exec-image-plan-local-1180d253/verbatim-archive-manifest.json)
retains every identity and the durable path.

A second compact archive is also retained:
1180d253-complete-local-qualification.tar.xz, 29,615,652 bytes, SHA-256
eaa5806c555ae225f486ba942617c66d0ebb1b74eef72eae177837c6eb0e4e3e.
It stores the trace as decoded JSONL and verifies that record-by-record
gzip reencoding reproduces the original 311,796,859-byte gzip file exactly.
Its [separate manifest](../compatibility/evidence/disk-init-exec-image-plan-local-1180d253/compact-archive-manifest.json)
states that representation explicitly. The canonical archive does not
require reconstruction.

| Original artifact | SHA-256 |
| --- | --- |
| Complete compressed trace | 4ef4cfdd7d5d38f1c1687a7276e32a8c63bb26ec7b3697c474a3de8ddd055c9c |
| Host report | ef755a79327301783edd8f60dc2721639ac7f72948d59de8df3ef5994219cf9a |
| Native report | 91cc2136ae4e52249d7690f0a62b7e17f889887327da50b32d1d092d1aefdccc |

## Remaining boundary

The admitted input is a fixed 4,096-byte file under the existing default
layout; the four data pages are BSS. READY means a completed private plan.
No live mutable root is part of this interface.

This evidence adds no guest entries, privileged host entries, deliberate
faults, invalid-pointer/protected-memory probes or live replacements. It
does not observe intermediate READY writes or atomic publication. Default
syscall 59 still needs pathname/user capture, argv/envp and stack
materialization, physical-frame ownership, mapping publication, NONBLOCK
lifecycle handling, exclusive current-state validation and the actual
architectural return to the new program. Those responsibilities remain
separately pending.
