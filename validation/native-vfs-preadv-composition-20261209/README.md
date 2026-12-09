# Native positional vectored I/O qualification — 2026-12-09

**PASS** for the exact native HIA standalone composition of x86-64 syscall295
`preadv` and296 `pwritev`, within the stable user-page, exclusive8-FD/8-OFD,
two-dense-inode profile. Full Linux acceptance is **HOLD**. This evidence
grants **zero guest executions** and no common-router integration credit.

## Exact outcome

| Qualification | Result |
| --- | --- |
| Full native/model request224, arena33272, state9024 comparisons | 711 PASS |
| Directed cases | 174 PASS |
| Deterministic randomized cases | 350 PASS |
| Execution-pin and precedence cases | 72 PASS |
| Malformed root/graph cases | 103 PASS |
| Reused dirty arena with live shared graph | 12 PASS |
| Actual protected child-process probes | 17 PASS |
| Actual host Linux raw syscall comparisons | 134 PASS |
| Independently compiled wrong implementations | 9 detected |
| Independently compiled receipt/plan damage variants | 9 observed |
| Defined receipt damage with user and canonical pages read-only | 17 refusals before publication |
| Undefined write reply-tail perturbation | Allowed; only2 scratch bytes differ, all visible state matches model |
| Actual receipt damage plus omitted final owner validation | Illicit user publication detected |
| Frozen transitive source inputs | All66 reread unchanged |

The actual Linux reference ran kernel6.18.64 on native x86-64. Its subject
operations use an explicit `syscall` instruction, R10 as the full64-bit
position and varied R8 values. Every comparison observes both the primary
and duplicated FD cursor, complete file contents and all4096 user bytes.
The retained fixed7.3.4 Linux source is a separate source-order/ABI reference;
it is not a claim to have executed that pinned kernel.

The pure Python object/vector/positional model independently checks visible
semantics. The full scratch oracle uses independently compiled original Core
providers with Python orchestration: it checks the HIA adapter's span layout
and control flow while reusing provider algorithms. The report keeps that
independence boundary explicit.

## Preserved original evidence

`raw-campaign-originals.tar.xz` contains **4050** files totaling
**148015601** uncompressed bytes:

- `campaign/`: the complete successful r2 build and qualification, all frozen
  source bytes, twice-emitted objects, sealed prelink/link evidence, loaded
  code receipts, binary before/after native observations, real protection-page
  fixtures/results, Linux oracle source bindings/compiler/executable/raw
  transport, compiled controls and defined-field refusals.
- `earlier-failed-r1/`: the complete earlier campaign. Its final assertion
  incorrectly expected rejection of an undefined write reply-tail byte. The
  correction changes the assertion and adds an explicit allowed-scratch test;
  production adapter and old provider bytes did not change.
- `earlier-build-refusal/`: an initial draft rejected by the native compiler
  for duplicate SSA parameter names, before any successful adapter build.
- `toolchains/`: the exact qualified Core, views and disjoint native compiler
  executables used by the successful campaign.

Every archive member was reopened, size-checked and SHA-256 checked against
`artifact-index.json`. The summary also lists every raw native-call recording
and all66 frozen source hashes. All17 read-only receipt-refusal child results
and the permitted write-tail case remain individually inspectable.

| Artifact | Bytes / identity |
| --- | --- |
| Archive | 2211840 bytes |
| Archive SHA-256 | `59a68adbc4109f7700b6c342ca4309d741c2483738069e8873d2b4b5c7c36904` |
| Complete successful report SHA-256 | `fb36f52345ef3fcce5544a0b2d523cc58bc8074dcb831c998b35051bbbf44203` |
| Production adapter source SHA-256 | `f6c89ca6c97c218635421f793c92c9c232dea4a99123b1053b30c56799902fe8` |
| Production adapter object SHA-256 | `efdab3f655de550abed8aedda468d21f2c45bc38edb10b5f8ff12e752b1cbf6f` |
| Core compiler SHA-256 | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |
| Views compiler SHA-256 | `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4` |
| Disjoint compiler SHA-256 | `f890e615797ba5c11496ce45f3fb98eb4acaee05fb62c9fee48149fe6c137c07` |

## Contract and reproduction

The [implementation document](../../docs/native-vfs-preadv-composition.md)
describes the exact ABI, source order, layout and private verifier bridge.
The actual positional RAM reply stays separate and unmodified. Final owner
validation checks every defined reply word and read payload byte, full work
bytes and canonical identity before publication. The private translated
position/epoch never replace those final checks.

Successful `preadv` preserves all9024 canonical/pin bytes. Successful
`pwritev` preserves every FD/OFD byte, including shared cursor and epoch.
Real page protections reject even a temporary FD/OFD store. The write reply
tail has no semantic contract; actual write data is checked through the full
RAM work and flat request.

Reproduce using `tools/vfs_native_preadv.mk` and the three separately
qualified locked compiler paths, as documented. The original provider bodies
and old profile locks are unchanged. Common-router and actual guest adoption
need their own complete frozen-input and execution evidence. General
faultable copying, concurrent graph publication, unrestricted processes,
other file types, larger backing stores, x32/compat and vectored-v2 flags are
outside this result.
