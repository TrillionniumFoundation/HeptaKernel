# Existing VFS regression after native FIONREAD composition

The complete original VFS guest and host campaigns pass with the native
`ioctl(FIONREAD)` provider linked into the common HIA router. The qualified
private source was copied from base commit `a871d2fc0039ba4f5f9ba24dc113184767e0019d` plus the then
current uncommitted FIONREAD integration. `source-identity.json` identifies the
exact ten integration-related source files. The archive retains the complete
1,927-file source snapshot and its SHA-256 manifest.
The separate new FIONREAD-specific test campaigns are not included in this
regression total.

## Qualified observations

All eleven original guest suites passed: **68 observations**, comprising
**22 positive executions**, **40 detected compiled negative controls** and
**6 expected refusals**. Each suite ran on both PC and Q35, recorded worker exit
zero, and reread all frozen source inputs successfully. The old unsupported
number matrices did not contain syscall 16; no old ENOSYS case was removed or
relabeled. Original case counts and expected semantics were preserved.

| Suite | Guest observations |
| --- | ---: |
| preadv2 | 8 |
| preadv | 6 |
| iovec | 6 |
| unified_router | 8 |
| write_user | 6 |
| dense_seek | 4 |
| legacy_open | 2 |
| dupfd_query | 4 |
| close_range | 4 |
| unified_replace | 10 |
| status_flags | 10 |

| Production bundle | Objects | ABI records | Relocations | Locked capacity |
| --- | ---: | ---: | ---: | ---: |
| Common host dispatcher | 23 | 53 | 36 | 24 |
| Shared guest transport | 25 | 56 | 36 | 32 |
| write_user with its existing probe | 26 | 58 | 37 | 32 |

The vector controls replace exactly one adapter, retain all other object hashes
and the original router, and preserve object/record/relocation counts, profile
and reply bound. They remain at exactly 25 objects. Other existing guest
controls add their observer or provider objects and reach 26 or 27, still under
the same locked 32-object profile. The per-suite reports retain every exact
production and control admission receipt.

The host campaign passed **31,650 recorded native calls**: 29,028 independent
model/provider comparisons plus 2,622 actual Linux syscall comparisons. The
model/provider calls comprise 6,808 RWF, 5,054 legacy-vector, 16,864 legacy-scalar,
264 shape and 38 mixed-history calls. The **52 protected-memory probes** and
**17 compiled negative controls** are additional. The exact 44,947,181-byte raw
gzip stream has SHA-256
`a24153ce7a1e93550363a1da72b55fcc234312865e0190dce70747abf042af06`.

The Linux reference ran on its recorded Linux 6.18.64 host, with all 216 explicit
bounded-profile exclusions retained. No pinned Linux 7.3.4 execution is claimed.
This qualifies the existing-route regression for this composition; full Linux
acceptance and general ownership/user-copy authority remain open.

## Complete retained evidence

The thirteen `evidence.tar.xz.partNNN` files are consecutive parts of one
**25,698,736-byte** archive, SHA-256:

`508326e82d97e7edff908ce33d0a1f2d011b3ecce038ce8833b9acd44e5e573b`

`archive-parts.json` identifies every part. The content-addressed manifest
retains **30,510 original paths** with sizes and POSIX
modes, using **3,083 unique blobs** for
**1,383,757,327 logical original bytes**. The capsule contains complete
raw roots, reports, guest observations, binaries, compiled controls, source
snapshots, commands and tool identities. External compiler and QEMU
installations remain separately pinned inputs. The unsplit archive is not
stored again alongside its parts.

An earlier local pass lost its temporary raw artifacts in an executor reset
before its final archive readback could be collected. It receives no acceptance
credit here. The current campaigns were all rerun from the persistent snapshot,
and each complete campaign was checkpointed immediately after completion.
`run-metadata/previous-attempt.json` records that distinction explicitly.

Verify every archive/blob hash, then reconstruct and reread every original file
and mode while bounding temporary disk use:

```sh
python3 verify_evidence.py --verify-reconstructed
```

To retain the reconstructed tree instead, provide an absent directory:

```sh
python3 verify_evidence.py --extract /tmp/fionread-regression-restored
```

`archive-readback.json` records the independent verification actually performed.
