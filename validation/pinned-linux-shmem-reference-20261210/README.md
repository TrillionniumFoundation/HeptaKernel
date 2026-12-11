# Pinned Linux shmem file and exec reference

This checkpoint qualifies a separate Linux 7.3.4 reference build and one
ordinary file/exec workload on PC and Q35. It is reference infrastructure,
not an HIA kernel implementation or a complete Linux acceptance result.
The existing legacy reference wrappers and their assertions are unchanged.

## Actual result

The strict build uses upstream commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` with explicit SHMEM, TMPFS and
MEMFD_CREATE support. Its image, resolved configuration and proposed lock
are byte-identical to the first successful candidate build. The strict
validator rereads all 15 retained build artifacts and binds the source-tree
listing, configuration derivation, dependency receipt and build logs.

The ordinary runtime campaign executes two guests, twelve prefix operations
and twenty-six recorded post-exec workload results. Both child programs exit
zero. Each complete 611-byte executable remains unchanged; each 160-byte
result file matches exactly. Both guests observe tmpfs/memfd backing, the
declared report descriptor 64, descriptor closure across exec, shared file
cursor behavior and subsequent reopening after descriptor-table closure.
The complete source/tool/input/artifact identities were reread independently.

The QEMU CPU explicitly disables LA57, the boot command includes `no5lvl`,
and the actual guest reports the declared 48-bit virtual-address profile.
This does not establish the active address mode of a previous CI host.

| Identity | SHA-256 |
| --- | --- |
| Strict build report | `1839a4adf9e613fd24e77a82260ee391a62c071dbd81d6b48acddc82529bc7ca` |
| Kernel image | `52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88` |
| Resolved configuration | `b5167a1cdc58ca93a1bb107249bb594a03c92f437e3dbea685945e29766c15a8` |
| Ordinary PC/Q35 report | `51bdccd8e24f8f4e0940dd21d6bf5786dda8e4d7b7444b46ed62dcc2e25d5890` |
| Retained kernel archive | `6090a23d5659bef005eaac30489f46fc91bd9f25ed196ab94635cd8f0749bec3` |
| Original evidence archive | `04debd85be20c83985ea79cf4a66aea2030772dfc2b4897a89ada2072f8af183` |

## Contents and reproduction

- `kernel-build.tar.xz` contains exactly the 15 validated build artifacts plus
  `reference-build-report.json`. Its relative paths can be extracted into a
  fresh directory and passed to `validate_reference()`.
- `originals.tar.xz` preserves the full ordinary PC/Q35 campaign, read-only
  pinned-source review, acquisition/build receipts, historical candidate and
  failed-build reports, and the Make/CI integration snapshot.
- `artifact-manifest.json` records every regular archive member's exact path,
  size and SHA-256, together with both archive identities.
- `summary.json` records the qualified scope and exact original result counts.
- `remote-ci-observation.json` records all 21 completed workflows at the
  preceding HIA syscall commit: 18 successes and three remaining failures.
- `whole-target-closure.json` records the current candidate's unchanged HOLD
  result without promoting a gate or complete syscall obligation.

The campaign directory is named `dev1`; its report explicitly records an
unfiltered full campaign. This is the authoritative run, not a filtered probe.
See [the reference contract](../../docs/pinned-linux-shmem-reference.md) for
the exact builder, runner and Make commands.

The dedicated workflow validates the retained kernel build, recompiles the
ordinary collector/workload and runs both boards. It does not rebuild Linux
from source in CI. The fresh strict source build is retained separately in
this checkpoint.

## Limits and preserved failures

An intervening strict build returned recursive `make` error 2 without a
concrete compiler diagnostic. Its failed report and logs remain preserved;
the cause is unconfirmed. A later fresh strict build succeeded and reproduced
the earlier image/configuration/lock exactly. The original network reference
image and configuration remain unchanged.

No legacy 37-step exec campaign, host address-boundary discovery, or legacy
negative/control matrix was executed by this qualification. The earlier host
errno/post-exec discrepancies remain open; passing this ordinary workload
does not resolve them. The separately observed native HIA CPL3 read/write CI
success is historical context, not coverage credited to this Linux reference.

Full HIA/Linux acceptance remains **HOLD**: all 17 whole-system gates, 347
source-family obligations and 422 complete syscall-table obligations remain
pending. This checkpoint changes no implementation status in the coverage
ledger.
