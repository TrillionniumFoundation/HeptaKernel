# Linux reference portability and relay delivery evidence

This batch preserves production HIA and existing workload assertions. Its selected checks pass; unresolved CI failures remain explicit. Parent: `71180d440965fd34245f74d89c006efc8d943a31`.

## Corrected assumptions

The bounded RAM-file model requires Linux shmem semantics. An arbitrary temporary directory can be backed by overlayfs or another disk filesystem with a smaller maximum seek range and different RWF behavior. Data references now use private memfd/shmem inodes, with explicit filesystem and inode receipts.

The actual-exec helper keeps only read-only inherited descriptors outside the modeled descriptor range. Real ETXTBSY and CLOEXEC behavior remains observable. The exact downloaded failing preadv2 ELF changes from signal4 on disk backing to exit0 on shmem with the same37-call prefix; the ELF and its assertions are unchanged. The fcntl baseline and both exec-IO-v2 orderings also pass. All nine assertions in each of the two reference functions retain identical ASTs.

Openat retains138 native comparisons and384 raw trace operations. The legacy positional test now recognizes that the current router understands syscalls327/328 while its old scratch arenas are too small. Twelve explicit cases require the existing EIO result; production routing is unchanged.

Nine workflow path filters now include the new shared reference helper, based on its import dependents.

## Network observations

The original Q35 SYN-loss failure retains328 bytes queued toward Linux when the connection closes. That archive does not establish why the connection closed. Local successes do not erase this failure.

The relay now retains actual socket-send bytes and send/close receipts. The independent observer requires every queued byte to have been delivered in order. The updated complete PC/Q35 SYN-loss and data/FIN-loss campaign passes all four runs. Packet selection, payloads, loss policy and timeout rules are unchanged. The original failure's root cause remains unresolved.

## Still open

- The historical linked-IO test's fixed numeric-address admission assumption differs from one CI host. That comparison remains unchanged and is not marked fixed.
- The original Q35 connection-closure cause needs an observed failure with the new lifecycle receipts.
- Remote CI for this repair batch had not run when this capsule was created.
- Full Linux acceptance remains HOLD.

No active host numeric-boundary discovery is introduced by this batch.

## Retained originals

`evidence.tar.xz` contains openat and legacy-router results/objects, actual-exec original and repaired receipts, the complete updated relay campaign, original failing relay evidence, CI logs and exact changed test inputs. `artifact-manifest.json` binds every archived member; `summary.json` records the selected successes and open failures separately.

Archive: 1,051 independently reread files, 1,127,952 bytes.
SHA-256: `db0508ebbd72df406ee80ede73fe904241c8110ea89ef461ae6044e839542714`.
