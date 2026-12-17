# Linux reference for TLS GET copyout

This increment records actual ARCH_GET_FS and ARCH_GET_GS behavior before
accepting the new HeptaKernel copyout path. It includes the independent
freestanding C program, the original pinned x86 put-user assembly, the
reference runner, and all original outputs.

## Actual results

- Host kernel 7.0.0-43-generic: 94 cases passed.
- Pinned Linux 7.3.4 on PC: 94 cases passed.
- The same pinned Linux kernel on Q35: 94 cases passed.
- Across all three runs, 216 EFAULT cases left the complete originally
  present backing unchanged.
- The observers compared 3,293,184 originally present bytes.
- All 51 decoder refusal controls rejected their changed observations.

The successful reference report is retained inside the archive with SHA256
3ec25710ffee8490e2be3253389b9ac186db2b535cb66446e3cf818df90e964b.
The archive contains 46 members and 3,990,433 uncompressed bytes. Its original
member bytes and modes were independently reread. The first genuine assembler
failure, its original source and logs remain included.

## Acceptance boundary

These are Linux reference executions. They establish the complete-width
copyout and failure-memory expectations used by the HIA implementation.
HeptaKernel user-mode qualification remains a separate gate; this increment
does not label the 104-object integration or full Linux rewrite as complete.
The default runtime source in this commit is the preceding TLS SET candidate.

The accompanying source and native development work continues in the
104-object GET integration. Its original SET function bodies, owner lifecycle,
generation and frozen SET evidence must remain intact while GET consumes
a fresh one-shot authority and validates the complete eight-byte destination.

## Evidence

- [Reference summary](linux-get99-reference-retention-summary.json)
- [Original publication index](evidence-index.json)
- [Complete member manifest](linux-get99-reference-member-manifest.json)
- [Raw outputs, source and original failure](linux-get99-real-reference-and-initial-failure.tar.xz)

The original publication index records that binary remote readback was pending
until the archive acquired a repository path. Subsequent verification is
recorded separately rather than rewriting that earlier receipt.
