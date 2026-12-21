# Packaging attempt history

The first byte-only package job, 1a29a6beed2-d253-5d99, exited 1 while
checking an exact argv string. R2's original request used an absolute script
path; R1 and the independent R2 saved replay used its relative spelling.
The script resolves to the same pinned source. All other argv values matched.

The unmodified first packager, its failure report, its original README and
complete durable job directory plus authoritative terminal API receipt are
retained in packaging-history/attempt1. No archive or final manifest had been
created by that attempt.

archive-driver-r2.py verifies the exact interpreter, cwd, isolation flags,
all remaining arguments, and the resolved script path. The manifest retains
each request's exact original argv. README's R2 actual command now reproduces
the original absolute entry path.

The R1 guest failure remains FAIL. R2 actual execution and its independent
saved replay remain PASS. This packaging repair changes no original runtime
source, guest output, report or durable job. It executes no guest, compiler or
semantic oracle. The original 606-source snapshots remain versioned separately.
