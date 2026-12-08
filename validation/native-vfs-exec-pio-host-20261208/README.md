# Native executable-pin positional I/O host qualification

The final `exec-pio-host-r6` campaign verifies the current integrated native
source against original native descriptor/graph/pin/positional owners, an
independent object model and actual raw Linux syscalls. `summary.json` records
the precise counts and identities; `report.json.gz` preserves the full original
report, including every Linux comparison. All 500 original files from six
attempts are preserved in `originals.tar.xz`, individually identified by the
compressed manifest and independently reread after archive creation.

The production entry admits numerical user ranges before positive positional
overflow, after negative offset and descriptor/permission checks. The limit is
the fixed four-level x86 Linux USER_PTR_MAX, 2^47 - 4096. NULL is numerically
valid; mapped-window checks remain a later, stricter bounded-profile policy.
The exact locked Linux source is
https://github.com/gregkh/linux/blob/7595a62d45ee1a2297eafa5f2ef5d0a45142d84d/fs/read_write.c
with numerical access rules in arch/x86/include/asm/uaccess_64.h.
The actual host comparison ran Linux 6.18.64, not a newly booted 7.3.4 reference.

## Preserved development outcomes

* `r1` is the original FAIL: the additional Python object API model prioritizes
  positive overflow ahead of descriptor admission, unlike Linux raw syscalls.
  The final checker uses that additional model only where the order agrees;
  the independent native stages and raw Linux cases retain the crossed errors.
* `r2` and `r3` passed their then-defined narrower campaigns. They predate the
  independently discovered numerical-access precedence error and do not
  qualify the corrected source. `r3` additionally fixes complete other-inode
  guard-page coverage and uses the actual RCX slot for that compiled control.
* `r4` preserves a real Linux comparison FAIL at an ordinary EOF with an
  unmapped canonical buffer. Linux avoids the copy and returns EOF; this
  bounded profile admits the whole fixed user window before its EOF decision.
  No production code was changed for this deliberate contract difference.
  The final Linux matrix covers in-file or overflowing ranges; it explicitly
  makes no claim of general faultable-copy or arbitrary-EOF equivalence.
* `r5` passes the corrected source and expanded numerical/offset matrix.
* `r6` retains that identical production source, counts actual original native
  owner calls, and isolates the end-range mutant while preserving start-range
  validation. It is the selected final host qualification.

Archive/readback work adds no target execution. The six reports retain their
original status and frozen sources. Runtime executables outside the repository
remain exact hash-bound external dependencies and are not redistributed here.
The guest qualification is recorded separately in the adjacent guest evidence
folder. Whole Linux acceptance remains HOLD.
