# First-exec pending owners snapshot v1

This ordinary HIA composition joins the pending-state/table producer to the
complete owners input required by retirement planning. It preserves the original
522800-byte child workspace and appends a 65600-byte private snapshot. The export
uses five machine words:

native_disk_init_exec_pending_owners_v1(u64 current_admission_status,
readbuf context_122880, mutbuf work_588400) -> u64.

The actual terminal-table provider is called once with the same current status,
same context and a mutable loan of work[0:522800]. That unchanged provider invokes
the actual pending producer, full bound gate and current-MM owner. The loan ends
before this module examines or writes the appended snapshot. Every provider
error is forwarded as a complete u64.

## Complete byte construction

| Bytes | Construction |
| --- | --- |
| work[0:522800] | Existing child workspace; changes are exclusively the actual table/pending providers' effects |
| work[522800:588400] | First copy all context[0:65600] |
| work[526896:535088] | Then replace snapshot-relative [4096:12288] with current pending state work[65600:73792] |

All bytes outside the replaced 8192-byte state equal the same current context.
This includes complete PMM [40960:53248], claims [53312:65600], configuration,
anonymous-table comparison bytes and padding. No pointer-size shortcut or partial
header copy is used. The byte-copy helper is the complete original pending
cmp_copy body, reversibly renamed powns_copy; its original699-byte SHA256 is
a54d344e3011edd9b9688f463716d6f672ce0a4dd750164701ec55d1f8e8891f.

The appended output is disjoint from the entire old child workspace. Within the
child prefix, pending occupies [65600:81984) and terminal tables [81984:98368).
This module does not use the subsequently reserved error-frame window beginning
at98368. No existing ABI root size changes: child calls still receive exactly
522800 bytes. The larger root belongs only to this new composition.

## Returns and ownership

Incorrect context or workspace extents return -22 before payload reads/writes.
Valid extents clear the entire appended output first. A nonzero current status
is returned unchanged with no provider call. A nonzero actual provider result
ends its loan and leaves the appended output entirely zero. Only actual current
zero followed by provider zero permits the two complete byte copies.

Zero means that this private snapshot construction completed. It is not a bridge
normal-return status, lease handoff, PMM release, installed MM, frame delivery or
physical publication. The original single lease remains authoritative. A copied
phase1 record carries comparison data, not independent allocation authority.

The snapshot contains the exact pool/claim bytes and candidate state admitted by
the actual pending owner, assuming continuous exclusive stable ownership of both
roots. The copy has no hidden extra owner call. Retirement planning independently
checks that owner again when consuming this snapshot. Numeric context self/table
addresses stay the original live configuration; the private host/root address
does not acquire physical provenance.

## Actual checkpoint

The source is 3767 bytes, SHA256
1c902c7777194cda576b10241657b694fb40d4f66055d89794856f057a387281.
The original pinned terminal-table HIA, its ABI and pending HIA were reread as
complete input bytes. The author and exact --check both actually returned0 with
empty stderr; their complete command/stdout/stderr records are retained.
The source contains two functions, one five-word ordinary import, a six-block
entry and a four-block retained copy helper. All blocks are reachable and block
parameter names are distinct within each function.

This checkpoint establishes source construction and exact pin/inverse checks.
Compilation, complete owned-buffer composition, closed linking, full stack and
runtime qualification remain pending. No compiler, generated subject, guest,
physical read/write, allocation, release or default adoption occurred here.
Subsequent data tests must retain the original per-entry20M counter across every
nested provider; a limit failure cannot be replaced by resetting helper budgets.

## Original compiler observation and interrupted artifact recovery

The original source was compiled twice with f890e615, each exit 0 and empty stderr, producing identical 4,232-byte objects (`9f77bf63668004ff3ed916e7b03c9b1d58ed8fe1fea62d1be425f4089b6d1e0c`). Original pure ELF/ABI readers observed two ordinary five-word records and one terminal-provider rel32 call. The executor reset before original binary/capsule retrieval; the retained report and precise loss state are in `validation/exec-pending-owners-source-20261231/compiler-observed-attempt-01/`. The full original compiler payload is not recovered, and archive restoration was not dispatched. Source-data validation remains separate work.

## Corrected terminal-provider binding and owned-byte harness

The author and ABI now pin the corrected 46,647-byte terminal provider at `3063f5017fde05a9abca0bfb7d4e052df959072f`. Author/check both passed with the exact original 3,767-byte HIA unchanged. A new same-allocation test source checks the additional outer prefix loan and complete snapshot under the original 20M counter; its source checkpoint is `validation/exec-pending-owners-source-20261231/data-harness-source-v1/`. Semantic results are recorded separately after execution.
