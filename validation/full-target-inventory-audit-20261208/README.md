# Whole-target audit and numeric-leading Kconfig repair

**Full Linux acceptance remains HOLD.** This checkpoint records a fresh
whole-target acceptance check and canonical upstream inventory, a demonstrated
Kconfig lexer omission, its focused repair, and separate post-repair replays.
No acceptance gate, syscall row, source-family row, source lock or completion
flag was promoted or changed.

## Exact candidates

| Identity | Before the repair | After the repair |
|---|---|---|
| Git commit | `7d67b59ae678bd5b39aa718735718ddaec77734f` | `5934b0a82aa49d566954d75c6d0749163666c483` |
| Git root tree | `98ed551ddd0dcdd641d9c79c92c88b9073540d66` | `d81dad9cbc947f7c324e7b05523098409e559063` |
| Candidate source SHA256 | `bbedb40f3a96ada02cae6fb86575c9d940492a88fa9209e2127e854a65f1f24c` | `37b000bbcbbe703116525eda91e9adffe87ac2ea69152e53279708934574b3f2` |

Both committed candidates were checked from a clean isolated worktree.
The candidate source identity covers 1,416 source, build, test and CI inputs
under the existing checker's rules. It excludes documentation, validation
artifacts and the self-referential coverage ledger. The unchanged ledger is
retained separately, with SHA256
`a38a093a4c8b2f0e656bc34bc8dfde3bde15993f5e2442b8befb174f1e20060a`.
Raw candidate commit and root-tree objects are retained and rehashed.

## Whole-target result

The original `make full-acceptance` command returned **2 / HOLD** before and
after the repair. `tools/check_closure.py --candidate-only` returned zero in
both cases. The source identity changed because the inventory implementation
and its regression test changed; the acceptance counts did not change.

| Requirement or diagnostic | Before and after |
|---|---:|
| Pending whole-target gates | 17 |
| Pending source-family obligations | 347 |
| Pending x86 syscall-table rows | 422 |
| HIA target source files counted by the checker | 299 |
| Non-HIA target source paths listed by the checker | 40 |
| Candidate input files | 1,416 |
| Candidate-source problems | 0 |
| Other evidence diagnostic problems | 0 |
| Missing evidence: gates / source families / syscall rows | 6 / 347 / 404 |

All 347 source-family obligations remain `NOT_IMPLEMENTED`: architecture 21,
drivers 144, filesystems 76, kernel 22, memory management 5, networking 66
and security 13. The syscall ledger has 18 `IN_PROGRESS` and 404
`NOT_IMPLEMENTED` rows; all 422 remain pending. Source counts and lexical
inventory counts do not measure behavioral completion.

Eleven whole-target gates remain `IN_PROGRESS`. The following six remain
explicitly `NOT_IMPLEMENTED`:

| Gate | Required whole-system behavior |
|---|---|
| `scheduler-processes` | Preemption, SMP, timers, task switches, FPU/SIMD state, clone/fork/exec/wait, signals, restart behavior, affinity, priorities and accounting |
| `block-storage` | Device discovery, I/O queues, partitions, flush/barriers, discard, hotplug, timeout and error recovery |
| `concurrency-ordering` | Interrupt/SMP races, preemption, lock ordering, RCU, atomics, barriers and device ordering, with independent litmus/torture evidence |
| `upstream-test-compatibility` | Applicable pinned kselftest, LTP and subsystem manifests on both systems, retaining failures, skips, unsupported cases and timeouts |
| `whole-system-workloads` | A userspace distribution, unmodified executables and development workloads, persistence/network/reboot behavior and sustained resource/performance evidence |
| `full-hia-closure` | Every other gate accepted at the same candidate, every source/ABI/architecture/driver obligation resolved, independent review and evidence replay |

`open-requirements.json` preserves the exact acceptance text and status for
all 17 gates. The current component work also retains bounded memory and
ownership profiles: general faultable user copying, process/concurrent
ownership, persistent filesystems, complete syscall semantics and the wider
architecture/platform matrix remain requirements.

## Fresh upstream source audit

The prior Linux checkout was absent after the runtime reset. A new shallow
fetch obtained exactly the locked commit from the recorded upstream URL:

```text
https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git
commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d
tree   d07c331ebf5acbde9ebf9caea9eac6e33b07ad77
```

The command requested `--filter=blob:none`, but the server explicitly reported
that filtering was unsupported and ignored the request. The original warning
is retained. This was a shallow fetch, not a successful filtered fetch. The
sparse working tree selects only the 1,942 Kconfig paths; the canonical
inventory reads immutable Git objects and does not depend on that checkout's
file contents. Both export campaigns and their verifiers used
`GIT_NO_LAZY_FETCH=1`.

The fresh canonical export and its existing `--verify` command succeeded
before and after the repair. Each reconstructs all **96,081 tracked leaves**
and **6,285 tree positions** to the exact pinned root. The verifier explicitly
reports `blob_content_rehashed=false` and
`semantic_inventory_complete=false`; its tree result does not claim every
Linux blob or all source semantics were independently qualified.

The post-repair export retains 1,942 Kconfig paths, 1,935 lexical include
edges, 28 selected syscall-table paths and 12,003 lexical table rows,
1,415 UAPI headers and 44,245 lexical macro rows, and 10,106 device-table
invocations. These are source discovery records, not implemented interfaces
or resolved hardware IDs.

## Demonstrated defect and repair

The canonical declaration regex required an alphabetic or underscore first
character. The exact pinned source contains numeric-leading names such as
`64BIT`, `32BIT`, `9P_FS`, `9P_FSCACHE`, `9P_FS_POSIX_ACL` and
`9P_FS_SECURITY`. The unchanged producer omitted **85 declarations across
70 names and 27 source blobs**. Its complete pre-repair export and all 27
original immutable blobs are preserved.

The repair admits a digit in the initial character position. The new
end-to-end fixture verifies `config` and `menuconfig`, numeric and alphabetic
names, duplicate symbols, excluded comments, exact source lines and blob
identities, and immunity to uncommitted worktree poisoning. With the new
fixture and the old producer it failed: only the alphabetic `CORE` row
survived. With the repaired producer the same test passed. The original
failure and success streams and the exact two-file input bindings are
retained. An exact pinned-source search found no `6PACK` text in the Kconfig
path scope; the fixture does not invent a pinned `6PACK` declaration.

| Canonical lexical result | Before | After |
|---|---:|---:|
| Declaration rows | 22,588 | 22,673 |
| Distinct names | 21,829 | 21,899 |

Every original canonical row is preserved exactly. The eight other inventory
ledgers are byte-identical. The separate, already-qualified sparse scanner
reread and rehashed all **1,938 distinct selected Kconfig blobs**. Every one
of its **22,667 parseable declarations** matches the repaired canonical
record, including path, line, kind, symbol and original blob OID. The 85
new canonical rows are exactly the previously omitted numeric-leading rows.

The two scanners intentionally retain different lexical profiles for six
unsupported/help-text operands. The cross-check keeps each original raw
candidate beside the existing canonical prefix record, and does not claim
those six rows are parseable declarations. This repair does not establish
Kconfig grammar, help-context exclusion, include evaluation, configuration
satisfiability or active symbol completeness.

The following source cases also remain explicit and open:

- The symlink table at
  `tools/perf/arch/arm64/entry/syscalls/syscall_64.tbl` remains in the canonical
  unreadable/nonregular list. This checkpoint does not resolve its target.
- Eleven device-table invocations remain unparsed; lexical mentions are
  not resolved device-ID or driver-activation evidence.
- Generated/exported UAPI, all architecture ABIs, concrete hardware IDs and
  mappings from source obligations to qualified HIA behavior remain incomplete.

## Evidence and reproduction

`receipt.json` records the exact identities, counts, archive hash, manifest
hash and original command outcomes. The readable before/after reports and
the full cross-check sit beside it. `complete-evidence.tar.xz` contains every
original audit file under `audit/`, including both complete inventory trees,
both candidate inventories and acceptance streams, source-fetch commands
and outputs, the red/green test streams, pre/post tool and test source
snapshots, the 27 original Kconfig blobs, the repair patch and the exact
cross-check program. Every archive member was reread and checked against
the compressed manifest for bytes, SHA256 and permission mode. All originals
were reread unchanged afterwards; archive owner/time metadata alone is
normalized.

The original command arrays and return codes are in the archive's
`commands.json`, `inventory-commands.json`, `post-fix-acceptance/commands.json`,
`post-fix-inventory-commands.json`, focused-test command files and
`source-fetch/commands.json`. The canonical commands, from the corresponding
candidate checkout, are:

```sh
make full-acceptance
python3 -I -S -B tools/check_closure.py --candidate-only
python3 -I -B tests/test_linux_inventory.py
env GIT_NO_LAZY_FETCH=1 python3 -I -B tools/linux_inventory.py \
  --repo /home/agent/heptakernel-cfe9/linux-reference \
  --lock compatibility/linux-source-lock.json --out /path/to/fresh-output
env GIT_NO_LAZY_FETCH=1 python3 -I -B tools/linux_inventory.py --verify \
  --repo /home/agent/heptakernel-cfe9/linux-reference \
  --lock compatibility/linux-source-lock.json --out /path/to/fresh-output
```

To repeat the red regression, use the new test from `post-fix-inputs/` with
the unchanged producer from `pre-fix-inputs/`; `focused-test-inputs.json`
binds that exact combination. Use the repaired producer for the green run.
Keep every new run in a fresh output directory and preserve the original
before/after directories.

The numeric-leading omission is fixed and rechecked. Both completion flags
remain false, all 17 gates and all 769 source-family/syscall obligations
remain pending, and mechanical diagnostics do not replace independent
whole-system qualification.
