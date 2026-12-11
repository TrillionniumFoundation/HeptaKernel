# Canonical VFS pinned Linux reference validation

This capsule retains the complete output directories of four unfiltered native
HIA guest campaigns and the ordinary Linux collector regression. It qualifies
the explicit reference adapter, its status-flags specialization and the original
HIA expectations. Full Linux acceptance remains **HOLD**.

## Executed campaigns

| Campaign | HIA guest runs | Positive raw captures | Additional positive observations | Linux reference runs |
| --- | ---: | ---: | --- | ---: |
| Unified VFS router | 8 | 146 | 132 routes; 264 staging calls; all 146 raw calls retain high32 selectors | 2 |
| Execution-pin positional I/O | 18 | 142 | 36 positional calls: 20 pread and 16 pwrite | 2 |
| Shared status flags | 10 | 154 | 140 routes; 280 staging calls; complete original F_GETFL prefix oracle on both boards | 2 |
| Positional-vector v2 | 8 | 146 | 40 positional-v2 calls; 46 vector calls; all original compiled controls detected | 2 |
| Ordinary Linux collector regression | 0 | — | 12 prefix calls and 26 recorded workload results | 2 |

All campaigns pass. The totals are **44 HIA guest executions**, **8 canonical
Linux reference executions**, and **2 ordinary Linux reference executions**.
The canonical references execute the exact ELF supplied by their enclosing
campaign on PC and Q35. Each checks 37 original prefix calls, for **296 canonical
prefix observations** across the four campaigns. Each Linux child exits normally
with status zero; executable and final data bytes match the original expectations.

Every enclosing HIA campaign rereads its original live inputs and tools and
detects or refuses its existing controls. The ordinary collector campaign also
rereads all source, tool and artifact inputs. No original HIA errno, state,
register, file-byte or compiled-control expectation was changed to obtain a pass.

## Retained artifacts

The archive is retained as two parts, each at most 8 MiB, to fit the publication
transport. From this capsule directory, reconstruct and verify it with:

```sh
cat campaigns.tar.xz.part-01 campaigns.tar.xz.part-02 > campaigns.tar.xz
printf '%s  campaigns.tar.xz\n' e28845f1de9307835354fa3b9376508ba53bc2aa3a1835d163eab415ad4cef0f | sha256sum -c -
```

The reconstructed archive is 13,708,936 bytes. `summary.json` records each
part's size and SHA-256, the complete archive hash, and verified reassembly.
The complete archive is not duplicated alongside the two parts.

The reconstructed `campaigns.tar.xz` contains:

- The complete campaign directories, including outer and worker reports,
  isolated source workspaces, compiled native subjects and controls, bootable
  guest programs, all raw frame/state/staging/trace streams and stdout/stderr.
- Every canonical and ordinary Linux board report, the exact input ELF,
  collector executable and initramfs, serialized inputs, full binary observations,
  final files, copied source inputs and recorded tool identities.
- The ten source/document/workflow files in this batch under `batch-source/`.
- `campaign-summary.json`, `shared-linux-reference.json`, and an exact per-file
  size/SHA-256 manifest. The manifest excludes itself; the complete archive hash
  in the external `summary.json` binds it.

Archive headers normalize owner and timestamps. No raw observation is filtered,
shortened or regenerated. Every archive member is read back and checked against
its manifest, and the original retained files are reread before publication.
External tool executables are identified by the campaign receipts rather than
duplicated as binaries in this capsule.

The pinned upstream Linux kernel is supplied by the existing
[shmem reference capsule](../pinned-linux-shmem-reference-20261210/README.md).
Its `kernel-build.tar.xz` hash and size are recorded in `summary.json`; the
strict validator rereads its 15 retained artifacts and binds the image,
configuration, build receipt and source lock. This capsule does not duplicate
that kernel archive. Both PC and Q35 use `qemu64,la57=off` and `no5lvl`, and
the recorded guest observations confirm 48 virtual address bits without LA57.

Paths in original reports are retained verbatim. `summary.json` maps each
original campaign root to `campaigns/<name>/` inside the archive. The archive
also records the batch's base Git commit and exact modified-source hashes;
these source identities are more specific than the base commit alone.

## Limits and remaining work

The standalone host PIO matrix in `tests/test_x86_vfs_exec_pio_syscalls.py`
still uses its original host Linux reference. Its crossed address/position
profile mismatch remains a separate blocker and receives no credit from this
capsule. The two modified workflows select the pinned backend for their
canonical guest comparisons, but these local results do not claim that the
remote GitHub workflow jobs have completed successfully.

Canonical workload ELFs retain their existing assertions and declare that fact
in their reference reports. Prefix expected results remain in the host verifier.
Only the 37 supplied prefix operations and the unchanged ELF's own instructions
are covered by the high32 selector claims; collector setup, observation calls
and final exec transport use their ordinary syscall numbers.

The ordinary collector regression remains an observation-only program with no
embedded expected workload results. All supplied Linux workload ELFs execute
inside the explicit Linux VMs; their host execution count is zero.
