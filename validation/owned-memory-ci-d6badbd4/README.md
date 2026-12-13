# Historical 77-object remote CI qualification

GitHub Actions [run 49044008046](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49044008046)
and [job 150856881342](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49044008046/job/150856881342)
completed successfully for commit
`d6badbd4f96d51fd992b1d9e432fe7946d2bb575`. The run API was last updated at
2026-12-12 19:48:34 America/New_York (2026-12-13 00:48:34 UTC).

The retained [receipt](receipt.json) records the exact job-log observations,
workflow, run and artifact identities. This readback starts no guests and adds
no new execution credit. It corrects the earlier documentation's pending
qualification for this specific image; the original native-only receipts and
immutable build report remain unchanged.

## Exact historical image

| Property | Value |
| --- | --- |
| ELF32 SHA-256 | `0ea0e18e3b963e1cfb1b06210197686560097331dbe3eb9e0f089fccc95de298` |
| ELF32 size | 2,258,336 bytes |
| Native object count | 77 |
| Boot stack | 262,144 bytes |
| Build status | `BUILT`, `runtime_qualified: false` |
| Runtime-report argument used by each selected suite | `build/disk-init-runtime/report.json` |

The image identity comes from the successful cache-verification log record.
The native-object count is also logged by the actual CR3-refusal campaign.
The retained assembly bytes establish the original boot-stack reservation.
The receipt checks the invocation and exact summary of every selected suite.
A later image with a reduced boot stack or owned pathname input needs its own
qualification even if its object count or other source remains unchanged.

## Selected guest results from this remote job

| Campaign | Boots | Actual syscall entries | Owned-copy bytes |
| --- | ---: | ---: | ---: |
| Owned read/write | 4 | 116 | 26,090 |
| Owned fstat | 4 | 140 | 3,324 |
| Owned positional I/O | 4 | 150 | 26,408 |
| Owned pathname-metadata output | 4 | 146 | 3,900 |
| Process termination | 6 | 150 | Not measured by this summary |
| User permission enforcement | 4 | 8 | Not measured by this summary |
| Selected total | 26 | 710 | 59,722 |

The fstat summary records 70 fstat calls; the pathname-metadata summary records
90 metadata calls. The process summary records 144 returns from 150 entries,
accounting for six nonreturning calls. Its separate 4,320 compared stat bytes
are excluded from owned-copy bytes. The permission summary records eight
returns, four delivered user page faults and `permission_fault_recovery_qualified:
false`. These remain bounded fail-stop tests, without fault-recovery credit.

The same job also passes its retained ordinary runtime, readonly-media, PMM,
timer, anonymous-VM, mprotect, CR3-refusal, stop-path and native component
steps. Their results are present in the complete log; they are not added to
the selected table. Earlier local campaigns and the earlier 76-object image
are not recounted as executions of this remote job.

## Retained evidence and independent readback

`provenance/` contains the full decoded job log in deterministic gzip, the
GitHub run metadata, normalized job/step and artifact metadata, the exact
workflow source, and nine exact source files in a compressed JSON snapshot.
Each source file was checked against its Git blob ID in the tree of the named
commit. `receipt.json` binds their byte counts and SHA-256 values and retains
the exact log lines for the selected observations and invocations.

The decoded job log is 231,167 bytes with SHA-256
`74a03ec955c6fae42e7c3456a6f130b670369568a8ef13d40fa0bcabcab2df9c`.
The recorded runtime artifact is `16647907322`, 407,821,344 bytes, with the
GitHub-reported digest
`fe7225d668d10a12b1f685e32b5bad74b599d8b7b9d487cb82199e87408646b0`.
The qualified-QEMU artifact is `16647396984`, 24,527,670 bytes, with digest
`45c7ff2f03e700be23bfffc37ea77cfa42f6057282de01344a4992d65839e6a9`.
The archive payloads and per-case reports were not downloaded or independently
rehashed for this receipt. Their identities are API observations, distinct
from the locally retained log and source bytes.

Run the local evidence readback from any working directory:

```sh
python3 -B validation/owned-memory-ci-d6badbd4/verify.py
```

This checks all retained provenance files, source blob identities, the run's
exact head and successful job steps, every selected command/summary, image
identity and selected totals. It verifies the recorded evidence; it does not
rerun the emulator or establish correctness beyond these reported contracts.

## Remaining full-target blockers

Owned pathname input and arbitrary fault recovery remain open for this image.
General process creation and reclamation, scheduling, signals, SMP and
concurrent ownership, persistent writable filesystems, general socket data
flow, full architecture/driver coverage, upstream suites and unmodified Linux
workloads remain unqualified. Assembly still handles boot and transport paths.
All whole-Linux gates remain open. Full Linux acceptance is **HOLD**.
