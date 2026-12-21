# Empty-path Linux reference: retained local observation

Recorded on 2026-12-21. Status: **current-host reference PASS; HIA and full-Linux acceptance unchanged**.

This directory retains one explicitly requested local reference campaign, not a HIA runtime test. The baseline repository revision is `f0c1d92fbfb7ee0ebfd1618ebfa964cc17203b0e`; the two executed Python source identities are recorded before and after execution in the report. No HIA component, compiler, or guest was executed by this campaign.

## Evidence

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| `report.json`, exact final envelope also emitted on stdout | 36212 | `3e8bbd70caa0ef4689031d24c10571a3a632e18754d91922e33e28661303648d` |
| Canonical `report` value inside that envelope | 26320 | `e190a1d915b31378e021e2be5ee86188a5388526706d6d08cd488cda32d2847d` |
| Canonical input plan | 7739 | `e001be8ac014d1a0fee94eb2f6d4475b34637d927b6d686b4e9de773d2ca79b6` |

`checkpoint.json` records accounting, input identities, scope, and remaining obligations. Hashes identify bytes; they do not authenticate a host or prove another execution. The report retains the actual fixture paths and descriptor values used in this campaign. Those temporary fixtures were removed, and the original worker cwd was restored. The report and captured stdout were checked byte-for-byte identical.

## Actual results

| Measurement | Observed value |
| --- | ---: |
| Explicit `libc.syscall(262, ...)` case-loop invocations completed | 22 |
| Passing cases | 22 |
| Successful returns | 12 |
| Expected errno returns | 10 |
| `ENOENT` / `EBADF` / `ENOTDIR` | 5 / 3 / 2 |
| Separate setup `os.fstat` API calls completed | 3 |
| NULL-path cases accepted on this host | 2 |
| HIA model / HIA native / compiler invocations | 0 / 0 / 0 |
| Guest boots / guest calls | 0 / 0 |

The host was Linux `6.18.64`, `x86_64`, little-endian LP64, CPython `3.12.16`; it was **not** the pinned Linux `7.3.4` target. `struct stat` layout was checked as 144 bytes before loading the libc binding. Every successful result matched its separately collected fixture baseline. NULL support was observed rather than inferred from the kernel release string. No independent kernel trace or process-wide syscall total was collected: those report fields remain `null`, not 22.

The reference includes directory-fd and mutable-host-cwd setup cases for Linux comparison. These do not imply that the fixed resident HIA cwd implements general directory descriptors, `chdir`, or mounts. Current-host metadata is not expected to equal the HIA immutable-root metadata.

## Commands and validation

The executed live command used a fresh create-only output file:

```sh
python3 -I -S -B tests/test_newfstatat_empty_path_linux_reference.py --live-reference --report /tmp/heptakernel-empty-reference-7431.iRrQsY/report.json
```

The default offline entrypoint independently passed **33 unique contract tests**:

```sh
python3 -I -S -B tests/test_newfstatat_empty_path_linux_reference.py
```

The callback-dispatch workflow now invokes this default offline entrypoint without `--live-reference`. Local PASS does not claim a completed GitHub Actions run. Re-running the contract file or unittest discovery runs the same 33 contracts, not another 33 distinct tests.

An earlier implementation-time stdout-only observation is identified separately in `checkpoint.json` and the reference documentation. Its 22 calls are **not** added to this retained campaign.

Full Linux acceptance remains **HOLD**. HIA native, linked-image, and guest results must be established by their own source-bound campaigns.
