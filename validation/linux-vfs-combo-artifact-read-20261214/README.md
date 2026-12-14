# Retained Linux VFS combo artifact observations — 2026-12-14

This is a read-only follow-up to [the original failed CI evidence](../linux-vfs-combo-failure-20261214/README.md), at source `c140549d67563f9f00ffb7536a78ffb908d525be`, [run 49237269516 / job 151475032988](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/49237269516/job/151475032988).

**A recorded host-reference assumption differs from the fixture expectation. The precise SIGILL cause remains unknown.** No new native call, guest, ELF execution, or diagnostic probe was performed for this follow-up.

## Artifact acquisition and custody

Artifact **16733185790**, `native-linux-vfs-combo-c140549d67563f9f00ffb7536a78ffb908d525be`, was downloaded through the GitHub artifact connector. The entire ZIP was verified as **16,393,085 bytes**, SHA-256 `690a0d09fe94f3f3b97279cfba6efd32ca6833f72c931c0a34ca486f3fd22287`, before member reads. Its directory contains **4,957 unique members**. Only five named JSON/text members were read, with ZIP CRC checks and independent SHA-256 checks. The archive stayed in memory; no binary member was materialized or executed.

The five retained member files are **original bytes**, including original large integer tokens. `archive-identity.json` maps each file to its exact ZIP member and digest. `observed-host-differences.json` is a derived summary: integers exceeding the exact JavaScript safe-integer range are explicitly represented there as decimal strings. The originals have not been reserialized.

## Already-recorded host results

The original environment report identifies Linux **7.0.0-1020-azure**, x86-64, and an **INTEL(R) XEON(R) PLATINUM 8573C**. CPU metadata reports **48-bit physical / 57-bit virtual** addresses and advertises LA57. The report explicitly states that the CPU flag is **not proof of the active paging mode**.

The two diagnostic files remained eight bytes long with unchanged contents `hepta-io`; the diagnostic errors list is empty. The recorded results below are observations from the original CI artifact, not executions added during evidence collection.

Let **M = 9,223,372,036,854,775,807** (`2^63 - 1`). Argument columns omit the diagnostic file descriptor.

| Original observation | Arguments after fd | Oracle directory | memfd shmem |
| --- | --- | ---: | ---: |
| Seek signed limit | M, SEEK_SET | -22 | M |
| Restore cursor | 0, SEEK_SET | 0 | 0 |
| pread zero bytes at signed limit | NULL, 0, M | 0 | 0 |
| pwrite zero bytes at signed limit | NULL, 0, M | 0 | 0 |
| NULL address before cursor overflow | NULL, 1, M | -22 | -22 |
| Fixed four-level address before cursor overflow | `2^47`, 1, M | **-22** | **-22** |
| High invalid address before cursor overflow | `2^63`, 1, M | -14 | -14 |
| Zero count at fixed four-level end | `2^47-4096`, 0, 0 | 0 | 0 |
| Zero count one byte above that end | `2^47-4095`, 0, 0 | 0 | 0 |

Both backings therefore have `fixed_four_level_address_probe_matches_EFAULT=false`. Their filesystem type values are `0x794c7630` and `0x1021994`, respectively. The directory's signed-limit seek refusal must not be attributed to the actual subject: the subject uses **memfd shmem**, for which that seek succeeded.

## Relation to the fixture, and the limit of that relation

The fixture source `tests/fixtures/vfs_exec_pio_program.S` expects **-14** at its existing site 16 for the `2^47` address, count 1, offset M. The independent retained diagnostic returned **-22** for those address/count/offset values.

This is a confirmed difference in a reference assumption. It does **not** establish the failed ELF's return value:

- The diagnostic used ordinary syscall number **17**, a separate eight-byte backing, and its own descriptor.
- The combo ELF uses the high32 number **0x8000000000000011** and its own file/descriptor context.
- The retained records contain neither a fault RIP nor the ELF's per-call return value at that site.
- Other startup, data, register and return-value checks can reach the same `exec_bad` terminal.

Consequently, this evidence does not identify a particular UD2 branch and does not assign an unobserved errno to the failed ELF. It does not prove active five-level paging from CPU metadata.

## Original execution and worker results

The original execution report records `raw_wait_status=132`, `signal=4`, `core_dumped=true`, `normal_exit=false`, and `exit_status=null`. Its complete prefix is **8,694 bytes**, with **37 records** covering phases 0–36; the JSON content exactly matches the earlier job-log transcription.

The subject ELF hash is `97a2d0639a74a79c7692c1e6ab8bd4ab751c9e9fc3bcf005a4fbd4511c9a6f50`, with size **3,839 bytes**. This identity agrees across the execution receipt, environment receipt, alpha backing receipt and worker's `ok-program.bin` fixture binding. The environment and prefix digests recorded by the execution receipt match their retained bytes.

The complete worker report is **FAIL**, with one completed build for case `ok` and **`observations=[]`**. The outer report records `worker_exit=1` and `live_inputs_reread=true`. This directly confirms zero completed case observations; no total execution count is inferred for earlier bootstrap/helper work.

## Qualification

The original campaign remains failed. No pc/q35 case acceptance is added, no native expectation or gate was relaxed, and `full_linux_acceptance` remains **HOLD**. The new confirmed fact is the already-recorded host assumption difference. The SIGILL root cause stays **UNKNOWN**.
