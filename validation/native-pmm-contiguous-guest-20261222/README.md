# Native contiguous PMM: retained real guest execution

## Result and scope

This package retains a new, completed run on the authorized **ai395** execution host.
Its source inputs are byte-identical to published commit
`b3f7cc21ade77ce84e8ae1aa5de0d2463bf5fd19`. Both PC / 32 MiB and Q35 / 64 MiB use TCG,
`qemu64`, one CPU, the captured QEMU 10.0.13 executable, and the exact linked
guest images retained in the archive.

**14 actual guest boots passed.** The two positive scenarios on two machines
completed **460 allocator calls**. Normal allocation and release caused
**506 physical page-write events and 506 complete 4096-byte page verifications**
(2,072,576 bytes per direction, including reused pages). The positive scenarios
also compared 64,860 full request/reply/state bytes and 22,080 guard bytes.
**10 negative-control boots** stopped at the observer's expected failure exit.

| Scenario | Raw debug output | QEMU exit | PC / Q35 |
| --- | --- | ---: | --- |
| native | EC | 33 | PASS / PASS |
| invalid-state-refused | ER | 33 | PASS / PASS |
| inverted-bitmap-detected | EF | 35 | PASS / PASS |
| relative-alignment-detected | EF | 35 | PASS / PASS |
| reserved-release-detected | EF | 35 | PASS / PASS |
| physical-corruption-detected | EF | 35 | PASS / PASS |
| stale-reply-detected | EF | 35 | PASS / PASS |

The allocator is the native object generated directly from `src/pmm_contiguous.hepta`.
The fixture admits its 129-page arena at physical base `0x601000` using the native
E820 admission object and reserves a three-page prefix. It transports requests
through the ordinary six-word SysV ABI, checks every complete reply/state,
and writes and reads actual guest physical pages. The native and malformed-state
scenarios complete 227 and 3 calls per machine, respectively. The other five
scenarios intentionally inject an inverted bitmap, relative rather than physical
alignment, reserved-prefix release, physical-memory corruption, or a skipped
call whose previous reply is identical. Each reply is reset to `0xA5` before the
call, so the stale-reply control is observable.

This is a bounded allocator and real guest integration check. It does not install
the allocator into the default kernel, provide a general bootable Linux replacement,
or prove concurrent PMM correctness. Callers still need an exclusive PMM lock and
must provide ownership, page scrubbing, and mapping policy. **Full Linux acceptance
remains HOLD.**

## Retained evidence

`evidence.tar.xz` contains 747 regular files
(4,577,777 uncompressed bytes). Its size is
169,604 bytes and its SHA-256 is:

`6d95be0900ac8946c03b640461f19d65ef8c238c129f8c0f5b3e851ef27018b9`

- `campaign/`: original report, seven captured source inputs, 149 original command
  records with complete stdout/stderr and status, compiler-produced objects,
  linked ELF64/ELF32 images, exact case tables and their expected states.
- `driver/`: original launch command and stdout/stderr, bounded process status,
  execution binding report, and byte-for-byte published-source readback.
- `publication/git-objects.json`: retained commit/tree objects proving the seven
  source files and two process/tool helpers belong to the published commit.
- `tools/`: full QEMU manifest, exact wrapper, restoration script and command
  logs, compiler restoration report, original execution driver and Library
  reference. The 85,951,669-byte QEMU payload is not duplicated.
- `MANIFEST.json`: exact retained file inventory, byte lengths, modes and hashes.
- `execution-provenance.json`: durable execution job IDs and the fresh run scope.

`report.json` is the concise package summary. `readback.json` records a completed,
independent archive extraction and full readback. The reader verified all retained
files, 149 command results, 1,365 saved oracle cases, all 14 exact QEMU commands
and outputs, every original object's complete `.text` bytes in both guest image
formats, and all 169 members of the original qualified QEMU archive.

The archive readback executes no compiler, native allocator, or guest. Saved
case replay is Python oracle work and adds no allocator execution or guest credit.

## Exact QEMU and compiler identities

The run used this wrapper:

`/home/qq/HeptaKernel-work-20261222-6caa/qemu-restored/runtime/run-qemu`

Its actual captured binary was:

`/home/qq/HeptaKernel-work-20261222-6caa/qemu-restored/runtime/usr/bin/qemu-system-x86_64`

The QEMU binary is 28,994,112 bytes with SHA-256
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
The wrapper SHA-256 is `ba9d5121c0ad3c35f9f19bbdf9af34c22cc12c69a97d1c7192c8c8ce1deeaea6` and the manifest SHA-256 is
`05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24`. The wrapper is byte-identical to the repository
capture tool and verifies every manifest member before invoking the captured
loader, libraries, modules and firmware. This run did not use ai395's different
system QEMU.

The original runtime archive can be restored from the already saved Library item:

- File: `qualified-qemu-runtime.tar.xz`
- Library ID: `libfile_fde3_f-d21ee0ea2a5881919013b2e9ef787b5f_8da960a3c0b48191a74898256d846263`
- Backing file ID: `file_0000000000bc8212afc88632f4300bba`
- Version: `0`
- Bytes: 17,757,792
- SHA-256: `117532b8d9429314ed03f716689abad295965fbf2212a0a463e1b906c9df58d3`

The archive was checked for unsafe names, duplicate names, links, special files
and special modes before extraction. All 169 payload files matched lengths,
modes and hashes before and after the version and paused PC/e1000 and Q35/e1000e
initialization checks. Those two `-S` initializations execute no guest instructions
and are not included in the 14 boots. The whole manifest was checked again before
and after the allocator campaign.

The recovered core compiler SHA-256 is
`87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54`. The driver checked it against the captured
toolchain lock and repeated each of five compilation inputs twice, producing
byte-identical object pairs. Compiler recovery and all 13 compiler locks were
independently audited; that recovery report is retained as supporting tool
provenance.

## Recheck without rebuilding or booting

Use a new output directory for extraction:

```sh
python3 -I -S -B validation/native-pmm-contiguous-guest-20261222/recheck.py \
  --output /tmp/pmm-contiguous-evidence-readback
```

To additionally rehash every captured QEMU payload member from the original
Library archive:

```sh
python3 -I -S -B validation/native-pmm-contiguous-guest-20261222/recheck.py \
  --output /tmp/pmm-contiguous-evidence-readback-with-qemu \
  --qemu-archive /path/to/qualified-qemu-runtime.tar.xz
```

An optional `--report /new/path/readback.json` writes a create-only JSON result.
The reader refuses optimized Python, a changed evidence archive, unsafe archive
members, identity mismatches, inconsistent counters, or a missing raw command.

For a new real run, use `tests/test_pmm_contiguous_qemu.py` with the locked compiler,
captured wrapper and a fresh `--output` directory. A new run must retain its own
logs and tool/source bindings; this readback is not a substitute for running the guest.

## Execution provenance

The fresh PMM campaign ran as durable job `1a29c5e9876-d253-82ef`.
QEMU restoration ran as `1a29c5c3d5b-d253-82a3`; both completed successfully.
The driver retained source and tool identities before and after execution.
All seven captured inputs are identical to published Git blobs; the accompanying
commit/tree proof permits source attribution without a live checkout.

An earlier run completed in a temporary workspace which was lost after a host
outage. Its unretrieved raw logs are absent from this package. Its observations
add no counts or qualification credit to this fresh ai395 run.
