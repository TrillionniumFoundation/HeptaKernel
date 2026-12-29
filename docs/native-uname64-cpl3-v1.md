# Initial UTS identity through a real CPL3 syscall

`tests/test_guest_native_uname64.py` boots an explicit HIA syscall graph on both
QEMU PC and Q35. A real CPL3 `SYSCALL` enters the existing native HIA raw capture,
calls `native_uname64_frame_v1`, and returns through the native HIA IRET path.
The guest reads the returned identity through its actual user mapping.

The three ordinary HIA objects are the new initial-UTS initializer, the new
frame route, and the unchanged `native_uname64` publisher. The existing native
prelink gate admits their five ABI records and two external relocations. The
runner compiles every object twice with an empty `PATH`, checks the same object
bytes after linkage, and independently reconstructs every relocation in the
final guest image.

## Identity and ownership

The fixed initial namespace identifies this implementation as follows:

| Field | Value |
| --- | --- |
| sysname | `Linux` |
| nodename | `heptakernel` |
| release | `0.1.0-heptakernel` |
| version | `HIA native kernel` |
| machine | `x86_64` |
| domainname | `(none)` |

Each field occupies all 65 bytes of the x86-64 `new_utsname` ABI, including its
zero padding. The publisher writes exactly 390 bytes. The release names this
kernel; it does not substitute the upstream Linux baseline's release.

The single-owner fixture supplies three disjoint supervisor roots: the actual
160-byte captured frame, a physical 4096-byte user-page alias, and a 544-byte
workspace. A separate user PTE exposes the output at `0x600000`; adjacent user
addresses are unmapped. The assembly callback only passes these roots and
records observations. All syscall selection, UTS construction, copying and
saved-frame adaptation occur in HIA. Boot transport, the observation callback,
and the CPL3 stimulus remain assembly.

## Executed cases

The campaign contains 18 normal cases on each board. They cover first, unaligned,
middle and last legal output addresses; one-byte overruns; an unmapped next page;
null, below-window, noncanonical, upper-half and wrapping pointers; high syscall
number words; x32 rejection; unknown and negative syscall numbers; and 16
successive calls with the user direction flag set. There are 36 normal boots,
66 captured syscalls, and 66 native returns.

Every call records the complete incoming and returned frame. CPL3 stores every
returned general register before using scratch registers, then reads all 390
published bytes into a separate observation page. Independent checks compare
the complete output page, all other frame fields, both full adjacent physical
guard pages, all workspace identity bytes, and the untouched ten-byte workspace
tail. Fault and unknown-syscall cases preserve all 4096 output bytes.

Two additional boots execute a separately compiled HIA publisher whose six
65-byte copy loops have deliberately been shortened to 64 bytes. Both boards
reach the real CPL3 completion site and the independent observer detects exactly
the six missing field-terminal bytes. The complete campaign therefore has 38
boots, with the two negative-control calls counted separately from the 66 normal
calls.

## Reproduction

After including `tools/uname64_guest_v1.mk` from the repository Makefile, run:

```sh
make test-guest-native-uname64-v1 \
  HEPTA_COMPILER=/absolute/core/native-compiler-rebuilt-2 \
  HEPTA_KERNEL_COMPILER_DIR=/absolute/profiles/kernel \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR=/absolute/profiles/capture \
  HEPTA_USER_FRAME_COMPILER_DIR=/absolute/profiles/user-frame \
  HEPTA_LINK_DISJOINT_COMPILER_DIR=/absolute/profiles/disjoint \
  QEMU=/absolute/qualified-qemu/run-qemu \
  QEMU_BINARY=/absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  NATIVE_UNAME64_GUEST_OUTPUT=/absolute/new-output-directory
```

The output directory must be new. It contains every guest ELF, complete raw
debug stream, hardware-interrupt trace, process record and the final
`report.json`. Assertion-disabled Python is rejected. A failure preserves its
outputs and reports `FAIL`; the runner cannot label a compilation-only run as a
successful guest execution.

## Saved evidence replay

The compact `compatibility/native-uname64-cpl3-v1-evidence.tar.gz` archive contains
the run report, every raw QEMU observation, every guest image and admitted object,
and the frozen source inputs. Extract it into a new directory, then use the same
runner to verify the relocated evidence:

```sh
mkdir /absolute/new-replay-directory
tar -xzf compatibility/native-uname64-cpl3-v1-evidence.tar.gz \
  -C /absolute/new-replay-directory
python3 -B tests/test_guest_native_uname64.py \
  --replay /absolute/new-replay-directory/report.json
```

Replay performs no new guest executions. It checks all saved byte identities,
reconstructs the linked native code from the admitted objects and relocation
records, parses the raw hardware receipts again, and rechecks the complete output
and register oracle for all 38 boots. The normal calls and the two deliberately
shortened publisher controls remain separate counts. The frozen source inputs
must still match the repository code used for replay.

## Remaining integration

This qualification establishes the explicit initial-UTS route in the bounded
single-owner guest. Default production-runtime adoption, general user mappings,
recoverable copy faults, changing UTS namespaces, namespace concurrency and
personality-specific overrides remain distinct integration obligations. The
report retains `default_runtime_adopted=false`, `all_target_code_hia=false` and
full Linux acceptance `HOLD`.
