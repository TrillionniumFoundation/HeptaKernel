# Normal Linux arch_prctl reference for the HIA TLS plan

This independent reference executes the existing HIA TLS planner, validator,
and selector-read objects beside real Linux `arch_prctl` SET/GET operations.
It is not a HeptaKernel hardware backend or a default syscall-158 implementation.
Whole-system acceptance remains HOLD.

## Observed qualification

The local `tls-linux-reference-2/report.json` campaign completed successfully:

| Execution | Kernel | Cases | Linux arch_prctl calls | HIA planner / validator / selector reads |
| --- | --- | ---: | ---: | ---: |
| Separate host process | 6.18.64 | 80 | 406 | 80 / 80 / 324 |
| PC guest | pinned Linux 7.3.4 | 80 | 406 | 80 / 80 / 324 |
| Q35 guest | pinned Linux 7.3.4 | 80 | 406 | 80 / 80 / 324 |

The fixed Linux source is `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`.
The two pinned guests therefore supply 812 Linux calls, 160 HIA planner calls,
160 validator calls, and 648 selector reads. Host results remain a separate
campaign; parsing saved records adds no native calls. Complete PC/Q35 case rows
match. All 57 artifact files and all 15 retained Linux build artifacts were
re-read against their recorded byte lengths and SHA256 hashes.

The Linux bzImage is SHA256
`52b1ce0eaf4ea3abeb520607170fd0b57c7449a480ae558e71a1695558516e88`;
the independently retained QEMU 10.0.13 executable is
`d3c1a558ad220e77a4412048c8d96b44f8c2b41c7ad2a4ecfe522a4b122fe067`.
Its wrapper checks its complete captured runtime manifest before launch.

## Inputs and observation

Each execution covers four request high-word patterns (`0`, `1 << 32`,
`1 << 63`, `0xffffffff00000000`), both FS and GS, and five legal bases:
`0`, `1`, `4095`, `0x123456789`, and `0x7fffffffefff`. Each SET is followed
by GET. SET bases are numeric values and are never dereferenced. GET writes
an allocated eight-byte destination. All four ABI roots have separately
allocated 64-byte guards on each side; no invalid-pointer or fault cases run.

The freestanding child records the request, initial hardware snapshot, complete
160-byte plan, output destination, and resulting Linux snapshot. The Python
reader checks all 20 plan words against the actual Linux return and observed
state, retaining all raw records. Both process bases are restored at the end.
The host child does not change the parent's TLS. The C program is Linux
reference infrastructure; the plan, validation, and selector implementation
executed by it are HIA objects.

The original planner object is used unchanged:
`9705c7078addd2b167404eb6f7a9e0af0778f67b5f80cb1152bb4199f76151f3`.
The selector compiler is the four-way fixed-point-qualified producer
`2242fb0e1335f2d70df3f5a69c09a2f6aa4ecf811f87da80308e0dfeef0c87c2`.
Both uniquely named selector subjects compile twice with an empty PATH;
their complete text matches the already qualified selector subjects. All
three original object text sections are checked again in the final static
ELF. There is no interpreter or unresolved symbol. This is an ELF-byte check,
not a claim of guest loaded-text readback.

The prerequisite native-plan report must be COMPILED with the original
1-object / 2-ABI / 0-relocation / cap-24 graph. A separate PASS host report
must bind that exact native report and retain the 2,780-call qualification.
Those prerequisite calls are not counted as new Linux reference calls.

## Scope still open

The campaign has zero HeptaKernel guest executions and zero HeptaKernel TLS
hardware-backend calls. Nonzero selector clearing, out-of-range SET denial,
user-copy fault semantics, kernel-side MSR commit, task-incarnation authority,
SWAPGS transitions, and default syscall-158 routing remain unqualified.
The test does not change a compiler lock, existing runtime graph, stack budget,
or Linux coverage status. It supplies normal-case reference evidence for the
planner contract.

## Reproduction

Use independently qualified plan, selector, Linux-build and QEMU artifacts:

```sh
python3 -I -S -B tests/linux_arch_prctl_normal_reference.py \
  --plan-native-report "$PLAN_NATIVE_REPORT" \
  --plan-host-report "$PLAN_HOST_REPORT" \
  --selector-report "$SELECTOR_REPORT" \
  --kernel-build "$PINNED_LINUX_BUILD" \
  --qemu "$QEMU_WRAPPER" \
  --qemu-binary "$QEMU_BINARY" \
  --output build/linux-arch-prctl-normal-reference
```

Inputs are hash checked before use. The output contains the full observer
source, request records, static ELF, complete raw host and guest records,
commands, artifact manifest, and final report. The retained evidence archive
also includes copies of prerequisite reports and the original planner object.
Large external prerequisites remain identified inputs rather than duplicated
compiler, Linux, or emulator distributions.
