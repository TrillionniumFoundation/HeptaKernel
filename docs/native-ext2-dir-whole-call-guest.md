# Whole-call directory native guest qualification

The separate twelve-object device graph executes one public directory request
across private 64-record and 4,096-byte stages. All six normal case families pass
on PC and Q35. The canonical campaign contains 12 actual guest executions,
228 observed native entry returns and 73,748 native sector reads. Saved
verification rechecks those results with zero new native calls, compiler
invocations or guest executions.

This qualifies the normal functional path under stable, exclusive ownership.
It does not integrate the caller into the default runtime or qualify a CPL3
syscall entry, real fault recovery, scheduling or Linux-wide acceptance.
The reports retain `full_linux_acceptance: HOLD`.

## Native graph and complete observations

`src/ext2_dir_whole_call.hepta` exports
`native_ext2_dir_whole_call_begin` and `native_ext2_dir_whole_call_copy`.
The caller preserves the original raw request while using the existing
enumeration, field-plan-v2, ownership, planner and terminal usercopy chain.
The fixture repeats probe/copy/replay/finalize when another private stage is
requested. It submits no new public raw frame during this continuation.

The graph retains the six existing directory/device objects and adds enumeration,
field-plan-v2, planner, ownership, terminal and whole-call objects. Each of the
twelve complete sources is compiled twice with its original qualified compiler;
the two outputs must be byte-identical. The whole-call object is 122,184 bytes,
SHA-256 `f14d5fd3017901789cb88a3705addc12b689041113d595d7ac8625aae7930ae6`.
The whole-call source SHA-256 is
`b399ae8ee997ced67d84bfba4313dbe42b188cb4c4d15618ea19bee8eba9c8e4`.

The ordinary gate admits nine objects, nineteen ABI records and seven external
relocations. Separate loaded-image checks bind all twelve objects, all ten
external relocations, the two User-view exports and the three caller imports.
Complete allocated sections in the ELF64 linked image and ELF32 boot image are
compared. The guest dumps all 604,141 bytes of loaded native text.

At every observed return, the observer compares the full 160-byte raw frame,
122,880-byte system root, 1,336,192-byte owner root and six 4,096-byte physical
pages. It also checks root canaries, the bottom stack guard, the declared
image-end guard and all 24,576 bytes of page tables. Only the original monotone
hardware A/D changes are admitted. Actual observed roots feed the next model
transition. The canonical campaign compares 344,991,360 root-byte occurrences.
The complete read-only disk image, device context, native text and stimulus are
also read back. QEMU networking is disabled.

## Normal case matrix

Each row runs on PC and Q35 with 64 MiB guest memory. A following EOF request
returns zero. Every byte actually written lies in the mapped writable window;
the unused tail of a large requested count need not be mapped.

| Case | Public request and result | Directory records | Native returns per board |
| --- | --- | ---: | ---: |
| Real locked root | Count 65,536 returns 11,184 bytes in one public call | 81 | 21 |
| 65 short names | Count 8,192 returns 1,560 bytes in one public call | 65 | 17 |
| 129 short names | High request bits preserved; signed low count 8,192 returns 3,096 bytes | 129 | 21 |
| 24 long names | Count 8,192 returns 6,720 bytes in one public call | 24 | 17 |
| Exact count and deleted boundary | Count 1,536 returns 64 records and cookie 1,024; next request returns 24 bytes and cookie 2,048 | 65 | 18 |
| One-byte remainder | Count 1,537 returns a 1,536-byte prefix and cookie 1,024; continuation returns the last record | 65 | 20 |

The real root initially used count 8,192 in a model-only preflight. That request
correctly returned a prefix and therefore could not satisfy the test's complete
walk assertion. The test count was corrected to 65,536 before any guest run.
The HIA caller and independent transition model were unchanged. The fixture's
1,024-probe progress guard is a finite harness fail-stop bound; this campaign
does not establish arbitrary directory size or arbitrary scheduling.

## Stack budget and default-entry boundary

The new fixture retains the previous count-budget fixture's 262,144-byte stack,
64-byte bottom guard and 24-byte assembly entry debt. The original
`tools/check_disk_init_boot_stack.py` analyzer and
`compatibility/disk-init-boot-stack-abi.json` policy are unchanged.

`tests/ext2_dir_count_budget_guest_stack.py` already requires this allocation;
`tests/fixtures/ext2_dir_count_budget_guest.S` already declares `.skip 262144`.
After normalizing only module and entry names, the field-plan-v2 name, description
and report schema, the new stack verifier is byte-identical to the old verifier
apart from final newlines. The stack-budget-origin receipt preserves all nine
old/new harness, assembly, analyzer, policy and default-entry files.

| Quantity | Bytes |
| --- | ---: |
| Complete native call-graph peak | 35,368 |
| Assembly entry debt | 24 |
| Complete synchronous peak | 35,392 |
| Original policy: three times peak plus 4,096 | 110,272 |
| Existing fixture allocation | 262,144 |
| Allocation after bottom guard | 262,080 |
| Default bootstrap stack | 65,536 |
| Default separate syscall stack | 262,144 |

All six linked case images pass the original policy. No budget was enlarged.
The 110,272-byte requirement exceeds the default 64 KiB bootstrap stack and the
ordinary stat graph's separate 64 KiB budget. That stat graph's 64,048-byte result
belongs to a different call graph and cannot be substituted here.

The requirement lies within the existing default syscall stack's nominal
capacity, but this fixture enters through its own CPL0 path. The default syscall
entry's additional calls, state capture, full graph and ownership lifetime have
not been analyzed or executed with this caller. Direct integration is a separate
obligation, even though its nominal stack allocation is unchanged.

## Saved verification and observer controls

`tests/test_ext2_dir_whole_call_guest.py --verify-only` rechecks source snapshots,
the twelve-object graph, compiler and QEMU qualification, complete linked images,
original stack proofs, device commands, read-only disks and every saved return.
All twelve required case/board pairs must appear exactly once.

`tests/test_ext2_dir_whole_call_guest_observer.py` reproduces the real-root PC
observation and rejects eighteen synthetic trace changes: return headers, action
codes, public count, intermediate publication, retained totals, an unused owner
byte, a user-page byte, canaries, a page-table present bit, stack guards, the final
header, device context, read-only disk bytes, native text, stimulus, truncation
and trailing bytes. These are saved-byte observer controls, not native injected
faults. The first control attempt rejected its own new entry-point module at
the original source-set check. The corrected control runner admits only this
additional module while still checking every original source and snapshot byte;
the native runner and subject were unchanged.

## Exact qualified environment and reproduction

The actual run used these original qualified paths on `ai395`:

| Role | Exact path |
| --- | --- |
| Core executable | `/home/qq/heptakernel-2a79-20261221/ci-workspace-agent/memory-source-r3/build/core-compiler/native-compiler` |
| Views directory | `/home/qq/heptakernel-2a79-20261221/ci-workspace-agent/memory-source-r3/build/link-views-compiler` |
| Kernel directory | `/home/qq/heptakernel-2a79-20261221/ci-workspace-agent/memory-source-r3/build/kernel-compiler` |
| Disjoint directory | `/home/qq/heptakernel-2a79-20261221/ci-workspace-agent/memory-source-r3/build/link-disjoint-compiler` |
| User-view directory | `/home/qq/heptakernel-runtime98-951e7f116f9f/.toolchain/user-views-compiler` |
| Qualified QEMU wrapper | `/home/qq/.heptakernel-active-6caa/cold-main-r6/qualified-qemu/runtime/run-qemu` |
| Qualified QEMU binary | `/home/qq/.heptakernel-active-6caa/cold-main-r6/qualified-qemu/runtime/usr/bin/qemu-system-x86_64` |

The QEMU wrapper uses the captured Debian 10.0.13 runtime. Its full inventory
and modes are checked, with manifest SHA-256
`05fa6f0487ada1243c86ec37d84eba601d4e703228053250ebc7f22fdfa98a24`.
The host's unqualified QEMU 10.2.1 is not used.

Use fresh output directories and an explicit private `TMPDIR`, mode 0700. The
shared host `/tmp` was exhausted during adjacent work. Existing temporary files
and prior reports must be retained. `tools/ext2_dir_whole_call_guest.mk` provides
graph, guest and saved targets; it can be invoked directly with
`make -f tools/ext2_dir_whole_call_guest.mk` without modifying the root Makefile.
Supply its declared `EXT2_DIR_WHOLE_CALL_GUEST_*` variables with qualified paths.

The direct Python sequence is:

```sh
python3 -I -S -B tests/ext2_dir_whole_call_guest_support.py \
  --core-compiler "$QUALIFIED_CORE" --views-compiler-dir "$QUALIFIED_VIEWS" \
  --kernel-compiler-dir "$QUALIFIED_KERNEL" --disjoint-compiler-dir "$QUALIFIED_DISJOINT" \
  --user-views-compiler-dir "$QUALIFIED_USER_VIEWS" --output "$NEW_GRAPH"

python3 -I -S -B tests/test_ext2_dir_whole_call_guest.py \
  --graph-report "$NEW_GRAPH/report.json" --core-compiler "$QUALIFIED_CORE" \
  --qemu "$QUALIFIED_QEMU_WRAPPER" --qemu-binary "$QUALIFIED_QEMU_BINARY" \
  --boards pc q35 --output "$NEW_GUESTS"

python3 -I -S -B tests/test_ext2_dir_whole_call_guest.py \
  --verify-only "$NEW_GUESTS/report.json" --output "$NEW_SAVED"

python3 -I -S -B tests/test_ext2_dir_whole_call_guest_observer.py \
  --report "$NEW_GUESTS/report.json" --output "$NEW_CONTROLS"
```

Canonical native reports are `/home/qq/heptakernel-cc6-whole-call-graph-r1/report.json`,
`/home/qq/heptakernel-cc6-whole-call-guests-r2/report.json` and
`/home/qq/heptakernel-cc6-whole-call-saved-r1/report.json`. The two-guest pilot
and standalone two-compile check are preserved separately and are not added to
the canonical twelve-guest result.

`validation/native-ext2-dir-whole-call-20261222/native-raw-evidence.tar.xz`,
`native-manifest.json` and `native-receipt.json` preserve complete native
artifacts and original reports without rewriting recorded absolute paths.
The manifest maps archived members to those paths and lists external tool and
runtime dependencies. The independent HIA source/model campaign remains
separate in `source-model-r1/`.
