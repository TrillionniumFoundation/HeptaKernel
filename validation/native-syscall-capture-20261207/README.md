# Native SYSCALL capture qualification

The independent raw HIA SYSCALL profile passes native bootstrap, ordered
GNU-as lowering checks, 48 compiler refusals and the final 210-run PC/Q35
guest campaign. The old Core/kernel/RF/user-frame locks are unchanged.
The existing assembly VFS entry is still present and full Linux acceptance
remains **HOLD**. See [the implementation contract](../../docs/native-syscall-capture.md)
for the descriptor, stack, GS, frame and interrupt assumptions.

## Final campaign

The executed source commit is `508019ecaebb30d30583424a191d237bec44e229`.
The qualification commit adds documentation and preserved reports without
changing any of its 25 frozen direct or indirect project inputs.

| Category | Actual runs | Scope |
| --- | ---: | --- |
| Valid inputs | 18 | 78 completed real CPL3 syscalls, full native frame capture, most recent user register snapshot, selected frame and actual MOV GS/restoration |
| Refused inputs | 174 | 22 distinct actual native guard offsets, including all excluded RFLAGS bits and full selector fields |
| Direct production compiler mutants | 14 | Seven changed compiler sources, two boards each; exact fault or corrupt-state witness |
| Paired live-DF positive probe | 2 | Inserted STD after capture followed by production CLD |
| Paired live-DF negative probe | 2 | Same inserted STD with CLD removed, exact post-frame-null refusal |

The full native lowering has 36 guards. The 22 dynamically exercised offsets
are listed in the bounded receipt; compiler disassembly checks the complete
inventory. Descriptor/stack mapping and ownership remain entry preconditions.
No physical processor, mixed IRQ/NMI, SMP or VFS integration is qualified.

`guest-report.json.gz` decompresses to the original final report with SHA256
`930d2c3477d11f2228e3e33d4447d3653fc6dbb2c6f959bf36c7404bf20d2926`.
`guest-originals.tar.xz` contains 1,505 original files plus their manifest:
the actual Make invocation and log, input copies, objects, executed images,
nine freshly built control/probe compilers and their sources, 210 process
records, debug records, interrupt traces and the complete report. Its SHA256
is `74fac2b65b5640dbd35625dfa194c4eea37b228eb4727cbdde5637345265e4f6`.
Each manifest entry records original size and SHA256. The archive was closed
in the same command process as the campaign, before that command returned.

## Compiler evidence

`compiler-originals.tar.xz` contains 2,770 original files, including the
B0/B1/B2/B3 images, empty-PATH rebuilds, independent assembler oracle,
refused inputs, old-profile comparisons, reports and earlier authoring
attempts. The final native compiler is SHA256
`117f55eb36f0dacf39b236a518f2e462821ef6f579d5a28bdc30888c50b71c07`.
The archive SHA256 is
`e908d2b0e31249194ce96a8d98ff86f11d3e588163fbdb5b0c8f95072b77117d`.
The selected author capacity is 11000 with 147 functions, 1968 blocks and
10433 operations; the earlier 12000-capacity authoring refusal is retained.
This is a selected compiler workspace budget, not a general function limit.

To restore the exact already qualified compiler:

```sh
mkdir -p build/recovered-syscall
tar -xJf validation/native-syscall-capture-20261207/compiler-originals.tar.xz \
  -C build/recovered-syscall sce-bootstrap-01
```

Use `build/recovered-syscall/sce-bootstrap-01` as
`HEPTA_SYSCALL_CAPTURE_COMPILER_DIR`. The Make gate validates its sources,
reports, generations and executable against the independent lock. A fresh
source bootstrap can instead use `tools/bootstrap_hia_syscall_capture.py`
and the pinned clean Hepta commit
`565ee9bb13c06e6aaf748611747617379b76c4c2`.

## Preserved failures and separate development runs

| Artifact | Actual status and purpose |
| --- | --- |
| `guest-development-observations.json` | Earlier tool-returned observations whose raw guest originals were lost during executor reclamation; not final evidence |
| `guest-stage06-originals.tar.xz` | Failed host expectation: the real deleted-entry-SWAPGS XCHG fault had QEMU error 0 rather than expected 2; exact raw fault and nine built control compilers preserved |
| `guest-stage07-originals.tar.xz` | Targeted 26-run PASS with 8 input runs and 18 control/probe runs; control compiler originals are in stage06 |
| `guest-stage08-df-exploration-originals.tar.xz` | Two baseline runs and two direct deleted-CLD runs; both negative campaigns remain FAIL because the unchanged oracle accepted the mutant |

Stage08 contains the actual controlled compiler source/executable, subject
and callback disassemblies, traces, reports and flags records. Saved R11,
captured flags and returned user flags are 0x602 while the callback sees
live flags 0x2 with FMASK=0x200. `qemu-df-observation.json` identifies the exact
QEMU source that explains this emulator behavior. The production CLD is still
present. The paired STD probes demonstrate its effect for the inserted
live-DF condition and do not resolve this uninstrumented emulator blind spot.
Neither the failed exploration nor earlier targeted runs are added to final
acceptance totals. No compiler, subject or QEMU binary was byte-patched.

All artifact sizes and hashes are recorded in `checkpoint.json`.

## Main integration

The fresh integration candidate repeats the complete 210-run Make campaign,
including freshly authored control/probe compilers. All 25 frozen inputs
match the original checkpoint and final main. The final Make expansion is
identical after the independent INTx include. `main-integration.json` binds
complete fresh originals, reports, manifest and the separate VFS-agent review.
The review adds zero executions. The retained direct deleted-CLD experiments
remain failed detections; the paired instrumented probes are kept separate.
