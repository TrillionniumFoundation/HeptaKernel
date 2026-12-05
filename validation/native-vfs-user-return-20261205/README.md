# Canonical VFS full native user return checkpoint

This checkpoint retains **136 native-return guest runs and 22 legacy-return
regressions**, all PASS on PC/Q35. The native campaign executes the six complete
original canonical VFS workloads and all their existing mutants, followed by
two positive fault/context-handoff variants and four exact dependency controls.

The original programs contain 459 syscall sites. Their independent raw Linux
oracles compare 433 calls; 26 existing bounded-policy exclusions remain explicit.
The legacy O_TRUNC regression repeats its 89-call Linux oracle. Its eleven ELF
and Multiboot image hashes exactly equal the already-published file-exec baseline.

The native campaign records 2,944 prepared syscall frames and 12 prepared actual
page-fault frames. Two lseek mutation runs stop at the original state observer
inside dispatch, before the final return is prepared. The records distinguish
those admitted entries from actual prepared returns.

Every positive fault variant completes all 89 O_TRUNC calls after a supervisor
read #PF (error 5) and RX-code write #PF (error 7). User code checks all fifteen
GPRs after both native IRET returns. The dynamic-context variant checks actual
RIP redirection, RSP 0x601f40 and RFLAGS 0x246 before resuming the full workload.
It is a controlled handoff probe, not a file-backed exec implementation.

The four controls require the exact native terminal sentinel, poisoned R12 in
actual CPL3, exact null-SS native guard after the first hardware fault, and a
fault-only HIA constructor mutation that returns captured R13 in R12. Neither
timeouts nor generic failure strings count as sufficient witnesses.

## Retained artifacts

- `native-return-report.json.gz`: complete 104-input identity table, original
  compiler refusals, compiler locks, all image/object bindings, raw-frame models,
  MSR readbacks, current contexts and exact QEMU exception events.
- `component-reports.json.gz`: unchanged build, Linux oracle and guest reports
  for open, positional I/O, seek, truncate, descriptor replacement and O_TRUNC.
- `legacy-regression.json.gz`: 22 newly executed old-SYSRET runs, 89 raw Linux
  comparisons, and exact image equality with the published file-exec baseline.
- `raw-observations.tar.gz`: original serial output, debug-port binary frames,
  processor traces, command output, original native return objects and controlled
  return-object/source mutations. Individual byte counts and hashes are indexed
  in `checkpoint.json`.
- `gate.log`: final complete native campaign stdout.

All captured source inputs, compiler identities, generated objects, images and
retained raw observations were revalidated after the complete campaign. The
minimal hooks were merged on the completed file-exec baseline before this final
run; the loader source itself is unchanged by the return integration.

The selected native observer has zero IRET and zero SYSRET instructions. Its
one WRMSR is the existing 32-bit long-mode bootstrap. Raw capture/coordination
and independent observations still contain assembly. There is no native SYSRET
claim, no claim that GitHub Actions has executed the newly added gate, and no
claim of full Linux acceptance. See `docs/native-vfs-user-return.md` for the
reproduction command, boundary and remaining work.
