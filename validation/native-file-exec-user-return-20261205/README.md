# Real file-backed exec through full native user return

The final campaign passes **22 new PC/Q35 guest executions**: all eighteen
original file-exec runs plus four independently compiled return-constructor
controls. It records 726 complete prepared return frames and 22 actual
post-publication snapshots. Eight terminal exit calls deliberately do not
prepare a return. The 122 frozen inputs include all imported local helpers,
both unchanged historical comparison archives and the completed reexec baseline.

The original raw Linux oracle compares 23 prefix calls, then actually execs
the same 3089-byte ELF found in the guest's physical code page. The ELF itself
checks its initial stack, BSS, descriptor flags/cursors, file reads/writes and
executable write exclusion, then exits with status zero.

Every successful publication is independently checked against complete live
canonical state, the full native receipt, all 12288 physical image bytes and
the real CR3/PDPT/leaf context. Every return request and complete frame is
checked independently, including the new entry and stack from that receipt.
The four existing publisher/admission mutants retain their exact expected
wrong state or syscall result and original failure witnesses.

The new HIA source controls change only a successful exec frame. One wrongly
uses RSP 0x602000 and must fault at the new entry with page-fault error 4. The
other wrongly uses the original program return RIP and must produce an
instruction-fetch page fault with error 20 at that exact removed address.
Both require successful prior native publication, the exact bad frame and all
fifteen actual CPL3 GPRs equal to that frame. No timeout is accepted.

Nine old-SYSRET file-exec images and eleven non-exec native-return images
were also rebuilt; every ELF and Multiboot hash equals its published baseline.
Those twenty binary comparisons are not counted as new guest executions.

## Evidence

- `native-return-report.json.gz` retains all 22 observations, complete object
  and image identities, compiler qualifications, unchanged original guest/Linux
  reports, source controls and both byte-identical compatibility regressions.
- `raw-observations.tar.gz` retains unmodified debug-port frames, serial output,
  QEMU exception traces, command output, the two authored source mutants, their
  native objects, original return objects and both original executable payloads.
- `linux-oracle.json` retains the independent Linux execution result and prefix
  history. `gate.log` is the final campaign stdout.
- `checkpoint.json` indexes exact inputs, artifact and raw-file hashes, compiler
  identities, concrete run/frame counts and remaining obligations.

All inputs, compiler identities, generated objects/images and raw observations
were revalidated at completion. The selected native observer has zero IRET and
zero SYSRET assembly sites; its one WRMSR is the existing 32-bit bootstrap.
There is no native SYSRET claim. Raw capture/coordination and observers remain
assembly, repeated successful exec is a separate next qualification, and full
Linux acceptance remains HOLD. The workflow is authored but no remote Actions
execution is claimed. See `docs/native-file-exec-user-return.md` to reproduce.
