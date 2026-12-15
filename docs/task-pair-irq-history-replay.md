# Read-only replay of the original task-pair IRQ history

Status: revised paired-spawn diagnostic pending execution. The original replay
025e0a50 reached its first decoder but was refused before launching objdump.
Its text/RF model step passed. This revision reuses one
already captured normal guest and does not run a compiler, native owner, emulator
or another guest. A later PASS is limited to this original capture; the separate
eight-case PC/Q35 normal matrix still needs all sixteen fresh boots.

## Fixed original failure

The input is the unchanged artifact from the fourth normal-observer failure:

| Identity | Exact value |
| --- | --- |
| Repository | TrillionniumFoundation/HeptaKernel |
| Original source | 88252d53af14f0663251b775488cfede2f0b786e |
| Original run / job | 49424257729 / 152132355119 |
| Original artifact | 16827180001 |
| Original ZIP bytes | 74,106,373 |
| Original ZIP SHA256 | 390690b7884bb2749f5b5b546d03d8dac4ab64ea0a62a2dee069a7fb28d56719 |
| Regular ZIP members | 4,252 |
| Image report bytes / SHA256 | 4,592,302 / 42079f631b06d6af041debe729548bc89fd73de137ae5e7065524fc40b21441b |
| Prepared report bytes / SHA256 | 114,084 / 54e0b15c5d35c857ce3d75990f3a5844eb08387ac46da03f782adef861cd0b69 |
| Complete trace bytes / SHA256 | 178,176 / f6925d38c4d07d5757d55e5812f04427e507d92e3cabb28eb3cbfb7093d84b2d |

The original run reached one captured guest, serial PASS and four read-only
memory dumps, then the strict observer rejected row 1, the IRQ row, of
PC/p0-s0-e60. Its original FAIL report records an unknown owner-entry count.
This diagnostic retains that report exactly. It must not rewrite that original
failure as a successful run or replace its unknown count with a new inferred
count.

The prior read-only transition diagnostic, run 49428746835, checked all six rows
using their observed raw frames and before-state inputs. That established that
the HIA transition model reproduced each complete row from those inputs. It did
not execute the strict user-instruction history or the complete post-halt
observer. This replay performs those additional checks.

## Candidate source identity

The candidate oracle and three related files are fixed to the exact bytes
authored at 0d2bfab6680ffd6ead834a34ab52d7b2b9bf704e. The diagnostic declares every
intentional difference from the original 208-file observation input snapshot:

| Changed path | Original bytes | Candidate bytes | Candidate SHA256 |
| --- | ---: | ---: | --- |
| tests/task_pair_normal_oracle.py | 26,306 | 27,107 | 7702e04a14b91ef31197c9745caf345802f735b89dc69b64517260159fbdaa4b |
| tests/test_task_pair_tr_cache.py | 13,115 | 18,190 | ef113d445f950ae1fc0fe268bd88840059a39665ccf21ba5c04e5025c0233339 |
| .github/workflows/native-task-pair-normal.yml | 28,150 | 28,376 | d198bc6c099efb716977dd65dbe88206a1f8b759717bea4dc47083aeb7867e70 |
| docs/native-task-pair-normal-guest-observation.md | 20,954 | 25,066 | 2c2cc69232af7aed8512db2b19dcab57c50e3f41955b4d644cfce7055c275f86 |

Each archived original file is checked against its original size and SHA256.
The four listed current files are checked against both declared identities;
the other 204 current files must equal their original archived bytes.
All 203 image-build inputs belong to the unchanged set. The separate original
oracle checkout contains the original oracle, immutable disassembler wrapper
and ELF parser, each checked against the original archived bytes.

The original 208-file snapshot therefore remains an original-source record.
The candidate model is explicitly a different four-file snapshot. The harness,
fixed artifact reader, dedicated workflow and this document form a separately
recorded four-file diagnostic closure.

## RF prediction and preserved comparisons

The fixed emulator is QEMU commit
98f88efe8f07067667b8d9b1a5ce9551d34036c1, corresponding to v10.0.13.
Its normal hardware interrupt path for vector 0x20 sets RF in the pushed FLAGS
word. Its debug interrupt log is written before that push. Thus a pre-push
RFLAGS value of 0x246 corresponds to the captured frame value 0x10246.
The model computes the complete saved frame with that RF bit; it does not copy
RF from the observed frame or add RF to an ignored mask.

The same fixed QEMU source establishes the later boundaries: incoming RF
disables the direct conditional-branch fast path, both branch outcomes reach
the RF-clearing end-of-block path, PAUSE calls the instruction-ending helper,
and the long-mode SYSCALL helper excludes RF from saved R11. The fixture model
uses those explicit boundaries. It does not claim that QEMU clears RF after
every arbitrary instruction or that this diagnostic establishes a universal
hardware interrupt rule.

The complete source rationale and seven fixed primary files are retained in
the task-pair evidence branch. Relevant primary locations are:

- target/i386/tcg/seg_helper.c: exception_is_fault, do_interrupt64,
  do_interrupt_all and IRET handling.
- target/i386/tcg/translate.c: incoming RF, conditional branches, gen_jmp_rel
  and gen_eob.
- target/i386/tcg/emit.c.inc: JE/JNE/JMP and PAUSE emission.
- target/i386/tcg/misc_helper.c and helper-tcg.h: PAUSE and do_end_instruction.
- target/i386/tcg/system/seg_helper.c: long-mode SYSCALL.
- target/i386/cpu.h: RF bit definition.

AF after logical operations remains the only undefined flag that may come
from the observed frame. Every defined flag, GPR, RIP, authority byte, parent
page byte, trace header and unused trace byte remains compared exactly.
The original complete 11,136-byte row equality is unchanged.

The full observer also retains the original GDT memory type-11 check separately
from the fixed QEMU type-9 hidden TR-cache display, exact TSS and IDT, seven
page-table roots with only their original hardware accessed/dirty masks,
all loaded sections, final authority, parent/child pages, user bytes, counters,
post-halt CPU registers and the sole IRQ event. The interrupt-log correlation
predicts saved flags as pre-push flags OR RF; all other fields are unchanged.

## Replay order and counts

The workflow first runs the existing text test: four accepted and 33 rejected
TR-display cases, four accepted and four rejected byte-persistence cases,
then 23 complete RF-frame model cases containing twelve interpreted
instructions. These are Python data tests, without native instruction
execution.

The fixed-artifact harness then performs:

1. Download the fixed original ZIP, verify its full size and SHA256, validate
   every member path and type, retain the original API responses and archive,
   and verify all original source snapshots and the four declared changes.
2. Decode only the exact original 385-byte user program with the original
   recorded objdump binary. The binary's full path, size and SHA256 must equal
   the original image report; binutils 2.44-3 is installed explicitly.
3. Call the original oracle on the original complete trace and require the
   exact original row-1 IRQ rejection. A different rejection or acceptance
   fails the diagnostic.
4. Call the candidate strict history on all six original rows plus the complete
   zero tail, and then call its complete observe function on the original
   kernel, parent, child and user dumps, byte-exact CPU/QMP text and IRQ log.
5. Run three data-only refusal replays: clear RF in the three captured views,
   clear only the raw-after view, or clear only the saved parent frame.
   Each must fail at the same complete row-1 comparison. The original trace,
   ELF files, loaded bytes and dumps remain unchanged.
6. Reread all selected original members, source snapshots, current source
   files, original helper checkout, objdump binary and full ZIP. Save complete
   output identities and the result.

The designed successful replay has six history invocations and seven read-only
objdump invocations, including the separate retained user disassembly. The
strict original capture contains six trace rows, seven replayed owner entries
including init, and three completed syscall returns. These are retrospective
observations about the one original captured execution, not seven new native
calls. The original report still has FAIL and an unknown owner-entry count.

A Python audit hook permits subprocess creation only for the exact original
objdump executable, exact decoding arguments, and an immutable temporary copy
of those original 385 user bytes. One pending authorization pairs the exact
subprocess.Popen event with its single CPython internal os.posix_spawn event.
Both events must use the same executable, complete arguments and env=None;
the complete effective environment is compared in memory and never recorded.
The second event consumes the token before validation, rereads the original
executable and input, and records only a sanitized receipt. Unpaired,
duplicate or differing spawn events fail. Environment mutation, all other
subprocess/process creation and native-library loading remain rejected. Data-only refusal copies never become
ELF images or executable mappings. No QEMU or compiler is installed by this
workflow.

## Invocation and output

The dedicated Actions workflow uses only contents/read and actions/read
permissions. Its API reader admits only the fixed original run, job and artifact
routes. The repository token is not forwarded to the signed artifact URL and
is not stored. The second checkout is fixed to the original commit inside the
already ignored .toolchain directory. Both source trees are checked before and
after replay.

Run in that prepared Actions environment:

    python3 -I -S -B tools/replay_task_pair_irq_history.py \
      --original-source-root .toolchain/task-pair-original \
      --objdump /usr/bin/x86_64-linux-gnu-objdump \
      --output build/task-pair-irq-history-replay

The output retains the original ZIP, API responses, full selected source and
data members, original complete trace, declared source-binding table, original
failure, decoded user instructions, complete candidate history, complete
candidate observation, three data-refusal results, actual history/disassembler
attempts, and a report with a full output-file inventory. The separate text
report is retained under build/task-pair-rf-model-text.

The workflow uploads both directories and source-state records even on failure.
A failure report distinguishes how many pure history calls and read-only
disassembler attempts actually began. It preserves any completed history
result without inventing completion of later checks. New compiler calls,
native subject entries, guest executions, faults, protected-memory probes and
modified-machine-code executions remain zero.

Even a successful replay leaves runtime_qualified,
bounded_task_pair_runtime_qualified and default_wait4_qualified false, and
full_linux_acceptance HOLD. A new complete sixteen-boot normal run, with its
own source identity and complete readback, remains a separate required gate.

## Paired-spawn source and original refusal

The first read-only replay run 49432923017 failed because CPython 3.13.5
emitted both subprocess.Popen and os.posix_spawn for the same approved
objdump call. No disassembler process started and neither strict history
completed. The original failure and full primary files are retained under
validation/task-pair-irq-replay-first-failure-20261215/.

Fixed CPython commit 6cb20a219a860eaf687b2d968b41c480c7461909 establishes
the exact event parameters. Lib/subprocess.py emits the four-field Popen
event, then passes the same env argument to _posix_spawn. Modules/posixmodule.c
accepts env=None, retains the inherited environment, and emits the three-field
spawn event before calling libc. The revised success receipt requires seven
one-to-one spawn authorizations, in original Popen order, with no pending token.
Failure counts distinguish Popen attempts from accepted internal spawn events;
accepting an audit event alone does not claim process completion.
