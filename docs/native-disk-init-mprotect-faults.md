# Default-runtime RO and NONE permission enforcement

**The bounded permission-enforcement campaign passes.** Four ordinary
PC/Q35 boots complete eight syscalls and all eight user returns, then deliver
four expected CPL3 page faults. Writing a read-only anonymous page produces
`#PF` error 7; reading an owned NONE page produces `#PF` error 4. Every halt
retains the six initial user pages and three independently modeled anonymous
pages, with complete ownership, contents and page-table comparisons.

The [integration receipt](../validation/native-disk-init-mprotect-faults-20261212.json)
binds the reports, source identities, independent saved-evidence review and
archive. Whole-Linux acceptance remains **HOLD**. The result qualifies
permission enforcement and the existing diagnosed fail-stop path. Fault
recovery, signals and syscall restart remain unqualified.

## One unchanged production image

This increment adds a test and a small observation interface. The production
HIA sources, ABIs, compiler profiles, native objects and executable image are
unchanged from the [bounded mprotect integration](native-disk-init-mprotect.md).
The original build report still binds the same 216 source inputs and 64 native
objects. The ELF32 is 1,902,480 bytes, with resident kernel end `0x3a6000` and
SHA-256:

```text
7b4e68daa40e211c6c485810123499ffbff305a5824ff4d00bcb4c7f52c1d7a5
```

The new [test_disk_init_mprotect_faults.py](../tests/test_disk_init_mprotect_faults.py)
authors normal `/bin/init` ELF files, creates ordinary ext2 inputs, derives
independent expectations, and reads the stopped machine. The existing
[runtime support](../tests/disk_init_runtime_support.py) has exactly two
changed lines: an optional `frame_dumper` parameter and selection between the
existing default dumper and an explicitly supplied callback. A byte-for-byte
inverse comparison verifies that the rest of the runner is unchanged.

The callback uses only read-only physical dumps. QMP stops, reads and quits
the VM; it never changes guest registers or memory. All application memory
accesses are ordinary instructions in the disk-loaded user program. The
kernel receives no test quota, completion service or permission-test token.

## Actual fault scenarios

Each program first maps three read/write, non-executable pages in the
existing anonymous window, checks every qword for zero, writes a full-page
pattern, and rereads the pattern. It then protects the middle page and saves
the complete successful return before attempting one access.

| Program | Protection | Access after protection | Required fault |
| --- | --- | --- | --- |
| `write-ro` | Read-only | Read the complete retained pattern, then attempt a differing eight-byte store | Vector 14, error 7: present, write, user |
| `read-none` | NONE, with ownership retained | Attempt an eight-byte read | Vector 14, error 4: nonpresent, read, user |

The access is at `0x40201120`, offset `0x120` within the middle page. It is
aligned and wholly inside that page. Both programs run on PC and Q35, giving
four separately observed faults with the exact expected CR2 and linked RIP.
The programs each complete one `mmap` and one `mprotect`; the fault is a
subsequent user instruction, not a syscall error or an incomplete return.

The observation requires the two complete 160-byte return records, the
authored pre-fault token, and an untouched marker immediately after the
faulting instruction. A fault during setup cannot satisfy these checks. If
the forbidden instruction completes, its following marker is set and the
program pauses without the required diagnosed stop. The attempted RO store
differs in every bit from the retained qword, so a write cannot be hidden by
an unchanged expected value.

## Nine real owners at the observed boundary

The previous successful permission-lifecycle programs ended with an empty
anonymous book. These programs halt with three anonymous pages still live.
Their observation therefore derives an explicit nine-owner state from the
actual loader data and request history.

The independent model parses admitted firmware rows and modules, reconstructs
the original PMM pool, derives the six-frame initial claim, and applies the
two authored VM requests. It predicts physical addresses before consulting
native claim receipts, PMM metadata, ownership slots or PTE values. The
callback dumps the six initial frames and the three predicted anonymous
frames. The observer then compares the actual official metadata directly
with the independently constructed nine-owner image.

The expected final VM state has generation 3, active table A, two publications,
three live anonymous slots and the initial-claim free count minus three.
The last published result is zero for protection of slot 1 over one page.
The page fault leaves that state intact. The actual 4,096-byte metadata image,
544-byte book, 128-byte state and both 4,096-byte anonymous tables must match.
The original 12,288-byte pool work and 12,288-byte six-frame claim are also
compared completely, including their retained packets and staging bytes.

An owned NONE leaf remains an allocated page. Its PTE is nonpresent while its
physical address remains in the book and PMM owner set. The active permissions
are RW/RO/RW or RW/NONE/RW; the inactive table retains the three preceding RW
leaves. All other anonymous entries must be exactly zero. The observer never
feeds fabricated six-owner metadata to the earlier PMM observer and never
substitutes the linker symbol table.

Full-page stores before protection establish accessed/dirty history. Expected
present entries permit only the existing hardware A/D allowances. An owned
nonpresent entry is compared in full, including its independently predicted
retained A/D bits. No A/D mask is applied to an unowned or absent empty slot.
The full original 24,576-byte paging slab is checked too, including the absent
retired loader aliases and the independently expected active anonymous parent.

All nine physical frames are compared byte for byte at the halt. The failed
RO store leaves the complete anonymous pattern unchanged; the NONE page's
complete physical contents are read externally without making its user PTE
present. Initial code, data and stack frames retain their independently
expected contents, including the two saved return records and fault markers.

## Fault entry and native stop evidence

The existing vector-14 trap path normalizes the CPU fault frame and saves the
raw record. Its existing assembly coordination calls the native HIA stop
reporter and reaches the established halt loop. This increment adds no trap
gate, fault handler, exception recovery or reporting code to the image.

Every case checks the independent QEMU exception record against authored
register values, user selectors, original RSP, fault instruction and expected
CR2. It also checks the full 176-byte normalized IST frame, 256-byte raw fault
record, control-register fields and zero unused tail. Saved fault RFLAGS are
`0x10202`, while the authored pre-fault user flags are `0x202`.

All 256 IDT gates, the GDT and TSS, vector 14's private IST1, the reporter's
aligned wrapper stack, preserved callee-saved registers and the exact halt
location are compared. The complete runtime diagnostic state contains two
captures, two returns, phase 15 and the expected packed vector/error status.
Each case has one successful native stop-report call and exactly 66 bytes of
the expected diagnostic output. Kernel IF and DF are clear at the halt.

IRQ0 evidence is kept separate from page faults. Across the four boots,
eight hardware markers, eight CPL3 IRQ event records and the retained timer
counts agree. The independent replay additionally reconciles each last IRQ
frame with its hardware event using the existing narrowly scoped pinned-QEMU
RF rule. These IRQ observations do not add page faults or syscall returns to
the campaign totals.

## Measured results and model counts

The following totals belong only to the four new permission-fault boots:

| Measure | Result | Evidence |
| --- | ---: | --- |
| Actual boots | 4 | PC/Q35, both access cases |
| Syscall captures / completed returns | 8 / 8 | Complete runtime counters and saved user returns |
| Delivered page faults | 4 | Two error-7 and two error-4 hardware events |
| Native stop reports / exact debug bytes | 4 / 264 | Complete call-state and output comparisons |
| Retained owners per boot | 9 | Six initial plus three anonymous, actual full metadata |
| Returned register bytes | 1,280 | Eight complete 160-byte records |
| Raw fault / normalized IST bytes | 1,024 / 704 | Complete records and original fault stacks |
| Final VM publication bytes | 51,840 | Metadata, state, book and both anonymous tables |
| Initial / anonymous frame bytes | 98,304 / 49,152 | Every byte of all nine frames per boot |
| Original paging-slab bytes | 98,304 | All 3,072 entries per boot |
| Original pool and claim bytes | 98,304 | Both complete immutable 12,288-byte roots per boot |
| Full-page zero checks / pattern writes / pattern reads | 12 / 12 / 14 | Actual user loops and saved check records |
| Zero / pattern qwords read | 6,144 / 7,168 | Non-cancelling OR checks over complete pages |

The independent history predicts 12 allocations, zero releases, four
protection transactions and eight publications. These are model counts,
reconciled with actual return values, final ownership and generation; provider
calls are not individually instrumented. Private VM scratch and intermediate
official publications are not observed during these boots.

The saved-evidence replay passes independently. It reconstructs the loader
and nine-owner expectations, compares the physical frames and hardware/raw
fault records, rechecks the native-text bindings in both ELF encodings, and
rereads all 938 artifact members. Replay adds no guest boots, native calls or
QMP operations.

## Default-hook regressions and increment accounting

The default `frame_dumper=None` path is exercised separately after the shared
hook addition:

| Campaign | New boots | Actual captures | Completed returns | Permission faults |
| --- | ---: | ---: | ---: | ---: |
| New RO/NONE fault campaign | 4 | 8 | 8 | 4 |
| Existing ordinary runtime matrix, default hook | 12 | 308 | 308 | 0 |
| Existing permission lifecycle, default hook | 4 | 140 | 140 | 0 |
| **This increment** | **20** | **456** | **456** | **4** |

All three campaigns pass on the same unchanged ELF. The sixteen default-hook
boots verify that the prior end-empty observers and normal lifecycle still
work. The previous increment's sixty boots remain in its earlier receipt;
they are not included again in these twenty boots or 456 call/return pairs.

## Exact evidence identities

The integration receipt supplies persistent paths and the full archive index.
The qualification reports and independent review have these SHA-256 values:

| Artifact | SHA-256 |
| --- | --- |
| Four permission-fault boots | `8446c952fb9078f52a4aa56a4543d74008bc5719516045dc0c107585897205ba` |
| Twelve ordinary default-hook boots | `217e6b435236d58d57c877102b02a0f080b5e0159e27dd2f5d8f56ad168f887a` |
| Four permission-lifecycle default-hook boots | `839273547fd8e72c5d326b6b0a58fd4b7f7a9931f82e679f6e04c92942994f8c` |
| Independent saved-evidence review | `de705fb44067adedd0b9c76098c776502c60d0bb42202864407b2194e4ab57d4` |
| New fault test source | `218750ddb7a66b9b0162e91b35c1c9ba2a8e3518dd114722eebc57bb0557011b` |
| Shared runner with optional read-only dump hook | `3614d27bb311c1342afe620ad80e83cbaac15e026d7b735fe65b9ff371aade8e` |

## Reproduction and limits

With the pinned compilers, QEMU and filesystem tools configured, the dedicated
target is:

```sh
make test-disk-init-mprotect-faults
```

`DISK_INIT_RUNTIME_OUTPUT`, `DISK_INIT_MPROTECT_FAULT_TEST_OUTPUT`, `QEMU` and
`QEMU_BINARY` select the runtime, new evidence directory, launcher and actual
binary. An already built runtime can be tested directly:

```sh
python3 -B tests/test_disk_init_mprotect_faults.py \
  --runtime-report /absolute/runtime/report.json \
  --qemu /absolute/qemu-launcher \
  --qemu-binary /absolute/qemu-system-x86_64 \
  --output /absolute/new-permission-fault-evidence
```

The test requires the full four-boot matrix and a fresh output directory. It
preserves CPU snapshots, physical dumps, QMP transcripts, disk inputs and
hardware logs. A timeout, unexpected vector, wrong error code, unmatched
CR2/RIP, incomplete setup or completed forbidden access fails qualification.

The result applies to the existing single-BSP runtime, 64-page anonymous
window, initial six-frame image and exclusive kernel ownership rules. It
does not qualify a recoverable page-fault path, signal delivery, syscall
restart, nested exceptions, general faultable usercopy, demand paging,
executable permission changes, process scheduling or SMP. The fault stops
the kernel with the anonymous owners retained. Whole-Linux acceptance remains
**HOLD**.
