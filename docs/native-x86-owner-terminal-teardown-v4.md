# Native SIDT admission before terminal detachment, v4

This version brings the loaded-IDTR admission into HIA. The new native export
reads the actual IDTR through SIDT before calling the unchanged v3 detachment
function, and repeats that native observation after successful detachment.
The explicit architectural control-stack pivot remains a caller action.

The original 36 HIA bodies, 110,571-byte internal core and 16 public wrapper
ABIs are preserved. The locked b19 compiler already supports `x86.idtr.store`;
the change requires no compiler modification. The new public f36 export is
`hia_owner_terminal_detach_idtr_v4(reg, irq, ud, callback, failure, scratch)`.
Its private f37 helper validates the scratch region and actual IDTR.

## Native ownership and admission

The complete prior BSS ends at CR3+211280. The new 16-byte scratch allocation
is at CR3+211296, aligned to 16 bytes, with fixed guards at CR3+211280 and
CR3+211312. It follows every prior task, registration, control-stack and
observation allocation. The image binder verifies these physical offsets.

Before SIDT, f37 requires IF=0, an aligned CR3 within the admitted fixture
domain, the exact scratch address, intact guards and six zero padding bytes.
SIDT writes ten descriptor bytes in this independent observation allocation.
The helper checks the complete 64-bit IDTR base and 16-bit limit against
CR3+0x4000 and 4095, then rechecks the guards, padding, IF and CR3. The actual
SIDT instruction, its RDX destination, private stack frame and full-width
result are bound by the reader.

| Path | Private admission | Original f32 | Public result |
| --- | --- | --- | --- |
| Scratch aliases the active IDT | Refuses before SIDT | Does not execute | 1 |
| Loaded IDTR has limit 4094 | SIDT observes mismatch | Does not execute | 1 |
| Correct IDTR, wrong callback | Pre-admission passes | Refuses unchanged routes | 1 |
| Correct IDTR and routes | Pre-admission passes | Detaches all routes | 0 after a successful post-SIDT admission |
| Original f32 partial failure or failed post-admission | Quarantine | May already have changed routes | 2 |

Precondition refusal preserves the route table and held lease. The SIDT
observation allocation may change. This is deliberately narrower than a
claim that no memory writes occur. The original f32 still performs complete
gate preflight, dispatch and gate CAS, quiet admission, epoch/generation
checks and full post-write verification.

## Versioned caller and independent observation

The caller is an exact five-span derivative of the frozen v3 fixture. Its
inverse restores every original byte, and all new storage is appended. Two
explicit fault stimuli run on the separate control stack: a scratch pointer
that aliases the IDT, then a temporary LIDT with the same base and limit 4094.
The fixture restores the original IDTR before the retained wrong-callback
and healthy paths. Those two former f32 public calls now enter f36 with the
sixth scratch argument.

The trace must contain four f36 exports, five f37 admission calls and four
actual SIDT instructions per boot. The alias refusal must contain no SIDT.
The IDTR mismatch must contain no f32 entry. The healthy path must contain
the original f32 private body followed by the post-SIDT call. Every private
argument/return bank, stack level, public argument and result is checked.
The actual CPU IDTR dump and the complete retained descriptor bytes agree.
Both refusal stimuli preserve all 4096 original gate bytes and epoch 3.

The frozen v2 IRQ/release reader receives every prior boundary unchanged.
New native transactions are retained separately with actual execution
credit. The narrow existing stopped-TB adapter still assigns zero credit
only to proven unexecuted notifications. Original v3 source quiesce and
physical observation checks remain in force. No prior evidence file is
rewritten or promoted to a different implementation.

The fixed profile is PC and Q35, qemu64, one BSP, 64MiB and
`-icount shift=3,align=off,sleep=off`. Signed QEMU qualification and canonical
runtime roles, exact commands and sources, complete native objects, QMP
wire/decoded journals, raw CPU/interrupt traces and full physical dumps are
retained. A saved replay adds no executions.

## Run

```sh
python3 tests/test_x86_owner_terminal_teardown_evidence_v4.py -v
python3 tests/test_x86_owner_terminal_teardown_v4.py \
  --native-report /absolute/path/terminal-teardown-native-v4/report.json -v
python3 tests/test_x86_owner_terminal_teardown_qemu_v4.py \
  --owner-report /absolute/path/owner-native/report.json \
  --rf-compiler-dir /absolute/path/kernel-rf-compiler \
  --idtr-report /absolute/path/terminal-teardown-native-v4/report.json \
  --qemu-report /absolute/path/qualified-qemu/report.json \
  --output /absolute/path/fresh-native-idtr-run
python3 tests/test_x86_owner_terminal_teardown_qemu_v4.py \
  --verify-report /absolute/path/fresh-native-idtr-run/report.json
```

Native compilation reports honestly retain zero guest/native execution
credit. Live SIDT qualification belongs to the actual guest report. Full
Linux acceptance, physical reclamation, SMP, production adoption and native
ownership of the stack pivot remain unclaimed.
