# Actual CPL3 retained-task TLS capture — 2026-12-21

The new ordinary HIA capture-binding export joins the unchanged six-object TLS
graph. The graph passes the original seven-object / 24-record / ten-call gate.
The fixed guest image connects it to the original qualified HIA SYSCALL capture,
GS setup, MSR setup and user-entry terminals. No raw instruction or old lock was
rewritten. The four raw terminals remain separately qualified.

## This execution

- 156 actual ordinary host calls: 27 accepted data controls and 129 refusals.
  Full saved records, 87,360 backing bytes and 59,904 guard bytes reread.
  Host authenticated-task-origin credit is zero.
- Two fresh normal PC/Q35 guests: 22 actual CPL3 SYSCALL captures, 20 user
  returns, 16 applied SETs (eight FS and eight GS), four range denials and
  two final observer delegations. There are 16 successful generation advances.
- GS is installed before the next real SYSCALL sets FS. All active kernel-GS
  observations preserve the protected descriptor; the retained user GS survives
  reentry. Fourteen legal user FS reads and sixteen GS reads match mapped markers.
- Complete RO configuration pages, all 6,144 page-table entries and every
  configuration alias, CR0.WP, actual CR3, 92,160 root/backing/guard bytes,
  13,824 guard/spare bytes and 8,192 user-observation bytes are checked.
- The unchanged stack analyzer/policy requires 49,168 bytes for the native
  graph and 49,840 bytes including actual capture/callback transport, both below
  its fixed 65,536-byte gate. The actual syscall stack is 262,144 bytes.
- Thirty-one saved-byte/image corruption controls are rejected. They are
  verifier controls and do not receive host/guest or fault-probe credit.
- An independent fresh-process replay of author, native, host, transport and
  guest reports passed with zero new subject calls or boots.

The immutable configuration is established by this fixed ELF loader image,
with a separate supervisor RO+NX page, CR0.WP and no user/writable physical
alias. The ordinary API alone does not authenticate config/witness origin.
Single CPU, fixed CR3, retained task identity/epoch, kernel IF/DF clear and
normal user return conditions are the tested boundary. NMI, interrupt
delivery, nesting, scheduling, migration, arbitrary user TLS mutation,
postwrite recovery, production hardware and general Linux semantics are
unqualified. The production 101-object graph is unchanged; whole Linux HOLD.

## Complete retained evidence

The report gzip files are complete reports, the host JSONL gzip retains every
call, and the PC/Q35 binary captures retain every observed byte. The xz archive
contains every original raw/aliased object, admitted bundle, linked and boot
ELF, host library, command/output, copied input/model, qualified producer bytes,
and full prerequisite outputs. Each member and original file was reread and
hashed independently. The accompanying manifest and readback list every member.

Failed development runs are explicitly listed in publication.json and retained
in the capsule. Four initial guest attempts stopped before any boot; one PC
diagnostic reached the observations but failed its observer debug-exit. None
receives qualification credit. Final r6 ran two fresh guests and independently
passed all checks. The added existing-workflow step preserves all prior steps;
12 shell blocks pass bash -n. This is local/remote execution evidence, not a
claim that a newly published GitHub workflow has already run.
