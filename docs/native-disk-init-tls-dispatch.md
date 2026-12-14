# Actual TLS dispatcher source and runtime boundary

This checkpoint authors the actual SET/GET call chain around the existing
canonical arch-prctl planner. It does not replace the original hardware
terminal with a result scalar or a second private plan. The independent
tlscall compiler, the new caller object, physical bindings and default158
guest path have not yet been qualified. The previously qualified snapshot
and SET objects remain provenance for their own components only.

The source is `src/disk_init_tls_dispatch.hepta`; its exact public shapes,
imports, byte layout and source digest are in
`compatibility/disk-init-tls-dispatch-abi.json`. It uses four exports and six
imports, hence ten expected contract9 records and seven external call sites.
Two sites call the original snapshot, one during registration and one for
each recognized request. These are authored counts, not native observations.

## Preserve the real captured frame

The runtime98 capture frame is not the custom frame used by the separate
task-pair experiment. The source follows the original `uc_frame_adapter`:

| Field | Byte offset in raw160 |
| --- | ---: |
| Original syscall number / returned RAX |112|
| First argument, arch-prctl option / RDI |72|
| Second argument, value or copyout pointer / RSI |80|
| RCX |96|
| R11 |32|
| RIP / CS / RFLAGS / RSP / SS |120 /128 /136 /144 /152|

The original capture pushes RAX,RBX,RCX,RDX,RSI,RDI,RBP,R8..R15.
Consequently raw104 is RBX and raw64 is RBP. The adapter copies them to
saved8/16; those are saved-register positions, not Linux argument numbers.
Its saved24/32 are the actual RDI/RSI arguments. The original exit path reads
saved24, and the usercopy path reads raw80 for its buffer.

Exact shapes are checked before any payload read. A handled request also
retains the original frame admission: CS67, SS59, RIP and RSP in
[4096,2^47), required RFLAGS514 with allowed mask2428887, RCX equal to RIP
and R11 equal to RFLAGS. This matters because a handled158 does not run the
old bridge's adapter. The original callback/capture must still prove these
are the actual protected frame bytes.

The low32 syscall number and low32 option choose behavior, matching the
existing planner contract; their full u64 values remain stored. Known
options4097 through4100 use the new TLS route. Other numbers and unknown
options return1 to the original bridge. Their Linux compatibility remains
HOLD; routing four known options does not qualify every arch-prctl operation.
A return0 means handled. Every other
full-width return is an internal refusal that must reach the original fatal
path rather than becoming a Linux success.

The source stores the entry's full number, RIP, RSP, first two arguments,
RFLAGS and image binding in protected owner memory. This record is not
populated from the separate task-pair registry. Non-TLS delegations do not
allocate a TLS invocation serial.

## Actual SET chain

A recognized invocation reserves a nonwrapping protected serial, calls the
actual original snapshot into32 bytes, and then calls the unchanged planner
and readonly validator on the original request16/snapshot32/plan160 shapes.
The current full provider returns must be zero. The invocation binding is
checked before a plan result can be used.

A planned Linux refusal, such as an out-of-range SET base, completes with that
full Linux error and no SET terminal call. Otherwise action1 or2 marks the
invocation INFLIGHT and calls the complete original
`native_x86_tls_set_commit` object. No helper writes an MSR, loads a segment
selector or emits raw privileged instructions in this caller.

Success requires the current terminal result0, receipt version1, APPLIED
phase2, status0, option/MSR/desired matching the immutable plan, all four
before and after words matching that plan, and both receipt active-kernel-GS
values equal to the protected expected descriptor. All16 receipt words are
checked, not just its phase. The current serial, identity and raw request
must still match. The cache then receives the plan's after tuple, the serial
is consumed, and raw RAX receives Linux0 last.

The original terminal's source and complete native metadata/text must be
preserved. Contract9 is not an ordinary native-prelink gate and cannot
relabel contract7/8 or the original kernel usercopy export as ordinary code.
The new mixed graph needs explicit full-provider custody and exact relocated
target checks. The independent tlscall producer's released qualification is
also a prerequisite; this source does not manufacture its lock.

## Actual GET copyout

GET takes the full u64 FS or inactive-user-GS value from the validated plan.
The plan must request exactly eight bytes. There are two existing destinations:

1. The legacy runtime COPY view is a physically bound mutbuf4096 at0x600000.
   A destination from0x600000 through0x600ff8 admits an actual eight-byte write
   through that view. Surrounding bytes remain unchanged.
2. Other destinations go through the original usercopy planner on the full
   existing owner snapshot, direction TO_USER, count8 and its original
   192-byte plan. A current -EFAULT or prefix shorter than8 completes with
   Linux -14 before invoking a transfer. A full prefix8 permits staging the
   value in the first eight bytes of the existing copy stage and then calling
   the actual original privileged usercopy transfer. Its current full return
   must be exactly8.

The second route preserves the original initial/anonymous windows, page
ownership, generations, PTE admission and CR3 checks. It does not disguise a
new heap range as anonymous pages or infer a physical copy from an external
zero outcome. A transfer integrity failure is retained as a full protected
diagnostic and refuses the kernel continuation; no hardware rollback is
claimed. This bounded copyout does not claim arbitrary Linux address-space
coverage or fault recovery.

No additional payload access occurs for a short public root. All source
authoring and future ordinary control examples must use fully allocated valid
buffers and normal returns. There are no new protected-memory probes,
deliberate faults or modified privileged machine-code tests in this work.

## Completion and immutable plans

After either route, the proposed callback must pass the actual original
bridge u32 result to `native_disk_init_tls_complete`. For a handled TLS
operation it passes0, but that scalar alone is insufficient: completion
requires the current consumed serial, bound boot identity, matching captured
arguments and return frame, and raw RAX equal to the stored completed Linux
result. The process must remain live. Only then is the delegation cleared.

A normally delegated call keeps the original Linux result. A negative errno
with bridge status0 is distinct from a nonzero internal bridge status.
Original exit statuses16/18 require the original process exit/cleanup record
before retiring the owner. Other bridge errors retain their original u32 for
the old NONBLOCK cleanup and error path; the owner is marked FAILED so it
cannot authorize a later invocation. For delegated execve59/execveat322,
only the complete u64 encodings of -4095 through -1 are admitted as original
Linux errors. Every other return is an internal refusal; none supplies proof
of successful exec or permits an image-epoch change.

The canonical20-word plan is never changed after validation. In particular,
hardware_pending and copyout_pending may remain1 after the separate protected
invocation has been consumed. Completion does not rerun the old validator
against a modified snapshot or edited plan and call it the original proof.
The synchronous physical caller must exclude concurrent mutation of the
request, plan, frame, identity and mapping state.

## Proposed callback wiring, not yet applied

The existing98 assembly is preserved in this checkpoint. The required
integration order is:

- After the original callback observation succeeds, enter the TLS owner using
  the actual protected context and opaque LEA of the original GS descriptor.
- Run the original NONBLOCK begin.
- Call the TLS dispatcher with the original three bridge roots. Only result1
  invokes the original bridge; result0 supplies a handled bridge result0.
- Retain that original u32 result in a callback-saved register, call the new
  completion hook, and require its complete u64 to be zero.
- Pass the retained original u32 to the unchanged NONBLOCK end and retain all
  original exit/error decisions.
- On normal completion call the original callback-finish owner, then reload
  the protected captured-frame pointer into RAX before the original unwind
  and RET.

The exact six/five/three-word public argument transport and full-width guards
need machine-text binding, not a label count. The new owner interval must be
excluded from all user mappings, original owners and four active stacks.
Every original provider must preserve it except this owner. The opaque active
GS key requires its actual symbol and original SWAPGS/descriptor history;
range checks alone do not establish GS authority.

Each new synchronous callback call contributes 224 +8 +its bound transitive
callee peak. Sequential peaks are maximized rather than added. The fixed
262144-byte syscall stack and3x+4096 policy are unchanged. No numeric whole
image stack result has been inferred from the separately qualified terminal.

Existing default guest oracles that compare the context tail to all zeros
will need an explicit, independently predicted protected-owner state. They
must continue checking every byte, not mask the new region or drop the old
93/97/98 matrix. A newly observed owner magic does not itself qualify this
path or replace the whole-image proof.

## Verification status

Static JS string/signature inspection found32 functions,111 blocks and1098
operation lines, with274 declared calls, no duplicate SSA names, no unknown
call or branch targets, no argument/result signature mismatches and no missing
declared call effects. It did not interpret HIA, run the authoring generator,
compile an object, execute a subject or boot a guest.

Native compiler reproduction, full mixed-contract linkage, physical
containment, fixed stack proof, normal hardware GET/SET behavior, original
runtime regression tests and default158 remain pending. Full Linux acceptance
is HOLD.
