# Boot progress in the 99-object disk runtime

The runtime v2 contract assigns the three remaining assembly phase publications
to the original ordinary HIA boot-progress object. Event 2 follows successful
memory admission, event 11 follows successful timer setup, and event 14 handles
the unexpected return from the original user-entry provider.

The existing import-prepare owner retains phase 4. Its call, source, native
object, status guards and following import arguments remain part of the exact
98-object predecessor. No event-4 progress call is inserted.

## Source custody and the explicit contract extension

The component source, component ABI, native builder, original host runner and
component documentation are byte-identical imports from
[commit e6627d5dd3b84d383c7e27587157c85d6e0fe327](https://github.com/TrillionniumFoundation/HeptaKernel/tree/e6627d5dd3b84d383c7e27587157c85d6e0fe327).
The source SHA-256 remains
`1f07bce2686a1ce1e1149a57bf22afa7ab8a14c0600ba70b6581a62f19b2e148`.

The original component documentation describes its earlier four-call integration
design. Its ABI still requires all four original boot boundaries to be bound,
and its standalone report still has `runtime_qualified=false`. The current
integration does not claim that original four-calls-to-one-export design.

`compatibility/disk-init-boot-progress-runtime-abi.json` is an explicit v2
integration contract. It binds three production progress calls and the retained
import-prepare call as four distinct boundary obligations. The v2 native wrapper
checks the complete component and retained phase-4 contracts against this
mapping. It preserves the legacy ABI instead of changing its all-four flag.

| Original boundary | Current owner | Production progress event | Publication and result |
| --- | --- | --- | --- |
| Successful memory admission | `native_disk_init_boot_progress` | 2 | Phase at byte 16 becomes 2; return 0 |
| Successful snapshot | `native_disk_init_import_prepare` | None | Phase becomes 4, then byte-56 counter wraps by one; return 0 |
| Successful timer setup | `native_disk_init_boot_progress` | 11 | Phase becomes 11, then byte-104 counter wraps by one; return 0 |
| Unexpected return from native user entry | `native_disk_init_boot_progress` | 14 | Phase becomes 14; return diagnostic 1 |

Both the original event-4 implementation and retained import preparation check
the exact 512-byte length before any payload access. Their phase offset, value,
counter offset, full 64-bit wrap, phase-before-counter order, zero result,
minus-22 shape refusal, and preserved regions are identical. Both preserve the
other 496 bytes: `(0,16)`, `(24,32)` and `(64,448)`. A refused shape preserves the
complete root. Event admission is a property of the generic progress interface;
the retained import owner has a single implicit phase-4 operation.

The existing import binder checks the actual snapshot call and full-width zero
guard, import-prepare pointer/length and full-width zero guard, all original
35 import-argument bytes, the original import call and its full-width guard.
This establishes the same successful-snapshot boundary and order. It does not
count inherited phase-4 evidence as a new progress call or native execution.

## Actual production transport

Each new site reloads the original runtime pointer, its 512-byte length and its
full-width constant event. Both ELF64 and ELF32 must contain the exact 17
argument bytes and five-byte direct call. Events 2 and 11 use a full-width RAX
zero test with the original fatal destination. The next PMM/start arguments or
initial user-frame pointer are reloaded after the progress call, so caller-saved
register clobbers cannot change the original provider arguments.

Event 14 retains the original unconditional fatal path. The HIA function
produces the original constant diagnostic one, and assembly jumps directly to
the fatal sink without replacing RAX. Its host return is an ordinary native
return; an architectural user return is not claimed.

The top-level caller inventory has 29 individually bound sites and 27 distinct
exports. The progress export occurs exactly three times. Every previous export,
including import preparation, retains its single original call. The former
assembly `PHASE` macro and all three remaining phase stores are removed.

## Original roots, object prefix and metadata

The only progress view is the existing mutable 512-byte `exec_fetch_context`,
which aliases `runtime_state`. It must have exactly one readable/writable,
non-executable load owner and remain outside the boot, fault, syscall and IRQ
stacks. The integration allocates no new resident root or physical reservation.

The native wrapper binds the exact callback-dispatch predecessor report and
retains all 98 object paths, object digests, complete text and metadata as an
ordered prefix. It appends one original progress object with one ABI record and
zero external relocations. The closed ordinary graph uses the unchanged native
24-object admission gate. Compiler identities and qualification reports remain
the same 12 profiles.

The three bootcall metadata contributors remain the original objects at indices
91, 92 and 93. Their 2656 bytes, eight records and five external call sites remain
unchanged. Both final ELF encodings bind the complete 99-object inventory.

## Validation scope

The original host campaign continues to test all four component API events,
including event 4. It is retained unchanged: 1239 ordinary returns, 47 protected
refusals and one isolated expected fault are its prescribed 1287 native entries.
Those counts describe the standalone component campaign and do not add guest
or production progress calls.

The actual imported component run is retained in
`validation/native-disk-init-boot-progress-import-20261219/`: its complete
772-file archive was reread member by member, and the independent readback
authenticated all 1287 entries without adding native or guest executions. This
receipt covers the standalone import; it is not the later 99-object image gate.

The v2 runtime binding campaign checks the three actual progress sites, the
retained phase-4 boundary, exact export multiplicity, provider argument reloads,
full-width status tests, event-14 result transport, original root containment and
the complete native object and ABI. It has 136 distinct rejection controls,
including direct changes to both copied final ELF encodings. Changed executable
bytes are parsed by the specific binders; the original whole-file digest is not
used to short-circuit those controls. The changed copies are never executed.

The measured standalone progress export uses 2552 bytes and 2560 bytes including
one CALL return address. This is not the complete runtime bound. The full image
must still prove all reachable calls under the original policy:
`3 * maximum_live_stack_debt + 4096 <= 65536`. The existing independent fault,
syscall and callback-completion stack proofs remain required. Sequential
component bounds are not added together to invent a new whole-runtime maximum.

Source import, standalone host PASS, runtime instruction binding and actual
guest execution are separate evidence stages. Full Linux acceptance remains
HOLD until its remaining requirements are independently closed.
