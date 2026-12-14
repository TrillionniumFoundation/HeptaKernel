# Isolated TLS-call borrowed-view compiler draft

This source checkpoint adds an independent caller profile to the runtime98
candidate at `4ae54efdf34ccb95401f1f1810d31331fe3efb00`. It has not been
authored into HIA, compiled, rebuilt, loaded or executed. No release lock exists,
and no default syscall 158 or complete runtime qualification is claimed.

The separate producer is necessary because the qualified kernel-TLS producer
already uses 2,023 of its 2,048 blocks. This profile reuses the ordinary
borrowed-view compiler machinery; it does not add more operations to that
producer or increase any existing capacity.

## Exact external boundary

The header is `hepta.hia.program.tlscall.v1`. Its own metadata is
`.hia.tcabi`, magic `HIATLC01`, contract 9. The compiler header is
`hepta.hia.tlscall-compiler.v1`. Public buffers retain the existing adjacent
pointer/length representation; all public parameters together must fit the six
SysV integer argument words. Returned values remain zero or one scalar.

| Privileged import | Parameter type codes | Result | Effects | Transport words |
| --- | --- | --- | --- | --- |
| `native_x86_tls_snapshot` | 7 | 1 | 28 | 2 |
| `native_x86_tls_set_commit` | 6, 7, 3, 1 | 1 | 62 | 6 |
| `native_disk_init_usercopy` | 6, 6, 7 | 1 | 30 | 6 |

The payload keeps ordinary disjoint byte operations. It gains neither hardware
operations nor address extraction. The new `atomic` effect token is accepted
only in this new payload mode, as is `privilege`. An imported function with
either bit must match one of the three complete signatures above. In
particular, naming an ordinary function while assigning it atomic effects is
rejected. Every component must independently supply its exact expected import
and export inventory to the structural observer.

The original snapshot remains contract 7, and the original SET terminal remains
contract 8. The usercopy terminal retains its original kernel-TLB object and
six-word pointer/length calling transport. This metadata observer alone does not
prove those providers, physical backing, the active GS domain, or task identity.
A consuming builder must bind each entire original object and metadata, all
linked text, every actual call target, and the borrowed physical views.

This is not an ordinary `.hia.abi` graph admission. The existing gate and its
capacity 24 are unchanged. The observer deliberately reports
`native_prelink_gate: false` and retains strict whole-section equality for its
single caller object.

## Source isolation and retained rules

`tools/hia_tlscall_overlay.py` reuses the existing VM-view authoring function
under a temporary authoring configuration. It adds a profile-scoped effect
parser branch and replaces only this profile's exact import admission and
metadata contract. It does not write or replace any old module or native
object.

The unchanged source anchors are:

| Source | Git blob |
| --- | --- |
| `tools/hia_vm_views_overlay.py` | `2e070db2beb39ae3cb7757adc8e79e5ca92041ad` |
| `tools/hia_link_disjoint_overlay.py` | `53524b17d126dce551c69d81f4610210a2629d6a` |
| Existing bootcall authoring pattern | `2acbd4a5fce0e9d2cc57273c47a0ebddca51c102` |

The new compiler cap is 192 functions, 2,048 blocks and 11,000 instructions.
Its source must still fit 1 MiB and its private workspace 2 MiB. Old modes keep
their own original caps. No new shape count is asserted before actual authoring.

Literal sibling-view disjointness, range guards, loan termination, the ban on
returning derived views, scalar widths, all direct-call effect checks and the
ordinary compiler's frame accounting remain in the reused source. Qualification
must measure the emitted source and exercise the original native validation
paths; source inspection cannot substitute for that result.

The planned release lock lives below `compatibility/hia-tlscall/`, avoiding
the root-level old lock glob. It must be captured from a successful native
candidate, then reproduced in strict released mode. Existing locks must not be
updated, excluded or weakened to accommodate this profile.

## Actual initialization boundary

The runtime98 GS initializer reads MSRs 0xc0000101 and 0xc0000102 and requires
both zero before installing the kernel descriptor in 0xc0000102. Before the
first user entry the active GS domain therefore remains the user domain.
Calling the snapshot under a kernel-GS-active assumption at that boot location
would be invalid.

The original syscall capture performs the actual SWAPGS and selects the
protected syscall stack before calling `syscall_callback`. A protected
boot-singleton TLS owner can therefore be registered from a successful actual
snapshot at that first admitted callback, with registration state separate from
user-controlled raw registers. This is an implementation boundary to bind in the
next source stage, not an already implemented default task registry.

The existing process record occupies context [79,280, 79,312), and NONBLOCK owns
[119,040, 119,200). The proposed new TLS region starts at 119,200, subject to a
complete original-provider preservation and physical exclusion proof. This
checkpoint does not allocate it or change the assembly.

Canonical arch-prctl plans remain immutable 160-byte records. A later caller
must keep task/cache authority and invocation consumption in a distinct
protected state, call the actual snapshot/SET/usercopy providers, and authorize
completion only from this invocation's full returned result. An old APPLIED
receipt surviving refusal is never permission to complete a new request.

The initial scope remains a single live boot owner. Exec reset, exit
invalidation, incarnation/slot reuse, scheduling and migration must receive
their own real caller bindings before they can be claimed. A callback count or
the two-task experiment's dispatch epoch is not a task incarnation.

## Qualification still required

Before this caller producer is used, the qualification program must establish
four identical native compiler generations, exact retained old behavior,
precise privileged-import refusals, complete source custody and ordinary
allocated-buffer transport. Any host terminal doubles must be explicitly
identified as arithmetic observers; no actual privileged provider may be
loaded there.

The later runtime must preserve all runtime98 objects and tests, prove every
new synchronous stack peak under the existing fixed budgets, preserve normal
callback frame-pointer reload and return, and separately verify the live task
and GS-domain assumptions. This draft records zero native compiler executions,
zero subjects, zero privileged operations and zero guest boots.
