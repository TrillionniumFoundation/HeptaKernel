# Default-frame wait4 for the closed single-process image

The optional `native_disk_init_wait4_nochild_frame` adds syscall 61 to the raw160
default frame. Its separately constructed image retains all 101 original native
objects and appends the new User-view caller. Production still selects runtime101.

## Linux behavior and ownership

The builder binds the complete 554-file original runtime source domain, one-BSP
initial-process ownership and the original linked objects. This closed image
creates no child processes. Caller-provided flags or empty buffers cannot prove
that premise. A future child-capable graph needs a different owner and cannot
reuse this admission.

The new entry uses the low 32 bits of the syscall number, PID selector and options.
It preserves x32 and sign bits inside that low word. The full register contents
remain in the captured frame. Under the bound no-child premise:

| Request | Linux result |
| --- | --- |
| Unsupported low32 option bit | `-EINVAL` |
| Valid options and PID selector `INT_MIN` | `-ESRCH` |
| Other valid selector/options, including `WNOHANG` | `-ECHILD` |

Status and rusage pointers remain opaque: Linux stores those outputs only after
a positive child result. Legal options are `WNOHANG`, `WUNTRACED`, `WCONTINUED`,
`__WNOTHREAD`, `__WALL` and `__WCLONE`. Invalid options precede the `INT_MIN` check.
The ABI pins `kernel/exit.c` at Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, with exact blob and SHA-256 identities.

Non-61 requests reach the complete predecessor before any candidate write. Roots
remain exactly raw160, user4096 and context122880. Process-state refusal preserves
every byte. Capture refusal retains the original adapter's behavior: its 16-byte
request is cleared before frame validation. Successful wait4 changes only the raw
result word and saved-register/request interval; the entire user page is unchanged.

## Build and validation

The deterministic author retains an exact inverse of the original complete caller
and frame adapter. The compiler's privileged-import policy is unchanged. Two native
compiler invocations must produce the same 20-record, 35-relocation object.

Image construction invokes the original runtime verifier, binds all provider text,
resolves declared relocations, checks the observer's single callback replacement,
and separates the new User-view metadata. Complete boot, fault, syscall/exit and
callback stack policies retain their original capacities. Compilation alone does
not qualify execution.

The host harness loads the verified 102-object graph and compares complete roots
and guards for 2,380 independently predicted wait4 cases. It then compares ordinary
delegation and early refusals with the original machine-code predecessor, including
x32 and negative low32 aliases of 61. Privileged paths use real retained providers
in the separate guest campaign.

The planned guest campaign has seven wait4 workloads with 212 requests, 28 retained
syscall regression guests and six process-exit guests across PC and Q35: 41 boots
on the same candidate image. Saved verification repeats complete original memory
observers without adding guest execution. These remain planned counts until a
complete PASS report is retained.

## Explicit entry points

The main Makefile includes [`tools/disk_init_wait4_nochild.mk`](../tools/disk_init_wait4_nochild.mk):

```sh
make check-disk-init-wait4-nochild-source
make test-disk-init-wait4-nochild-linux-reference
make verify-disk-init-wait4-nochild-linux-reference
make build-disk-init-wait4-nochild-frame
make verify-disk-init-wait4-nochild-frame
make build-disk-init-wait4-nochild-image
make verify-disk-init-wait4-nochild-image
make test-disk-init-wait4-nochild-native
make verify-disk-init-wait4-nochild-native
make test-disk-init-wait4-nochild-guest
make verify-disk-init-wait4-nochild-guest
```

Set the User-view compiler directory, baseline repository/report, qualified
QEMU/tool report and fresh output paths explicitly. Stages have no implicit rebuild
prerequisites and refuse existing output directories. Each receipt retains its
actual source and object identities. See the
[compilation checkpoint](../validation/native-disk-init-wait4-nochild-20261222/README.md).

The separate Linux reference records every raw request/result on the running host.
It binds the complete retained pinned `kernel/exit.c` source and checks the empty
child premise with two non-reaping waitid calls. This reference has its own host
kernel/version attribution; it supplies no HIA or pinned-kernel execution credit.
The guest runner selects Python, binutils and e2fsprogs only from the image/tool
receipts, verifies every command resolution, and preserves that exact environment
in saved-result verification. Portable qualified tools are supported explicitly.

Child-event waiting, blocking/wakeup, rusage production, arbitrary user copyout,
fork/clone, teardown and default promotion retain separate integration requirements.
Full Linux acceptance remains **HOLD**.
