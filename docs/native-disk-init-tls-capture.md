# Actual CPL3 capture and one retained-task TLS SET

This is a separately linked component qualification. It connects the existing
HIA arch_prctl SET adapter to actual CPL3 SYSCALL capture and return for one
retained task. It does not change the production 101-object runtime, the
two-task authority's zero-TLS restrictions, or the whole-Linux acceptance
ledger. Whole Linux remains **HOLD**.

## Implementation and source boundary

The new ordinary HIA export native_disk_init_tls_capture_binding has three
disjoint buffer roots of 112, 288 and 64 bytes. Its generated source and ABI
are reproduced by tools/author_disk_init_tls_capture_binding.py. It validates
the configured task ID, incarnation, CPU 0 and ownership epoch; exact current
CR3 and active kernel GS; fixed syscall-stack frame and callback addresses;
kernel IF/DF, CR0.WP/paging, CR4.PAE and prohibited FSGSBASE/PCID/LA57; EFER;
normal captured user-frame selectors/flags and mapped text/stack bounds; and
the retained owner generation. It publishes a 64-byte entry binding only
after every check. Bad shape/configuration returns -EINVAL; stale witness
returns -ESTALE; exhausted generation returns -EOVERFLOW. Refusals preserve
the complete output allocation.

The six previously published TLS objects remain byte-identical. The new
ordinary binding object joins them under the existing native prelink gate:
seven objects, 24 ABI records and ten external calls. The gate and its
capacity are unchanged. The unchanged raw capture, GS setup, syscall MSR
setup and user-entry terminals are compiled twice from their existing sources
using their original qualified producers. Those four terminals are qualified
separately; this test does not claim the TLS prelink gate admits their raw
profiles. All eleven complete native texts and the complete TLS metadata are
bound to the final ELF. Only declared TLS rel32 calls are relocated.

The ordinary binding function cannot authenticate the origin of arbitrary
buffers. Its host tests deliberately accept alternative, internally coherent
task data and credit **zero authenticated task origins**. The fixed guest
image supplies the protected origin described below. A later production
integration must establish an equivalent origin before using the binding.

## Protected origin and actual witness

A separate 4 KiB ELF load segment at physical 0x200000 contains the fixed task
configuration. It is read-only in the ELF and supervisor read-only, NX in the
actual page tables. The low and high aliases share the same read-only leaf.
CR0.WP is set. The complete six page-table pages are captured and independently
compared, allowing only architectural accessed/dirty changes where legal.
Every mapping of the configuration physical page is enumerated; no user or
writable alias is accepted.

User pages map only the dedicated code, observation data, stack, FS and GS
arenas. They do not alias the protected configuration, descriptor, syscall
stack or mutable HIA roots. The fixed callback uses exact image-bound LEA
arguments to the configuration, witness and binding allocations. No syscall
argument selects those pointers. The source, object, linked image, load
segments, symbols and argument instruction bytes are retained and reread.

The protected witness records actual CR3, active/inactive GS and FS MSRs,
selectors, frame and callback RSP, live kernel flags, CR0, CR4, EFER, and the
generation loaded from the same retained work root. It copies all 160 bytes
of the actual native-captured user frame. The HIA frame adapter then
independently compares the entry binding with the existing owner's identity
and generation before invoking the original owned SET coordinator. The
bootstrap owner seed names the future kernel descriptor; initialization
happens while both GS bases are still zero, before the original HIA GS setup
installs the descriptor as the inactive kernel base.

LSTAR is the high alias of the unchanged native HIA capture export. The
assembly fixture contains no fallback SYSCALL capture, SWAPGS, IRET/SYSRET,
TLS write or frame-RAX publication. Original HIA setup installs STAR, FMASK,
LSTAR and EFER. Original HIA user-entry performs the initial privilege
transition. The native capture supplies the entry frame and validates the
returned frame. Successful HIA completion changes only its RAX field.

This authority is specific to the fixed loader image and one retained task.
It is not an authentication claim about arbitrary callers or untrusted
kernel code. Boot transport, witness sampling, independent observation and
user stimulus remain GNU assembly.

## Actual user sequence and observations

Both pc and q35 run with one emulated CPU. Each required execution includes
eleven actual CPL3 SYSCALL entries and ten user returns:

1. SET_GS to a mapped GS page, then a legal GS-relative read.
2. A second actual SYSCALL sets FS and reads both mapped FS/GS values.
3. A high-word syscall number and option exercise the existing low-32-bit
   selection behavior.
4. Repeating the same GS base still advances the owner generation.
5. A Linux range denial preserves hardware and returns -EPERM.
6. Zero GS and zero FS cases clear their selected base; zero bases are not
   dereferenced by the user stimulus.
7. Later mapped GS/FS writes are read from CPL3.
8. A second range denial preserves the installed bases.
9. The final syscall number 60 exercises delegation and terminates the
   observer. It is not a claim that the Linux exit implementation ran.

The checker requires eight applied SETs per machine, four FS and four GS;
two range denials; one delegation; eight generation advances; and one
unchanged-base applied call. It checks active kernel GS on every entry and
before/after each owned operation, including the reentry following the first
GS write. Every user return records all 15 GPRs, RSP, flags, selectors and
legal FS/GS reads before stimulus scratch operations. The entire user
observation page is compared.

All before/after backing and guards of the witness, binding and retained work
roots, every full raw frame, original native text before/after execution,
the immutable configuration page, complete page tables and boot initialization
record are retained. Independent Python models predict every byte affected
by initialization, binding, admission, owner state, hardware receipt and
frame completion. Saved-byte corruption controls exercise capture, config,
mapping permissions, aliases, generation, user observations, text and exact
binding call-site rejection without extra subject calls or guest boots.

## Exclusion and return scope

The test uses a single BSP, one retained task, a fixed CR3, masked legacy PIC
and the original syscall FMASK. Each kernel witness observes IF/DF clear.
It does not qualify interrupt delivery, NMI, nested entry, scheduler
interleaving, task migration, asynchronous lifetime changes, arbitrary user
FS/GS-selector mutation, FSGSBASE, PCID, LA57, rollback after a hardware
postwrite mismatch, multiword atomic publication, or general Linux TLS
semantics. These remain separate integration obligations.

The raw capture terminal's original qualification supplies its exact
160-byte frame and indirect callback contract. The protected descriptor binds
the actual callback and 262,144-byte syscall stack. The unchanged synchronous
stack analyzer measures the callback's direct graph and boot initialization
under the existing three-times-capacity plus 4,096-byte reserve policy. It
does not claim generic indirect-call or asynchronous stack analysis. A normal
return is permitted only for the same actual frame with the mapped user
text/stack bounds and normal flags/selectors checked by the binding, frame
adapter and original capture terminal.

## Commands and evidence

First build the existing exact released TLS-call producer, current owner,
snapshot, SET coordinator and six-object frame graph with their existing
strict reports. Then use the following entry points with Python's -I -S -B
options:

- tests/disk_init_tls_capture_binding_build_support.py --frame-native-report ... --output ...
- tests/test_disk_init_tls_capture_binding_host.py --native-report ... --output ...
- tests/disk_init_tls_capture_transport_build_support.py --capture-compiler-dir ... --kernel-compiler-dir ... --frame-compiler-dir ... --output ...
- tests/test_disk_init_tls_capture.py --native-report ... --transport-report ... --qemu ... --qemu-binary ... --output ...

Each checker supports --verify for a complete saved replay with zero new
subject calls or guest boots. The guest invoker and actual QEMU ELF are
recorded separately; the expected ELF is the existing qualified QEMU 10.0.13
identity. No host process loads the privileged TLS graph or raw terminals.
