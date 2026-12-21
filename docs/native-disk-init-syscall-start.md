# Native GS and SYSCALL startup coordinator

The fixed disk-init boot now has one HIA component for its ordered GS and
SYSCALL setup. `native_disk_init_syscall_start` accepts five scalar machine
arguments: the GS descriptor, callback, syscall stack top, GDT and original
low capture-entry address. It invokes the retained GS owner first. A nonzero
GS result returns immediately with all 64 bits preserved. A zero result
constructs the high capture alias, supplies the original STAR/FMASK/LSTAR/EFER
snapshot constants, and invokes the retained SYSCALL setup owner.

This moves the success-only ordering, fixed setup policy and target construction
from the two-call assembly sequence into HIA. The default runtime's assembly
transport can supply five arguments and make one coordinator call.

## Native source and machine-code preservation

The source is `src/disk_init_syscall_start.hepta`; its exact reproducible
derivation is `tools/author_disk_init_syscall_start.py`. The compiler profile
remains the released `hepta.hia.program.kernel-tlb.v1`. It has no imports,
and needs no new compiler profile or increased backend capacity.

The author retains every function from `disk_init_syscall_gs.hepta` and
`disk_init_syscall_setup.hepta` using a reversible private identifier mapping.
All GS and SYSCALL access checks, refusal precedence, descriptor comparisons,
MSR reads and MSR writes remain in those original HIA function bodies.

The native compiler emits a 6,720-byte ELF object with 6,069 text bytes. Renaming
only its public ELF symbol produces the 6,680-byte final object with identical
text.
The original GS internal functions occupy 2,210 byte-identical bytes at
coordinator-text offset 596. The original SYSCALL setup functions occupy
3,174 byte-identical bytes at offset 2,806. These two complete function groups
each match exactly once. The original standalone three-word and six-word SysV
export adapters are replaced by the new module's five-word adapter.

| Property | Contract |
|---|---|
| Public arguments | `descriptor, callback, stack, gdt, capture`, all `u64` |
| Public result | Full `u64` |
| Provider order | GS, then SYSCALL setup only after GS success |
| Capture target | `capture + 0xffff800000000000`, wrapping as in the original assembly |
| Setup snapshots | STAR=0, FMASK=0, LSTAR=0, EFER=`0xd00` |
| Privileged profile | Existing `kernel-tlb.v1` |
| Added object | One closed native object with no undefined symbols |
| Static reservation requirement | 18,304 bytes under the unchanged `3 * (bound + 8) + 4096` policy |

The original caller obligations remain: interrupts are disabled; the descriptor,
GDT, capture entry and syscall stack belong to the fixed runtime's admitted
physical image. The existing GS owner checks that its stored callback and stack
match the supplied addresses, and the original setup owner validates the high
target and descriptor words. If setup refuses after GS succeeds, KERNEL_GS_BASE
remains installed, exactly as in the original two-call sequence. This interface
does not introduce a rollback.

## Qualification

`tests/disk_init_syscall_start_build_support.py` compiles the new source and both
original source modules twice under an empty PATH, verifies the pinned compiler,
compares every retained internal-function byte, and analyzes the actual new
machine-code call graph. The production object is never loaded on the host.

`tests/test_disk_init_syscall_start.py` executes 144 native coordinator cases
with explicit pure-integer provider replacements. They cover nine full-width
GS statuses, callback/stack argument forwarding, capture addition including
wraparound and all setup constants. Four independently compiled changed
coordinators exercise low32-only status checking, exchanged GS arguments,
missing high alias and wrong EFER policy. The observation model rejects every
changed coordinator; these controls add 576 separately counted calls.

`tests/test_disk_init_syscall_start_guest.py` runs the exact production object
in six fixtures on both PC and Q35: 12 actual boots. Each boot reads and
independently checks the complete seven-word result containing status, GS_BASE,
KERNEL_GS_BASE, STAR, FMASK, LSTAR and EFER. The six cases are successful startup,
GS callback mismatch, unaligned setup GDT, stale STAR, out-of-range capture
target and stale KERNEL_GS_BASE.

Both successful boots enter a dedicated RX user page with a separate RW user
stack. They execute one SYSCALL/SYSRET roundtrip followed by a second SYSCALL
that verifies the returned value and records completion: four actual SYSCALL
entries and two completed SYSRET returns across the two machines. The ten
refusal boots finish before user entry and verify the exact retained MSR state,
including successful GS publication before a later setup refusal. Both the
ELF64 and bootable ELF32 images contain the complete byte-identical production
text. Their bootstrap and hardware observation code are explicit test fixtures.

The guest fixture qualifies this component and its hardware effects. The full
default disk-init image has a separate source binding, stack proof and runtime
regression. Full Linux acceptance continues to use its existing gate.

## Reproduction

Use fresh output directories to retain failed attempts separately:

```sh
python3 -B tools/author_disk_init_syscall_start.py --check
python3 -B tests/disk_init_syscall_start_build_support.py \
  --kernel-compiler-dir /absolute/kernel-compiler \
  --output build/syscall-start-component
python3 -B tests/test_disk_init_syscall_start.py \
  --component-report build/syscall-start-component/report.json \
  --output build/syscall-start-host
python3 -B tests/test_disk_init_syscall_start_guest.py \
  --component-report build/syscall-start-component/report.json \
  --qemu /absolute/qualified-qemu/run-qemu \
  --qemu-binary /absolute/qualified-qemu/usr/bin/qemu-system-x86_64 \
  --output build/syscall-start-guests
```

Each entry point accepts `--verify-only /absolute/report.json` to reread saved
results without adding subject calls or guest boots. Host and guest qualification
reports identify the exact source inputs, compiler, native object and observed
artifacts. The guest executable additionally requires the unchanged repository
QEMU binary identity.
