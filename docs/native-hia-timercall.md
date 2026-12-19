# Native HIA timer caller profile

The timer caller profile allows an HIA coordinator to call the existing native
timer-start terminal while keeping ordinary borrowed-buffer operations in HIA.
It is a separate compiler and metadata contract. Its release does not activate a
new coordinator in the default disk-init runtime.

## Released contract

| Field | Value |
| --- | --- |
| Payload profile | `hepta.hia.program.timercall.v1` |
| Compiler profile | `hepta.hia.timercall-compiler.v1` |
| Metadata section | `.hia.tabi` |
| Metadata magic | `HIATMW01` |
| Contract number | `10` |
| Privileged import | `native_disk_init_timer_start(u64, u64, u64) -> u64` |
| Import effects | `privilege, read, write, trap` (30) |
| Payload instruction limit | 8,192 |
| New compiler instruction limit | 11,264 |

The three scalar arguments are the timer state address, the descriptor address
and the IRQ stack top. The caller transports all 64 bits of each argument and
the result. The privileged terminal remains responsible for its existing
hardware checks and operations. The ordinary caller profile does not expose an
operation to extract addresses from a borrowed view.

Contract numbers 7, 8 and 9 belong to existing kernel-buffer, kernel-TLS and
TLS-call work. This profile uses contract 10 and its own section; it does not
relabel privileged calls as ordinary `.hia.abi` records. The ordinary native
prelink gate remains unchanged and refuses the new privileged format.

The observer compares authored import/export expectations against every record,
symbol and relocation. Import spelling, three `u64` parameters, `u64` result,
effects and the relocation count must agree. Other privileged imports, hardware
operations and view-address extraction remain outside this profile.

## Producer and reproducibility

The released compiler is pinned by
`compatibility/hia-timercall/toolchain-lock.json`:

```text
compiler SHA-256
04a20a8b458e8ce7fff5e1b87dc2adc4fd26998c024c3a2d656e6a0b509f4759

generated compiler HIA source SHA-256
b633f1e2eb831aa29606721f372169b413952cae92fd281e738adf4ee8572e61

bridge compiler SHA-256
9f3f70248439fcb7b871fe0a3adf721483798cb16711b70417ef360d09094885
```

The native kernel producer constructs the bridge. The bridge constructs the
timer caller compiler, which then rebuilds itself three times. All four final
compiler executables are byte-identical. The two bridge executables are also
byte-identical. Python authors HIA and observes results; it does not emit the
machine code used by this compiler.

The new release binds 82 source inputs and explicitly preserves 20 existing
release locks, including anonymous-init, boot-call, compact and TLS-call locks.
The preserved list is literal, so future independent profiles do not silently
change the set being validated. The existing payload and compiler capacities
are checked at their own boundaries; only the separately versioned timer
compiler receives the 11,264-instruction capacity.

The Core authoring revision is
`f33d8da316de8fdf27b504371f1a5310997ff548`; the original kernel producer revision is
`565ee9bb13c06e6aaf748611747617379b76c4c2`. The focused workflow reproduces both and
all borrowed-view, VM-view, user-view, anonymous-init and boot-call dependencies
before releasing the new profile.

## Qualification

The candidate run and a separate reproduction against the committed release
lock both passed locally. Each contains:

| Observation | Result |
| --- | --- |
| Native compiler successor rebuilds | 3; all 4 executables identical |
| Bridge successor rebuilds | 1; both executables identical |
| Source and producer refusal checks | 105 |
| Instruction-capacity refusal checks | 8 |
| Existing profile objects reproduced identically | 8 |
| Altered metadata objects rejected | 33 |
| Normal arithmetic-terminal probe calls | 24 |
| Compiled wrong implementations detected on normal return | 6 |
| Actual privileged terminal executions on the host | 0 |
| Guest executions credited to this profile | 0 |

The probe borrows disjoint request and receipt views, calls the exact timer
signature and performs an ordinary copy through a separately linked provider.
Full-width scalar inputs and results are checked together with retained buffer
contents. The six compiled controls swap two arguments, narrow the descriptor,
narrow the IRQ stack top, truncate the result, shift the receipt store or
discard the full result. Each keeps its public signature and returns normally;
the expected behavior detects the discrepancy.

The real `src/disk_init_timer_start.hepta` terminal is independently compiled
twice by the unchanged native kernel producer. The qualifier checks its pinned
source, public-symbol-only adaptation, original metadata and complete linked
text. The resulting privileged image is inspected without loading or executing
it on the host. Host transport calls use a separately identified arithmetic
terminal with the same signature. The two forms are recorded separately.

## Reproduce

After reproducing the dependencies in
`.github/workflows/native-hia-timercall.yml`, run:

```sh
python3 -I -S -B tools/bootstrap_hia_timercall.py \
  --root .upstream/hepta-core \
  --kernel-compiler-dir build/kernel-compiler \
  --views-compiler-dir build/link-views-compiler \
  --subviews-compiler-dir build/link-subviews-compiler \
  --disjoint-compiler-dir build/link-disjoint-compiler \
  --vm-views-compiler-dir build/vm-views-compiler \
  --user-views-compiler-dir build/user-views-compiler \
  --anoncall-compiler-dir build/anoncall-compiler \
  --bootcall-compiler-dir build/bootcall-compiler \
  --core-compiler build/core-compiler/native-compiler \
  --output build/timercall-compiler
```

The output directory must be fresh. A release invocation requires its computed
candidate lock to equal the checked-in lock. `validate_compiler()` rereads all
source inputs, all recorded artifacts, complete native compiler bytes, the
probe metadata and the stable qualification summary before accepting an output
directory for downstream use.

## Runtime integration still required

The next coordinator must own the count-before-call and status-after-return
sequence and retain the full timer status. Runtime integration must prove that
the borrowed observation buffer is disjoint from the original timer state,
descriptor and stacks, bind the unchanged terminal's complete bytes, retain
`.hia.tabi` as non-executable metadata, and redo stack and timer/IRQ guest
qualification. This compiler release establishes none of those runtime facts.

`full_linux_acceptance` remains **HOLD**. The published evidence records local
execution explicitly; a queued or pending GitHub job is not a successful run.
