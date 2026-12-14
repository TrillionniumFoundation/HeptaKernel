# Native privileged boot coordinator qualification

The three independently bounded callers use the isolated bootcall contract 6.
They retain the original kernel-profile terminal sources and complete native
texts. The compiler release, host observations and final guest-runtime
qualification are separate gates.

| Caller | Public parameters | Original terminals | Ordinary graphs added |
| --- | --- | --- | ---: |
| activation-start | mutbuf32, u64 IDTR, u16 selector | IDT activation, TSS activation | 0 |
| paging-activate | mutbuf32, three u64 paging scalars | CR3 reload, PIC mask | 0 |
| stop-start | mutbuf512, mutbuf16, u64 fatal status | Stop report | 0 |

All callers reject malformed root lengths before access or terminal calls.
Their counters wrap as u64 and their statuses remain complete u64 values.
Activation stops before TSS on any nonzero IDT result. Paging activation stops
before PIC on any nonzero CR3 result. Stop coordination preserves the original
fatal status separately from the report result.

## Released compiler requirement

The consumer workflow requires the already retained
compatibility/hia-bootcall/toolchain-lock.json and reproduces it without a
candidate flag. The file is never created, replaced or inferred by this
consumer. Its prerequisite bootstrap validates the unchanged Core, kernel,
borrowed-view, VM-view, user-view and released anonymous-init producers before
reproducing the bootcall compiler.

The candidate compiler qualification is performed in the separate
native-hia-bootcall workflow. A consumer run without the released lock fails;
it cannot convert a candidate result into released evidence.

## Independent host execution

After compiler reproduction, all three component campaigns run concurrently in
separate output directories and processes, with at most three workers. Each
worker first compiles and statically binds the real privileged terminal image,
then executes only a separate image containing its HIA caller and controlled C
observers. Real privileged terminal bodies are never loaded by these tests.

The host oracles compare complete roots, surrounding guards, complete scalar
arguments and import-time observations. Wrong-length inaccessible roots and
bounded compiled controls test refusal order and behavior. Neither traps nor
compiler refusal count as a successfully detected normal-return control.

A component failure does not prevent the other independent components from
finishing. Each build and host subprocess has a fifteen-minute ceiling; the
workflow retains its separate logs, reports and all compiler/component inputs.
The combined report fails if any component fails or omits its report. It
records the exact source commit and the unchanged released-lock hash.

## Remaining runtime gates

Host success does not qualify IDT/TSS activation, CR3 transitions, PIC I/O or
halting. Runtime integration must bind the exact scalar provenance, physical
roots, original terminal objects, entire loaded caller text, guards and
ordering in both final ELF encodings. Multiple contract-six objects require
an explicit complete metadata composition proof.

The original synchronous boot-stack policy remains unchanged. Fatal-report
migration also requires a separate bound for the existing 16 KiB fault stack;
the 64 KiB boot-stack result does not establish that bound. Full Linux
acceptance remains HOLD until its existing whole-system gates are satisfied.
