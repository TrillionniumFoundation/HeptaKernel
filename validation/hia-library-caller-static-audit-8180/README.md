# HIA library caller audit

Snapshot: `9463e097d11298cfb665800d56f2f77c89a5fede` on `codex/hia-shared-vm-8180`.

## Result

The complete 497-file source inventory (16,631,750 bytes) was fetched and hashed. The twenty-four qualified component scopes listed at the start of the snapshot README export 57 distinct symbols. An exact HIA call-target scan finds three cross-file calls to those symbols, all inside the library composition: Ethernet CRC calls CRC32 twice and bitrev once. It finds no direct calls from a non-library file in this source inventory.

This is an exact-symbol result. It does not establish the absence of renamed, copied, generated or semantically equivalent code in build tools, assembly, external sources or future images. The README's retained qualifications were indexed; the historic campaigns were not repeated or newly requalified.

There is a concrete scalar adoption opportunity in ready-bitmap selection. The old selector's complete function body and signature, allowing only the function name to change, appear 38 times across sixteen source files. Thirty-one of those definitions are syntactically reachable from a module export; seven retained copies are not reached by the module-local call graph. This reachability is static and does not claim an observed scheduling path.

## Actual caller relationships

| Source | Pure selector | Existing local call path |
| --- | --- | --- |
| src/x86_native_ready_bitmap.hepta | f0 | Standalone scalar export |
| src/x86_native_ready_claim.hepta | f1 | f0 / select calls f1 |
| src/x86_native_ready_exchange.hepta | f1 | f0 calls f1 |
| src/x86_native_running_block.hepta | f1 | f0 calls f1 |
| src/x86_native_idle_select.hepta | f1 | f0 / choose calls f1 |
| src/x86_native_idle_compensation.hepta | f1 | f0 calls f1 |
| src/x86_native_dispatch_policy.hepta | f3, f5, f7 | f0 → f2 → f3; f0 → f4 → f5; f0 → f6 → f7 |
| src/x86_native_stack_bounded_dispatch.hepta | f13, f23, f25, f27 | Examples: f0 → f32 → f10 → f13 and f0 → f32 → f31 → f27 |

The complete per-file identities, all38 definitions, incoming call edges and export-reachability paths are in audit.json. The normalized selector comparison preserves its entire body, all block labels, operands, constants, effects and parameter/result types. It ignores only the enclosing function name.

The relevant fixed inputs include:

- Original pure selector: src/x86_native_ready_bitmap.hepta, blob 812fd7d44ac55100673a2645baef756902201904, 2,125 bytes.
- Ready-claim caller: src/x86_native_ready_claim.hepta, blob a8da731837ffe765cb75ff761d7f756e1e74231a.
- Dispatch-policy caller: src/x86_native_dispatch_policy.hepta, blob e21d17189c76cd29d70e145f220a7940ac466467.
- Qualified bit-scan provider: src/linux_bit_scan.hepta.in, blob e14280f013433cae97b001e80c2accbfbb2a4f32, 2,118 bytes.
- Existing independent scalar oracle: tests/test_x86_native_ready_bitmap.py, blob 9ae40fb1359d7ce1f65410d0496989e0781e038c, 4,829 bytes.

## Minimum scalar candidate

A separate source candidate, src/x86_ready_choose_bit_scan.hepta.in, can retain the existing selector's contract while depending on native_linux_fls64. Its proposed scalar interface is:

    native_x86_ready_choose_bit_scan(ready:u64,count:u64,current:u64) -> u64
    import native_linux_fls64(u64) -> u32 effects(trap)

The old input gates stay intact: count is1..64, current is below count, and no readiness bit may exceed count. Invalid input returns65; an empty valid mask returns64. The current task remains eligible only after considering every later task and wrapping.

For a valid nonempty mask, first select its bits strictly above current; if that suffix is empty, select the whole mask. Handle current63 before any shift by current+1. Isolate the selected mask's lowest bit with x & (0-x) in unsigned64 arithmetic. Its fls64 result is1..64, so widening and subtracting1 yields the chosen index0..63.

This is a component integration candidate. No incorrect result was found in the old bounded scan, and no performance improvement is claimed. The qualified provider itself uses a bounded scalar loop.

The first change is confined to a new link-views scalar source and its explicit provider relationship. It does not replace any existing CAS, IRQ, task ownership, runqueue, startup or final image path. A later adoption would have to map the helper into the kernel profile and its exact enclosing callers. Source similarity cannot transfer an old object's compilation or execution result to a new image.

## Existing test contract

The original Python oracle returns65 if the count/cursor/mask is invalid. Otherwise it enumerates the ready indices and minimizes (index-current-1) modulo count, or returns64 if none are ready. This independent selection rule is retained unchanged as the specification.

The original fixture describes exhaustive widths1..12, all widths through64, boundary masks, deterministic random masks and a stable-mask fairness property. It also contains compiler, process and native execution code. Those entry points were not imported or run. New arithmetic checks belong in the separate scalar candidate packet and are mathematical data checks, not a replay of that fixture or a claim of HIA/native execution.

## Reproduction and scope

source-manifest.json binds every complete input. audit-method.js accepts those full source texts and fixed identities, checks the whole identities again, scans literal HIA call instructions, and compares complete ready-selector function bodies. It uses only JavaScript text processing and digest helpers supplied by the caller. audit.json is the actual result of that method on the frozen inventory.

The method's result agrees exactly with the separately collected component/caller and selector-copy tables. No Python, HIA source model, HIA compiler, native executable, guest or workflow ran. No Git ref moved. The paused ordinary32 native transport path and its original evidence remain separate and were not retried or relabeled successful.
