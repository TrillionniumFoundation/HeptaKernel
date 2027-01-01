# Ordinary HPET clock domain and sample bridge v1

This component initializes a supplied-generation clock-domain record once,
then maps structurally consistent HPET samples through the complete existing
fixed-epoch converter. It is ordinary HIA and performs no privileged operation.

It does not authenticate hardware, issue a global or boot clock incarnation,
establish the truth of a provider output, acquire current-task identity or
produce real process CPU time. A future protected boot/runtime transport must
bind those authorities. Supplying a nonzero integer is not authentication.

## Complete object graph

The new complete HIA object exports:

    native_hpet_clock_domain_init_v1(config:readbuf, sample:readbuf, domain:mutbuf) -> u64
    native_hpet_clock_domain_sample_v1(domain:readbuf, sample:readbuf, workspace:mutbuf) -> u64

Each export has three ordinary roots / six ABI words. The graph also retains
the complete unchanged hpet_epoch_ns_values_v1 object with its one export.
There are two objects, three exports, four ABI records and one external call
relocation. No function is extracted or copied out of the existing object.

All seven previously frozen converter files and its four existing clocksource
source/ABI pins remain unchanged. The original 436-call standalone converter
campaign is not repeated or counted as new bridge execution.

## Initialization

Config16 contains [version=1, nonzero_clock_incarnation]. Domain64 contains:

| Offset | Field |
| --- | --- |
| 0 | Magic bytes HIACLK01 |
| 8 | Version 1 |
| 16 | Supplied clock incarnation |
| 24 | Bound provider owner equality handle |
| 32 | Period in femtoseconds |
| 40 | Full epoch cycles |
| 48 | Full capability |
| 56 | Enabled configuration |

Initialization checks all root lengths before payload access, then requires
all 64 domain bytes to be zero, config version 1 and a nonzero incarnation.
It requires a complete structurally valid first successful sample with
sample_number exactly 1. It writes the remaining domain words before magic.
Every refused initialization preserves the entire domain.

No export clears or reinitializes a nonempty domain. Preventing an external
caller from clearing/replacing a root or reusing a generation is a future
protected ownership and boot-lifecycle obligation. The ordinary check cannot
prove that an arbitrary buffer is the actual hardware provider output.

## Sample and workspace

Sample64 is the existing eight-word HPET record:

| Sample offset | Field | Conversion request offset |
| --- | --- | --- |
| 0 | Full cycles | 8 |
| 8 | Period in fs | 24 |
| 16 | Full epoch cycles | 16 |
| 24 | Elapsed cycles | Check cycles minus epoch |
| 32 | Successful sample number | Published observation sequence |
| 40 | Provider owner handle | Check domain equality |
| 48 | Complete capability | Check domain equality |
| 56 | Enabled configuration | Check domain equality |

The request40 starts with version 1 and ends with reserved zero. No field is
narrowed to 32 bits. Period must be 1..100000000 and exactly capability >> 32;
capability must advertise a 64-bit counter and nonzero revision; configuration
low bits must be 1; owner and sample number must be nonzero. Cycles must be at
least epoch and elapsed must equal their mathematical difference.

After complete domain and sample validation, five full-width bindings must
match: owner, period, epoch, capability and configuration.

Workspace128 is intentionally split:

| Range | Meaning |
| --- | --- |
| [0,40) | Private staged converter request |
| [40,72) | Private converter result |
| [72,104) | Published [clock_incarnation, now_ns, remainder_fs, sample_number] |
| [104,128) | Untouched tail |

All validation before request staging preserves the entire workspace. A
converter refusal may change private staging. It must preserve the published
32 bytes and all 24 tail bytes. Success also preserves the tail. The two
read-only input roots never change.

The existing converter preserves its output on numerical overflow, so that
production refusal changes only the staged request40. Independently compiled
controlled-provider graphs deliberately retain all converter arithmetic and
stores but return a nonzero high64 status after successful computation.
Those graphs check that even changed private conversion bytes cannot
authorize publishing a clock value.

Only a complete u64 zero authorizes publication. Every nonzero provider
status maps to local CONVERSION_REFUSED=7, including 2^32 and 2^32+7.
These controlled graphs have distinct non-production schemas and strict
source inversion checks; they do not replace the production converter.

## Status and exact numerical meaning

| Status | Meaning |
| --- | --- |
| 0 | OK |
| 1 | BAD_SHAPE |
| 2 | STATE_NOT_EMPTY |
| 3 | BAD_BOOT_CONFIG |
| 4 | BAD_DOMAIN |
| 5 | BAD_SAMPLE |
| 6 | SAMPLE_BINDING_MISMATCH |
| 7 | CONVERSION_REFUSED |

The converter evaluates every sample from the same fixed epoch:

    (cycles - epoch_cycles) * period_fs
      = now_ns * 1000000 + remainder_fs

The remainder is below 1000000 and now_ns must fit u64. Repeatedly adding
separately floored sample-to-sample durations is not used.

The domain is immutable, so this bridge does not maintain a last sample
counter or reject an older structurally valid sample. Hardware freshness and
inter-sample monotonicity belong to the protected HPET provider and transport.
A dedicated native history makes this limitation explicit rather than
claiming the bridge can authenticate supplied sample order.

## Qualification and saved readback

An independent Python oracle validates the contract and calculates the full
mathematical product with unbounded integers. The native runner retains the
same real config/sample/domain/workspace allocations across initialization,
publication, refused reinitialization, early refusals and conversion overflow.
Complete before/after envelopes and guards are journaled before acceptance.

The build binds every complete object, exact typed import, relocation,
linked text including alignment padding, loaded text and unchanged stack
policy. Both component sources are compiled twice with empty PATH. Controlled
graphs bind the same production domain object and change only the complete
converter's success-return constant. Saved readback checks the complete
production and control graphs without loading target libraries.

Use a fresh output directory:

    python3 -I -S -B tests/test_hpet_clock_domain_v1.py --core-compiler CORE --disjoint-compiler-dir DISJOINT --output NEW_NATIVE_DIR
    python3 -I -S -B tests/test_hpet_clock_domain_v1.py --verify-only NEW_NATIVE_DIR/report.json
    python3 -I -S -B tests/test_hpet_clock_domain_v1.py --saved-checks NEW_NATIVE_DIR/report.json --output NEW_SAVED_DIR

Original attempts, actual counts and final reports belong in the separate
validation archive. Source-candidate ABI provenance is not retroactively
rewritten as execution credit.

## Stack terminology and remaining production work

The unchanged privileged HPET report is:
 /home/qian-qi/heptakernel-fdf862-hpet-build-r3/report.json
SHA256 1c68db6bcd89af2ee84a3dd6b3c87a2863493f8822e73c5f82a6ec211f29f6ff.

In both images.zero.stack and images.high64.stack:
roots.f1.bytes is 8680; worst_export_call_bytes is 8688 after the outer CALL
slot; required_bytes is 30160 after 3x plus 4096. stack_bytes is 65536 and
bottom_guard_bytes is 512, leaving 65024 usable. The 13 reachable functions
include wrappers and internal callees. These are different report fields,
not conflicting measurements. No HPET code is executed by this ordinary
component qualification.

The new complete ordinary graph has its own measured stack report.
Production must recompute the combined boot/syscall/IRQ/callback graph and
reserve actual protected software memory and a supervisor UC HPET mapping.
It must publish a boot incarnation once, enforce full-u64 status gates,
provide truthful CPU phase/scheduler transitions and bind real current-task
identity. A failed sample leaves a prior sample in memory, so ignoring its
status would reuse stale time. HPET initialize status128 requires fail-stop
after the device-write boundary; no rollback or automatic generation reset
is supplied here. Full Linux acceptance remains HOLD.
