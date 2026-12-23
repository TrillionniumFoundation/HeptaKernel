# Supplied-HZ nanoseconds-to-jiffies: source qualification

The HIA source implements pinned Linux `nsecs_to_jiffies64` arithmetic and its x86_64 LP64 alias. The supplied profile is normalized to low32 and admits HZ 12 through 12,287. Nanoseconds retain all 64 bits. An exact eight-byte writable output is checked before profile normalization; rejection preserves the full allocation.

Original C branch priority and multiplication order are retained. HZ 512 and 2,560 take exact division before the power-of-512 branch. Unsigned-u64 wrap occurs before division in both multiplying branches; the generic branch retains Linux's rounded denominator. For example, 1e9 ns at HZ 17 produces 16, and 2^54 ns at HZ 1,024 wraps to zero.

## Actual source result

Job `1a2a3b30793-d253-1433b` completed with authoritative exit 0 and complete outer streams of 116/0 bytes. Inner streams are 0/3,586 bytes: all 21 tests passed in 89.477 seconds. The audit measured 27 declared project reads, five modules and 28 physical source files. Every source byte and mode remained unchanged; no forbidden event occurred.

Six original streams retain 14,828 corpus cases, 400 literal observations (25 independent values across both exports and eight offsets), 358 property observations, 81 full divider traces, 24 semantic mutants and 20 parser refusals. All 12,276 admitted HZ profiles are exercised: 37 exact, 21 power and 12,218 generic profiles.

The typed interpreter recorded 15,698 call attempts and 15,695 returns; three bounded-fuel refusals account for the difference. Its 42,761,942 instructions are source-interpreter work. No HIA compiler, decoder, gate, subject load, native call, guest or privileged operation occurred.

## Original records and next gate

The preparation originals preserve the 25-file predecessor unchanged. The peer review binds the complete interpreter/auditor inverses, all 28 live file identities and independent arithmetic. Original source and preparation reports, requests, complete streams and peer review accompany this README. Raw JSONL and the complete portable capsule remain in the task directory pending archival publication.

The frozen draft document remains part of this candidate. Machine objects, native execution, configured-kernel HZ acquisition and whole-kernel integration remain open. The two-export 672-byte ABI layout and source budgets are expectations pending native qualification.
