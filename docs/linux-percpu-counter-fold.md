# Signed per-CPU counter fold: inactive numeric source

The new HIA component implements one missing numerical part of Linux committed-as accounting: the fold performed after entering a protected slow path and rereading the current CPU's local counter. It does not select that path, acquire protection, address a CPU's storage or publish a real counter.

The source is src/linux_percpu_counter_fold.hepta, Git blob 33a2d22c66ee75466e992dd2f8aa278023b9ebe7. It is 5,300 bytes and has not been parsed, modeled, compiled or executed. The original compiler, allowlist, profile, limits, runtime paths and existing components are unchanged.

## Where this fits

All Linux references are fixed to gregkh/linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d.

The existing batch component corresponds to mm_compute_batch in mm/mm_init.c. That function calculates and publishes vm_committed_as_batch. It does not update vm_committed_as. The header include/linux/mman.h routes vm_acct_memory(pages) into percpu_counter_add_batch, while vm_unacct_memory passes negated pages through the same route.

The actual SMP implementation is in lib/percpu_counter.c. Its local-cmpxchg version first examines a local value, but the slow branch locks with interrupts saved and then reads the current CPU's local value again. The source explicitly warns that the task may have migrated or the value may have changed before that reread. It then adds fresh_local + amount to the global count and subtracts fresh_local from the current local counter.

The alternate implementation disables local interrupts before obtaining its local value. Its slow branch adds the computed local + amount globally and subtracts count - amount locally. The same integer postcondition follows under the wrapping profile. The amount-zero case is also the arithmetic performed by percpu_counter_sync; this component itself performs no synchronization.

The existing vm_stat_account components update proposed mm total/exec/stack/data statistics. Those are different counters. The existing overcommit policy source consumes an externally observed post-accounting read-positive result and declares when unaccounting is required. It does not perform the original vm_acct_memory or vm_unacct_memory operation. The reviewed descriptor/IRQ/lease per-CPU HIA families also do not supply this committed-as fold calculation.

## Interface and values

The only public export is native_linux_percpu_counter_fold_snapshot. It takes one readbuf and one mutbuf, so the public ABI consumes four machine argument words and stays within the unchanged six-word views limit. It returns a private u32 component status.

| Input offset | Width | Meaning |
| --- | ---: | --- |
| 0 | 8 | Global signed-64 count bit pattern |
| 8 | 8 | Fresh local signed-32 count in the low 32 bits; upper bits ignored |
| 16 | 8 | Signed-64 amount bit pattern |

| Output offset | Width | Meaning |
| --- | ---: | --- |
| 0 | 8 | Proposed global signed-64 count bits |
| 8 | 8 | Zero, representing the proposed signed-32 local postcondition |

The packed input/output are new ordinary observation records. They are not the native struct percpu_counter layout. In particular, the second eight-byte output word must not be treated as permission to store eight bytes into Linux's four-byte local slot.

Let L be the sign extension of the input's local low 32 bits, G the global word and A the amount word. The component writes:

- proposed global = G + (L + A), modulo 2^64;
- proposed local = 0.

The nonnegative local branch retains the zero-extended value. The negative branch subtracts 2^32 using unsigned wrapping arithmetic, yielding exactly the signed-32-to-signed-64 bit pattern. Both additions preserve the original parenthesization. The pinned Linux Makefile includes -fno-strict-overflow; the stated numerical relation uses the explicit two's-complement wrapping profile. It does not claim equivalence for a differently configured C build.

For the alternate slow branch, subtracting count - amount removes the original local value under the same modular arithmetic. The single local slot is therefore zero after the protected operation. This proves a numerical postcondition; it does not prove that the original protection or publication happened.

There is no nonnegative clamp. Linux's SMP percpu_counter_read_positive separately clamps a negative READ_ONCE global value, whereas the UP helper returns the raw value. A fold result cannot be substituted for the required actual post-accounting observation without implementing the appropriate producer and read semantics.

## Loads, stores and refusal

The input and output lengths must be exactly 24 and 16 bytes. A mismatch returns status 1 before any payload-byte load or store. It preserves the complete output. Status 1 is a component shape refusal, not a Linux errno; the original C counter producer returns void.

With the exact shape, the three words are captured in offset order 0, 8 and 16 before any output write. Only then does the source extend the local value, calculate the two sums and write output offsets 0 and 8. On ordinary success it returns status 0 and replaces all 16 output bytes.

The caller must provide fully allocated stable views and a mutable output disjoint from every live input and active stack. The source does not perform a runtime alias check. The original data_rlimit_read_word and data_rlimit_write_word functions are reused as a complete, byte-identical 2,403-byte suffix from the existing vm_stat_account source. They also match the batch component's suffix.

## What a real producer must still establish

For a future slow-path use, the producer must obtain G and the fresh local count inside the actual Linux-equivalent protection regime. The earlier speculative local value is insufficient. A numeric CPU identifier, pointer, flag or caller claim in an ordinary record cannot establish the correct CPU, lock, interrupt state or lifetime.

The producer must also retain the protected local value until actual publication. This component writes only its separate output record. It performs no global memory update or per-CPU subtraction, and it supplies no atomic visibility guarantee.

The batch threshold comparison, local cmpxchg and retry loop are outside this component. So are migration handling, lock/interrupt operations, CPU hotplug, local storage allocation and summation across CPUs. These are concrete caller/backend obligations, not properties inferred from a successful numeric return.

The amount is already the actual signed contribution for the chosen operation. The component does not decide whether an accounting charge or an unaccounting request is authorized. In __vm_enough_memory, real accounting precedes even the ALWAYS/GUESS policy branches, and failure later unaccounts pages. Neither phase is performed by this snapshot component. A future caller cannot claim that declaring an unaccounting requirement completed the rollback.

## Source and tool boundary

The source has three functions and 14 blocks. Literal text counting finds 54 typed statements, one untyped buffer-store statement, 14 terminators and five local call sites. These are string counts, not results from a new HIA validator or the original parser.

The public coordinator only uses existing ordinary views operations. It has no imports, allocation, external calls, privileged operation or atomic operation. The borrowed-view profile remains hepta.hia.program.link-views.v1 with read/write/trap effects.

The expected metadata is one HIALVW01 version-1 export record: readbuf/mutbuf parameter codes 6/7, u32 result code 3, effects mask 14, contract 1, zero imported call sites, and 352 section bytes. This is a source-derived expectation. No object or metadata section has been produced.

The original views lock remains 7e6827c207e0cb5755d9f49c5389c14a1163dc3e and the compiler hash remains 58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4. No backend, allowlist, compiler workspace or limit change is requested.

The relation file pins 16 complete original inputs totaling 332,698 bytes. It includes the six Linux files, existing batch/policy/stat-account source and ABI references, original effects/overlay text and the unchanged views lock. The full new upstream lib/percpu_counter.c copy is Git blob 2891f94a11c654958fb52f8d965d06b62719500c, independently matched to the pinned upstream file's returned Git blob.

Only source text, generic byte identities and the original helper-suffix equality have been checked. Python AST, HIA model, compiler, linker, library, native subject, provider and guest execution are all zero. The next step is independent source review, followed only by separately authorized qualification. Live SMP, atomicity, real accounting, runtime integration and full Linux acceptance remain unqualified.
