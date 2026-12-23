# Supplied-HZ nanoseconds to jiffies: ordinary native integration

This adapter extends the existing independent 14,828-case source corpus to the generic ordinary native runner. The original HIA, reference model, immutable dataclass corpus, source controls and typed interpreter remain unchanged. The published 21-test source campaign keeps its own execution identity.

## Interface

The two exports are `native_linux_nsecs_to_jiffies64_hz_v1` and the x86-64 LP64 alias `native_linux_nsecs_to_jiffies_hz_v1`. Each takes two complete raw u64 words and an exact eight-byte mutable output view. Each has parameter codes [1,1,7], four flattened words, u64 status result, effects 12 and contract 1. One object is expected to contain two 320-byte records and the 32-byte header: 672 metadata bytes.

The adapter carries every original field, unique label, raw nanosecond/HZ word and output length into the native case. It creates independent complete output storage and delegates numerical results to the unchanged reference model. Refusals preserve all output bytes. The adapter never truncates nanoseconds or HZ: the original kernel projection alone applies low32 HZ normalization.

Linux selects exact division before the HZ-multiple-of-512 branch, and otherwise uses the rounded generic divisor. Multiplications retain their original u64 wrap before division. The alias has the same result width on the pinned LP64 target. Other target widths require their own ABI treatment.

## Minimal ABI discovery addition

The author ABI literal and its generated ABI gain `linux_reference: {commit, lock}`, referencing the already present top-level Linux commit and source-lock fields. All prior fields stay identical. The author functions, HIA bytes, metadata expectation, compiler policy and locked Linux bytes are unchanged. The source lock also adds local_path equal to the existing path in each of its 15 file rows, and the matching author LOCK_BASE literal is updated. Every original lock field remains identical. A complete two-literal inverse reconstructs the original 29,665-byte author and its published identity. Both canonical JSON documents and their original-field inverses are checked separately.

All 17 author data pins are explicit. The 15 Linux paths are selected from the fixed lock's `files[].local_path` values and complete identities; no absent metadata field is used as a filter. The two remaining inputs are the retained divider ancestor and qualified toolchain lock.

## Source adapter checks

The new 16-control suite covers the complete original corpus mapping, raw words, independent storage, all retained expected bytes, both exports, fixed rounding/wrap literals, malformed Python carriers, view layouts, exact data pins, file changes, path/mode refusals, and whole author/ABI/lock preservation. Its model observations and Python-carrier refusals are source data. It neither executes the HIA interpreter nor reruns the original 21 source tests.

The original corpus has 13,552 primary-entry and 1,276 alias-entry cases. It has 14,748 successes and 80 Linux-projection refusal cases, with 119,116 output bytes across original cases. Python-carrier validation errors remain separate from these modeled errno cases.

## Planned native acceptance

The component would request offsets 0 through 7 for its single mutable view. This produces 118,624 actual calls, 237,248 begin/return events, 117,984 success returns and 640 errno returns. Complete output, prefix and suffix guard comparisons cover 8,960,048 bytes. These are prospective counts until the fixed-source object/host/saved campaign executes.

Ordinary acceptance requires the unchanged qualified compiler, two matching object builds, all-export metadata and stack validation, complete linked-text binding, guarded calls, full original observations and independent saved replay. The source adapter adds no admission exception, compiler grammar, stack capacity, loader change or public-kernel route.

Clock hardware, configured kernel HZ ownership, jiffy scheduling, actual user syscalls and default-kernel integration remain open. Full Linux acceptance remains HOLD.
