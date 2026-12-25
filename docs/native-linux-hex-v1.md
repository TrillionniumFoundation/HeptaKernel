# Bounded Linux hexadecimal conversion source candidate

This component implements three new HIA exports corresponding to `hex_to_bin`, `hex2bin`, and `bin2hex` at Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`. It is an **unexecuted source candidate**. No project Python, source VM, HIA, compiler, native object, guest, or default-runtime path has been run during this authoring.

## Exact upstream behavior

The complete pinned implementations are in `lib/hexdump.c`; `include/linux/hex.h` contains the lowercase packing helper and declarations. The lock retains 23 complete original files covering both direct includes and the selected LP64 type and errno definitions. It is a semantic source lock, not a claim that all transitive C preprocessing dependencies were compiled.

`hex_to_bin(unsigned char)` returns 0 through 15 for ASCII 0–9, A–F, and a–f, and -1 for every other byte. The HIA scalar input is a full unsigned64 carrier; conversion to the C unsigned-char value is explicitly modulo 256. The result is the mathematical signed Linux int converted modulo 2^64. This convention does not assert unspecified upper bits of a machine C int return register.

`hex2bin` reads the high character first. If it is invalid, the function returns -EINVAL without reading the low character. After a valid high character it reads the low character; an invalid low character also returns -EINVAL without writing that output byte. Successful earlier bytes remain written. Each subsequent read observes preceding stores into the same live arena.

`bin2hex` reads one byte, writes its lowercase high character, then writes its lowercase low character. The next input byte is read afterwards. It does not append a NUL byte. The returned C end pointer is represented by an explicit offset token in this HIA caller profile.

The source observer records accesses to the caller arena. Immutable global table accesses in C are represented by equivalent scalar arithmetic; no constant-time or trace-equivalence claim about those table accesses is made.

## Caller profile and overlap

The new `bounded-hex-caller-v1` profile admits one mutable arena of at most 8,192 bytes and logical source and destination prefixes of at most 4,096 bytes each. Conversion count is therefore at most 2,048. **Linux itself does not impose these global limits.** This component does not close full Linux acceptance.

All offsets and conversion counts retain their complete unsigned64 values. There is no low32 reduction, implicit clamp, or truncation. The scalar character alone has the explicit low8 conversion.

The capacity check precedes the zero-count branch. For an admitted zero count, no source or destination byte is accessed and no offset check is required. Decode returns zero; encode returns the unchanged raw destination token. That token can numerically equal an error sentinel, so admission must never be inferred from the returned word alone.

For positive counts, both offsets and both complete declared spans are checked before the first load or store. This explicit bounded profile excludes callers that provide only a truncated source prefix on the assumption that Linux will fail on an early character.

The arena may contain disjoint, exactly aliased, or partially overlapping source and destination regions. The implementation makes no input snapshot. Source and destination are scalar offsets into a single mutable view, so the existing disjoint-view ABI is preserved without inventing an aliasing exception.

Caller-domain refusal returns -256 modulo 2^64 before any data access and preserves the whole arena. Admitted invalid characters return the distinct Linux -22 value and retain prior output. Each reference result separately records admission, path, completed count, full arena, and ordered memory events.

## HIA and unchanged resource limits

| Export | Parameter tags | Physical words | Effects |
| --- | --- | ---: | ---: |
| `native_linux_hex_to_bin_v1` | [1] | 1 | 0 |
| `native_linux_hex2bin_v1` | [7,1,1,1] | 5 | 14 |
| `native_linux_bin2hex_v1` | [7,1,1,1] | 5 | 14 |

The actual source contains three functions, 25 blocks, and 150 instructions. Its largest block has 14 instructions, 15 typed parameters, and 16 physical words. No public call uses more than the existing six-word public ABI limit. No allocation, subview, new opcode, helper call, or compiler change is introduced.

The existing instruction budget is 65,536 and block budget is 8,192. Successful decode costs exactly 39 + 29 × count instructions and 7 + 3 × count blocks. At count 2,048 this is 59,431 instructions and 6,151 blocks. The latest high-character failure costs 59,413 instructions; the latest low-character failure costs 59,425. Successful encode costs 37 + 18 × count instructions and 7 + 2 × count blocks, reaching 36,901 and 4,103 at the largest admitted count. Scalar conversion costs 20 instructions and two blocks.

The source interpreter is derived from the actually qualified Fold69 typed VM. Its explicit twelve-region inverse retains the original budgets, exact types, memory checks, guarded observation conventions and counters. Existing catalog operations on u8, canonical booleans and scalar select are admitted with exact type rules; wrap arithmetic and checked shifts use their actual result width. This is a source-level adapter, not evidence that a native compiler has accepted or executed these new functions.

## Independent evidence and planned SOURCE20 controls

Pure JavaScript mathematical checks compare all 256 byte values with both the pinned Linux signed32 expression and literal ASCII membership. All 65,536 character pairs are covered, including 59,904 high-character failures, 5,148 low-character failures, and 484 valid pairs. Two independent live-arena references agree for all 3,416 ordered finite inputs. Three explicit counterexamples distinguish live overlapping behavior from snapshot implementations. The 128 complete literal observations are independent mathematical data.

The twenty Python source-control methods are frozen but **have not run**. They use four isolated modules and retain six observation lists. Planned counts are 3,416 corpus records, 1,024 literal/alignment records, 1,160 property records, 16 semantic mutants, 16 parser rejections, and 112 refusal records. The latter comprise six actual counted nonreturn paths when executed, 74 external-boundary refusals before a counted call, and 32 strict observer rejections. Planned parser/call/return totals are 34 / 5,622 / 5,616. Instruction, block, load and store totals must be derived from actual returned records and actual exception counter deltas; they are not filled with predicted values.

Every ordinary observation retains complete raw words, the whole input and output arena, both guards, exact load/store ordering, block visits and return value. The negative controls distinguish bool from int, reject incomplete observations, and preserve partial mutations on admitted errors. Failed VM calls do not invent returned context or memory traces.

## Provenance and retained diagnostics

The HIA syntax donor is the actual main229 `linux_string_v1.hepta`. The VM and testing structure donor is Fold69, whose SOURCE20 root review is `48260dd9bcd4cd159c17d9197f9a075d04a6ebe5`. Five complete parent-to-child transformations preserve the entire parent bytes; they do not transfer functional qualification.

The initial unexecuted scalar classification draft folded case before checking digits. The independent full-byte check caught the incorrect admission of control bytes 0x10–0x19. The corrected source uses the original byte for all three decimal tests. The rejected draft's exact identity and complete three-region inverse remain in the correction fixture. Its resource counts did not change.

Main229 was inspected at `bd098b41d354c1890a4717e7458056108e9a4c80`. The complete src directory listed 564 HIA files and no dedicated hex/ascii/digit/base16 component filename. Actual full reads of the string and kstrtoull implementations show an internal radix-digit helper, which is not these three Linux interfaces. Default-branch symbol searches returned no matches for the three Linux names. These observations are not described as a full-body symbol census of all 564 files.

All new paths are isolated under the hex component namespace, except the unchanged shared compiler lock. Frozen Onto78, existing interfaces and default-runtime policy remain untouched. SOURCE20, ordinary native qualification, constant-time behavior and full Linux acceptance remain separate unfulfilled gates.
