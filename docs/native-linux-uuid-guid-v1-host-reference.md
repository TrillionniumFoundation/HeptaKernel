# Linux UUID/GUID C reference adapter

This is a source-only fixture for deterministic validation and parsing at Linux commit 7595a62d45ee1a2297eafa5f2ef5d0a45142d84d. Actual C compilation, actual preprocessor dependencies, ELF validation and native comparison remain pending.

## Interface and owned roots

The validator wrapper takes a captured-input pointer and unsigned 64-bit length. The two parser wrappers also take an output pointer and unsigned 64-bit output length. All return unsigned 64-bit carriers.

The validator admits input lengths from 36 through INT64_MAX. A shape refusal returns zero before loading captured bytes. The parsers admit the same input lengths and output lengths from 16 through INT64_MAX. A parser shape refusal returns the unsigned encoding of -256 before reading either root or writing output. Each root is a complete resident, stable owned byte range; parser output is exclusively writable and physically disjoint from input.

An admitted original validates exactly the first 36 bytes. The four separators must be hyphens, and the other 32 bytes must be ASCII hexadecimal digits. Neither a NUL nor any UUID version/variant-bit restriction is required. Captured suffix bytes starting at offset 36 are ignored. Original syntax failure is -EINVAL, carried as unsigned 64-bit; parser success is zero. UUID preserves wire byte order. GUID reverses the first four bytes and the following two two-byte fields, preserving the final eight bytes.

Logical checks at INT64_MAX and other huge u64 lengths are pure domain checks. They do not represent actual enormous allocated roots. The resident fixture catalog separately retains actual buffers of lengths up to 65536.

## Observing the original output

After shape admission, each parser wrapper initializes an aligned original uuid_t or guid_t local from all 16 caller output-prefix bytes. It increments the private entry counter immediately before calling the complete unchanged original parser.

After the original returns, the wrapper unconditionally copies the local's 16 bytes back to the caller output and then returns the original status. This observes the original final output value on both success and error. It also supports unaligned owned output without passing an unaligned typed pointer to the original. The output suffix is untouched.

The observation is of final bytes. It does not establish that the original performed no store, distinguish a same-value store, reproduce intermediate stores, or promise atomicity. The wrapper itself performs the final 16-byte copy after every admitted parser call. No output byte is read or written for a shape refusal.

## Entry observation

Each wrapper first resets a private volatile u32 counter. It increments once immediately before its selected original call after shape admission. The adjacent observation getter returns that count in the low 32 bits and a fixed zero in the high 32 bits. There is no WARN counter.

The selected original is entered once even for syntax failure. A validator return of zero alone cannot distinguish shape refusal from an admitted invalid prefix. The counter counts one selected logical entry; a parser's nested validation and hexadecimal helpers are not additional entries. Wrapper/getter pairs must be serialized.

## Complete original source and host dependencies

The single translation unit includes the complete unchanged lib/ctype.c, lib/hexdump.c and lib/uuid.c. The original include/linux/ctype.h, include/linux/hex.h and include/linux/uuid.h are forwarded without edits. Twelve explicit host shims supply scalar types, declarations, annotations and compile-only support. The planned exact compiler dependency set is therefore 19 files: one wrapper, three original C files, three original headers and twelve shims.

Compilation must use the host lock's GNU11/LP64/unsigned-char profile, no system header search, no libc link, hidden original symbols and no undefined imports. The actual retained -MD -MF dependency file must resolve to exactly the locked 19-member set. Dynamic exports must consist of the three selected reference wrappers and their observation getter.

The selected call graph is uuid_is_valid, or uuid_parse/guid_parse through the unchanged private __uuid_parse, original ctype table and hex_to_bin. This is ordinary parser functional comparison; no other use of the hexadecimal helper is analyzed or exercised.

Complete original files also contain unrelated random-generation and formatting functions. They are neither selected nor exported. The get_random_bytes, snprintf and get_unaligned host dependencies deliberately trap if accidentally reached; they are compile-only support, not replacement implementations. No random bytes are returned, no entropy source is substituted, and no random UUID-generation test is executed. CONFIG_PRINTK is forbidden in this fixture.

## Original KUnit rows

Both complete parser tables in lib/tests/uuid_kunit.c are statically extracted: three valid strings with their UUID/GUID initializers and three invalid strings. The four original parser test functions describe 12 calls in total. This is a count of source rows and loop bodies; no KUnit function is compiled or run.

The short invalid C string has its resident NUL before byte 36. Its exact raw C-string root is an adapter shape refusal. A separate root padded to 36 bytes preserves that original NUL and is admitted to the original parser, which rejects the syntax. Both cases are retained explicitly. Other original random-generation tests and the fs/efivarfs/inode.c consumer remain data-only evidence without integration or execution claims.
