# Resident metadata routes through the statx dispatcher interface

This source candidate closes a concrete routing omission: the resident dispatcher previously sent syscall numbers 4, 5, 6 and 262 to its unsupported return even though complete finite metadata providers already existed. The new module routes those numbers to the existing providers and preserves all previous selected number classes, including statx 332.

The candidate is `src/x86_linux_vfs_dispatch_statx_metadata.hepta.in`, Git blob `7c35aae0d77b8f7a152d431d39bbbf2b7acf7df7`. It retains the public symbol `native_linux_vfs_dispatch_statx` and the same three-view, u64-result interface as parent `d7b8dd186100ba4efeff92abbbf54447c65a77ab`. **These two source modules are alternatives. A future build must select exactly one; linking both would duplicate the public definition.** No default builder or owner selection changes in this package.

## Complete source change

[source-derivation.json](source-derivation.json) records three ordered replacements with exact before/after strings, offsets in each step input, and complete intermediate identities. The changes add three imports, redirect only the false continuation of the original statx-number selection, and insert six metadata blocks. Both complete private helpers, the old 16 imports, and 41 of the original 42 main blocks retain their bytes. The remaining original block changes only its unknown-number continuation.

The delta has six blocks, 42 operations, three calls, six outgoing block edges, 54 new function-global definitions and nine loan ends. The full candidate has three functions, 19 imports, 53 blocks and 353 operations. Those counts describe source text, not compiled instructions.

## Provider interface

| Numbers | Complete existing provider | Request prefix | User view | State view | Saved parameter offsets |
| --- | --- | ---: | ---: | ---: | --- |
| 5 | `native_vfs_fstat` | 128 B, read-only | 4096 B, mutable | 9024 B, read-only | fd 24; output 32 |
| 4, 6 | `native_vfs_path_stat` | 224 B, read-only | 4096 B, mutable | 9024 B, read-only | path 24; output 32 |
| 262 | `native_vfs_newfstatat` | 224 B, read-only | 4096 B, mutable | 9024 B, read-only | dirfd 24; path 32; output 40; flags 64 |

All three complete provider declarations are `(readbuf,mutbuf,readbuf) -> (u64) effects(read,write,trap)`. Their fixed whole-file identities and complete entry extents are recorded in [inputs.json](inputs.json) and [source-derivation.json](source-derivation.json). Each new call block creates request, user and state loans, ends them in reverse order, and returns the provider's full u64 result. It does not interpret a provider result through the old 96-byte arena reply suffix.

The original request normalization remains: bytes 4 through 7 sign-extend the low 32-bit syscall number. The new exact number classes are disjoint from the 22 old selected numbers. The shape rejection remains -5 and all other unsupported numbers still reach -38. Provider errors, including their state/path/flags/address precedence, come from unchanged provider code. In particular, newfstatat retains its existing empty-name/nonnegative-fd descriptor fast path before ordinary flags filtering; this routing patch does not alter that behavior.

## Existing caller connection

The existing packet builder copies the saved 128-byte register packet followed by the 96-byte namespace packet. Thus the offsets in the table survive packet construction. Passing a complete namespace suffix does not mean every provider path reads it: fstat receives only the saved prefix, and the preserved newfstatat descriptor fast path bypasses pathname namespace resolution. The fixed resident bridge `a6ba048b750bc72b389c8396cb82d4c4eab8f9ac` already calls this dispatcher symbol, and the frame successor `83241332bd00342ae0f1f140b22963df0df96fde` already forwards its public resident entry through that bridge. Both files require zero source edits for this alternative provider.

The bridge uses context spans namespace [0,96), request [96,320), arena [320,4512), and state [4512,13536). Its existing staging helpers copy the complete 4096-byte user page into the arena prefix and copy it back after a normal dispatcher return. The new provider user subview is exactly that prefix. The existing raw-frame stat/fstat/lstat/newfstatat and raw-frame statx routes remain direct unit calls; this source does not reroute them.

This is a source-level dependency connection. Actual object selection, import/ABI compatibility, relocation resolution, capacity and stack properties of a new linked graph remain unobserved. The frame's original `native_linux_vfs_dispatch` cleanup dependency remains necessary and distinct.

## Finite metadata and memory conditions

The existing providers serialize 144 bytes within the logical user page beginning at 6291456. The retained statx 332 route still uses its separate 256-byte output contract. The three 144-byte metadata providers accept output addresses through 6295408; statx retains its separate last address 6295296. The final byte of a 144-byte metadata output at its upper bound is 6295551. They retain their resident RAM inode/open-description/namespace semantics and existing output fields. No additional timestamps, allocation measurement, device discovery, mounts, permissions model or Linux coverage are introduced by routing them.

Normal accessible views, a consistent saved frame/namespace/state, physically non-overlapping roots where required, and exclusive mutable output remain prerequisites. Provider failure before its emitter does not make the entire resident/frame pipeline write-free: packet construction, request normalization, staging and frame adaptation may already write. [abi.json](abi.json) preserves this distinction and the complete view contracts.

## Observation and remaining work

The new small [source-text-delta.mjs](source-text-delta.mjs) was used once on saved source strings. [source-text-delta.json](source-text-delta.json) records 361 successful relations: exact retained helper text, old import prefix, six complete new blocks, local types, unique new SSA names, provider declarations, nine precise borrowed views/loan ends and six typed block edges. The method is a limited text inspection, not a HIA interpreter, compiler, provider test or machine proof. There was no shell/process terminal.

This package made zero HIA, compiler, linker, device, native, guest, owner/loading or old-method calls. It changes no default runtime path and promotes no syscall or whole-system gate. Future adoption must select this one dispatcher alternative and establish the resulting build/runtime evidence separately; none of the old graph's object hashes, ABI counts, capacity bounds or stack conclusions are reused.
