# Ready selection through the qualified bit-scan component

## Implemented source

The new src/x86_ready_choose_bit_scan.hepta.in implements a pure unsigned64 ready-bitmap selector. It imports the existing native_linux_fls64 scalar provider and preserves the old selector's input validation and result contract.

The candidate is a separate source file. It changes no existing caller, atomic operation, IRQ path, task state, startup image or build selection. No HIA compilation, HIA interpreter/model, Python or native execution has occurred. The recorded result is static source review and JavaScript integer-data comparison.

| Role | Exact whole source |
| --- | --- |
| New candidate | e200252d4345a9b75dc7d59ced5f9e73ef3c3a9c; 2,291 bytes |
| Qualified bit-scan provider | e14280f013433cae97b001e80c2accbfbb2a4f32; 2,118 bytes |
| Original ready selector | 812fd7d44ac55100673a2645baef756902201904; 2,125 bytes |
| Existing test and independent oracle | 9ae40fb1359d7ce1f65410d0496989e0781e038c; 4,829 bytes |

source-relation.json includes every complete SHA256 and Git identity, the interface, the exact unchanged admission block and the complete original oracle definition's identity.

## Interface

    native_x86_ready_choose_bit_scan(ready:u64,count:u64,current:u64) -> u64
    effects(trap)

    import native_linux_fls64(u64) -> u32 effects(trap)

The module uses the existing link-views profile but contains only scalar values. There are no buffers, pointers, loads, stores, borrows or process operations.

The caller supplies a coherent ready mask and cursor. The candidate returns:

- 65 if count is outside 1..64, current is not below count, or ready contains any bit beyond count.
- 64 if the input is valid and no task is ready.
- Otherwise, the first ready index after current in circular order. The current task may be selected after all other indices have been considered.

This matches the original independent oracle, which enumerates ready indices and minimizes (index-current-1) modulo count. That original 240-byte oracle definition is retained unchanged in its existing source. It was read as data and was not imported.

The candidate invokes the bit-scan provider at most once. Invalid and empty inputs return without that call. The imported provider's contract is zero for zero and the one-based highest set-bit position for a positive u64. The candidate always supplies a nonzero one-hot word.

## Algorithm and full-domain source argument

The original count/current admission block is byte-identical. Width 64 branches around the high-bit right shift; narrower counts use the same shift-and-zero check as the old source. Therefore every later path has 1<=count<=64, 0<=current<count, and no set bit outside the declared width.

For a valid nonempty mask, the candidate first considers the suffix strictly above current. A nonempty suffix contains exactly the ready indices that occur before a wrap. Its least set index minimizes the original cyclic distance. If the suffix is empty, wrapping makes the least set index of the whole mask the next candidate.

The special current 63 path chooses the full mask directly. Admission implies count 64 on that path. Every other current is at most 62, so next=current+1 lies in 1..63. The value boundary=1<<next fits u64 exactly. The suffix mask is then 0-boundary using explicit unsigned wrapping. No candidate instruction shifts by 64 or relies on a checked left shift discarding high bits. Counts 0, 65 and UINT64_MAX are rejected before any count-based shift.

Let x be the selected nonzero word and let k be the index of its least set bit. In unsigned64 arithmetic, x & (0-x) equals 2^k. This remains true for bit 63: subtraction wraps as defined, and the one-hot value retains its unsigned64 bit pattern. The source uses int.sub.wrap and bit.and explicitly.

Applying fls64 to 2^k yields k+1 in 1..64. The u32-to-u64 int.cast is an exact unsigned widening. Subtracting 1 yields k in 0..63 and cannot underflow. Thus valid nonempty input cannot collide with the idle 64 or invalid 65 codes.

The proof depends on the named provider's mathematical contract. It does not assume that this candidate has already been compiled, that an image contains the correct provider, or that a real scheduler has used the result. The existing provider source is unchanged.

No speedup is claimed. The old implementation already has a bounded search, and the qualified fls64 implementation itself has a bounded loop. The change establishes an explicit reusable scalar dependency.

## Actual static and mathematical checks

data-check-method.js is a pure JavaScript check. It first verifies all four complete source identities. Its source checker parses ordinary HIA instructions as text, checks operand and successor types, confirms the exact import and widening, rejects non-scalar operations, and walks the finite CFG. It does not interpret or execute those HIA instructions.

The actual structure result is one function, nine blocks, 33 typed operations and 49 distinct SSA names. Every block is syntactically reachable. The longest candidate path has seven blocks and at most one imported call. Checked-shift reachability is supported by the source argument above; the checker does not present itself as a compiler or proof solver.

The arithmetic check compares an integer projection of the candidate with the original oracle's independently expressed cyclic-distance rule. It uses a separately declared deterministic xorshift sequence, not a replay of the original Python random generator or native campaign.

| Data group | Comparisons |
| --- | ---: |
| Every mask/cursor for widths 1..12 | 90,114 |
| Boundary masks for every width 1..64 | 10,400 |
| Upper-bit rejection | 2,016 |
| Out-of-range cursor | 384 |
| Deterministic mask samples | 8,192 |
| Complete stable-mask fairness transitions | 132,887 |
| Every u64 one/two-bit mask with every cursor | 133,120 |
| Out-of-range count | 27 |
| Total | 377,140 |

All 377,140 mathematical comparisons pass. The distribution is 372,431 selected indices, 2,282 idle results and 2,427 invalid results. There are 8,068 complete stable-mask cycles, with 132,887 transitions and no repeated ready task before the cycle finishes.

The transcript fingerprint is 618fca94c7f55f6b. It is FNV-1a64 over ready/count/current/projected-result, each encoded as a little-endian u64, in the saved recipe order. The fixed seed is 8180d8ff3474d870 and its terminal value is b677e1e0db33b00e. These identify the recorded mathematical data check; they are not native fingerprints.

The combined saved method binds the final source and reproduces the structural and mathematical results. The earlier draft used a left shift of UINT64_MAX; source review replaced it with the exactly representable one-bit shift above. The mathematical result is unchanged, and the saved method and result bind only the final source.

## Existing caller gap and next source boundary

The separate caller audit at 9463e097d11298cfb665800d56f2f77c89a5fede inspected all 497 src files and found no non-library direct call to the 24 qualified components' 57 export symbols. The old ready selector's complete body appears 38 times in 16 files, including actual local source call edges:

- x86_native_ready_claim.hepta: f0/select calls the copied f1 selector.
- x86_native_idle_select.hepta: f0/choose calls the copied f1 selector.
- x86_native_dispatch_policy.hepta: exported f0 reaches copies f3, f5, f7 through f2, f4, f6.
- Composed dispatch sources also retain copies, sometimes with additional unreachable duplicates.

This packet adds an explicit scalar helper suitable for later source wiring. It does not replace those copies. The existing kernel-tlb caller profile and this link-views candidate are distinct; adoption requires an explicit profile/interface mapping and whole enclosing-caller review. A source-copy or symbol-name match cannot establish that adoption.

The existing native test harness still targets the old selector and includes compiled mutation tokens for its old loop. It remains unchanged and unexecuted. Its independent oracle remains the specification, while any future candidate build or runtime exercise is a separate task.

The old ordinary32 native transport path remains paused. This scalar packet does not reopen that path, run an old subject, or change any original evidence to success.
