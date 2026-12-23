# Native integration for clocks_calc_mult_shift

## Contract and current qualification

This increment registers the existing supplied-value `clock_mult_shift` leaf in
the ordinary Linux time harness. The leaf source checkpoint is
`af6e10858a9cce163da9afbdfb676c46fcf1adff`; its original 24 source controls
already passed. This integration is a source candidate. Its new controls,
ordinary object build, native calls, saved replay and hosted workflow have not
run yet.

The public entry is `native_linux_clock_mult_shift_v1`. It receives three raw
u64 words and one mutable byte view: parameter codes `[1,1,1,7]`, five flattened
machine words, result code 1, effect mask 12, metadata contract 1. The output
must have exactly eight bytes. A successful call returns zero and publishes
two complete little-endian u32 fields: multiplier at offset 0 and shift at
offset 4. Status and packed result bytes remain separate.

The leaf normalizes each scalar to its low 32 bits. The adapter preserves the
original complete raw words in every recorded argument. Output-shape refusal
precedes a zero normalized source-frequency refusal. Both return raw-u64
EINVAL and preserve the complete caller output. Zero target frequency and zero
maximum seconds remain accepted inputs.

The original search checks shifts from 32 down through 1. Exhausting every
candidate publishes the low 32 bits of the last shift-one quotient together
with a shift field of zero. The adapter retains this case and uses the original
independent wide-integer model; it does not reimplement the search.

## Adapter and source dependency closure

`tests/linux_clock_mult_shift_native_cases.py` clones every field of each
original case and independently owns its entire output. It adds the strict
`clone_args` interface required by the shared harness. Its expected result
delegates directly to `linux_clock_mult_shift_v1_reference.expected`.

The 2,178 original rows retain their identifiers, repeated stimuli, origins,
raw three-word inputs, output lengths and poison bytes. The original cases,
reference, HIA, author, ABI, Linux lock and source controls are unchanged.

The adapter declares all 14 complete author data pins, including the original
units HIA fixture, ordinary compiler lock, preceding cyc2ns ABI, and eleven
complete pinned Linux source/type files. Each pin checks canonical regular
file identity, full length, SHA256, Git blob identity, mode and read stability.
The generic `source_paths` inserts these dependencies only for this component
before its existing Python AST traversal. Other component branches do no new
data reads.

The ordinary static helper remains the published
`8ee2dcae191015a71a8301a4559e853da09a16a6`. This entry uses its existing u64
view contract. It adds no bool exception, profile change, tool capacity or
stack-budget relaxation.

## Complete buffer observation

Only this new component adds the eight alignment offsets 0 through 7.
The existing cyc2ns offsets remain 0 through 7; every other existing component
retains its previous policy. Every call keeps an independent mutable output
allocation with the original prefix and suffix guards. Complete scalar words,
all output bytes and every guard byte are compared.

The planned campaign consists of 2,178 rows at eight offsets: 17,424 public
calls and 34,848 begin/return events. The corpus contains 17,886 payload bytes
per single pass, giving 1,319,208 complete allocation-span bytes across eight
passes. Source-level synthetic observations are explicitly recorded as model
controls; they provide no native execution credit. Actual call, success,
refusal, loaded-text and replay totals must come from a future fresh campaign.

The shared `run_host`, `verify_host`, allocation, flattening, sealed loader,
ABI checks, complete text comparison, decoder and stack functions are unchanged.
The existing run/build/verify interfaces remain available:

```sh
python3 -I -S -B tests/linux_time64_native.py build \
  --component clock_mult_shift --core-compiler /absolute/qualified/core \
  --disjoint-compiler-dir /absolute/qualified/disjoint \
  --output /absolute/fresh/mult-shift-build
python3 -I -S -B tests/linux_time64_native.py run \
  --build-report /absolute/fresh/mult-shift-build/report.json \
  --output /absolute/fresh/mult-shift-host
python3 -I -S -B tests/linux_time64_native.py verify \
  --report /absolute/fresh/mult-shift-host/report.json \
  --output /absolute/fresh/mult-shift-replay
```

These commands describe the interface and are not execution evidence.

## Pure integration controls and historical proof

The shared suite retains the preceding 92 controls: 78 shared test methods
and the unchanged 14 cyc2ns adapter tests. Historical native/Make/workflow
assertions are evaluated on explicitly reconstructed complete parents whose
Git identities are checked. Two prior cyc2ns methods additionally reconstruct
the preceding launcher and CI files; their complete original bodies are
restored by exact documented substitutions. The earlier 66 test methods
remain byte-for-byte identical.

Twelve new current-source integration controls and fourteen independent
adapter controls cover the exact ABI, every old component's alignment policy,
all author pins, wrong data identities, complete packed fields, raw high-bit
arguments, every refusal buffer, synthetic output/guard/geometry corruption,
explicit source discovery, full machine-function preservation, source launcher,
Make recipes and workflow triggers. Complete parent fixtures bind the
preceding shared controls and launcher. No old oracle or module global is
monkeypatched.

The original leaf's 24 source tests are not repeated by the integration suite.
The unified source launcher adds a separate `clock_mult_shift` branch for
future clean-checkout use. It copies exactly 24 pinned inputs into a fresh
outside-checkout stage, uses isolated Python, preserves every input byte and
mode, and retains all six original observation families plus author refusal
records and actual interpreter counters. The previous six launcher branches
are unchanged. Configuration totals of 120 tests and 60,362 vectors describe
all seven source branches; they are not a claim that this increment ran them.

## Make and workflow

The new target is `test-linux-time64-clock_mult_shift-source`. It uses the
existing `time64_alias_logged` macro and the unified leaf launcher. All prior
recipes, logging, tool restoration, native commands, replay commands and
artifact settings are retained. The ordinary workflow adds one matrix value
and only the source/data trigger paths needed for this component. No workflow
is manually dispatched by this change.

A reproducible source invocation is:

```sh
python3 -I -S -B tools/run_linux_ktime_leaf_checks.py \
  --component clock_mult_shift --root /absolute/checkout \
  --output /absolute/fresh/mult-shift-source
```

The output must be fresh and outside the checkout. This supplied-value helper
does not read a clock, select hardware, update a task or alter a default kernel
path.
