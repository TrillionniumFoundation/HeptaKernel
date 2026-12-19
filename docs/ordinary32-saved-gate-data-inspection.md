# Saved ordinary32 gate inspection before loading

tools/check_ordinary32_saved_gate.py implements a data check for the fixed
original gate.o and already linked gate.so. It performs no library load,
compiler, linker, gate call, fixture or guest invocation. Its successful
runtime data state would be **GATE_DATA_PROFILE_PASS**, with new32_graph_admitted
and runtime_qualified still false.

**The saved binaries have not been parsed by this new checker.** Its source is
reviewable, but compatibility of the strict loading profile with the original
gate is unobserved. No actual program-header, dynamic-tag or symbol-table value
is asserted in the source packet's evidence.

## Fixed identity and scope

The original object is 151,384 bytes with SHA256
373a57f1ae1f8ace1d2489d2552415b0fe185fb9076dbfeb3cbfa5483ba2711b.
The original shared object is 160,552 bytes with SHA256
f37cc4762e77f1cd573f29a271c4a30e39b1305d306052e22e42223df52f0723.

Both come from the frozen provider recovery dependency. The complete .text
hash is fixed by compatibility/hia-view-prelink32-lock.json:
417a7ef09dd460f0672a5942a7833ecfc933ed53495711ae8d9ee2299d6881a9.
The checker requires exact original/shared text equality. Git blob identities
for these binary copies are computed only when their full actual bytes are
read; the source packet does not invent them.

The old loader in tests/hia_link_scalar_support.py compiled a gate and linked
it with ld -shared --no-undefined -Bsymbolic -z noexecstack before loading it.
This new checker reads that source as provenance only. It never imports or
calls that loader and does not rebuild the gate.

## Loading profile

The checker parses complete ELF64 x86-64 headers, section tables through exact
EOF, string tables, static symbols, dynamic symbols and program headers.
Section/header file extents cannot overlap. Nonempty runtime relocation
sections, constructor arrays, TLS flags, IFUNC symbols, undefined symbols,
writable executable sections and nonempty NOBITS state are rejected.

The profile requires one RX load mapping containing exactly the bound .text
bytes, an explicit nonexecutable stack, and unambiguous readable page mappings.
All allocated sections must map to their exact file bytes; writable and
executable flags must agree with the containing LOAD segment. Overlapping page
mappings with different permissions or file translations are refused.

Every dynamic function export must correspond to the same original object
function and linked static symbol, with equal offset, size, binding and
visibility. The f0 export must be global, default-visible and at the start of
the bound text. A legacy zero function-size field is accepted, but its entry
must still lie in the complete text extent. Positive sizes must fit within it.

The dynamic whitelist admits only string/symbol/hash descriptors, symbolic
binding and immediate-binding flags. It rejects dependency loading, initializer
and finalizer pointers/arrays, runtime relocations, text-relocation flags,
search paths, TLS and every unknown tag. SHT_DYNAMIC and PT_DYNAMIC must name
the same complete bytes; the table must terminate with zero DT_NULL entries.
The dynamic string and symbol descriptors are bound to whole mapped sections.

The checker validates both recognized symbol hash formats. Every SysV or GNU
bucket chain must terminate, use bounded indices, contain each dynamic export
once and match its symbol's bucket/hash. Every function, including f0, must be
reachable through the exact whole table. GNU bloom false positives are valid;
a false negative for a required export is rejected. Hash sections are bound
to the same bytes the loader would map.

These are conservative rules for the fixed gate. If an actual retained binary
fails a rule, the result stays a data-check failure. The source packet does
not claim the old binary already satisfies this profile.

## Why checking must precede a load

ELF dynamic metadata can request dependencies and initialization/termination
functions. LOAD segments define the file-to-memory image. Those properties
must be examined before a future worker loads the gate; inspecting only the
f0 entry after a load would occur too late for initializer side effects.
See the official [gABI dynamic-linking specification](https://gabi.xinuos.com/v42/elf/08-dynamic.html)
and [program-header specification](https://gabi.xinuos.com/v42/elf/07-pheader.html).

GNU hash layout and lookup were checked against the original glibc
[dl-setup_hash.c](https://github.com/bminor/glibc/blob/master/elf/dl-setup_hash.c),
[dl-lookup.c](https://github.com/bminor/glibc/blob/master/elf/dl-lookup.c) and
[dl-new-hash.h](https://github.com/bminor/glibc/blob/master/sysdeps/generic/dl-new-hash.h)
sources. Their exact fetched file blob hashes and full content identities are
recorded in primary-source-bindings.json. The readers here are independently
written; no external implementation text is copied.

## Data copies and caller obligations

The CLI accepts --object, --shared and a fresh --output directory. Input gate
copies must be regular, single-link mode-0600 data files. Reads use no-follow,
nonblocking descriptors, bounded whole reads, stable descriptor/path checks
and complete EOF. A successful check creates only mode-0600 gate.o, gate.so,
policy.json and report.json. Original inputs, source and output copies are
reread before success.

A report-finalization failure preserves the original report and attempts a
gate-inspection-failure.json marker, also writing failure details to stderr.
A future controller must require successful process termination, retain full
stderr and reject that marker. Marker absence alone proves nothing if its
write failed.

This checker never performs the next steps. A separate finite worker must own
its process lifetime, load only the exact checked copy, bind every byte of
loaded text and every dynamic function address, then make one new f0 call on
the newly prepared 32-object bundle. Its three buffer roots, all output and
workspace bytes, full result and canaries need independent observation.
Historical gate fixtures are not replayed.

## Source verification

The source packet includes an actually evaluated independent JavaScript model
of the policy and synthetic hash data: 17 source/identity relations, eight
accepted controls and 52 rejected controls. The controls include forbidden
initializers/dependencies/relocations/flags, duplicate or unterminated dynamic
tables, out-of-range or cyclic SysV chains, unterminated GNU chains, bad
buckets and bloom false negatives. They are data arrays, not executable ELF
subjects.

Those controls do not execute or prove the Python checker. No Python AST or
runtime check, original ELF parse, archive restoration, load or gate invocation
has happened here. The first unreviewed source was tightened to bind complete
hash sections to loader mappings and validate every chain before name lookup;
the source delta is retained. Actual gate and native graph qualification
remain open.
