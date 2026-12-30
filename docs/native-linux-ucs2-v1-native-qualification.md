# Native qualification of the frozen UCS-2 components

This additive harness qualifies the existing five-function `linux_ucs2_v1`
module and the separate `linux_ucs2_compare_v1` module. It leaves their HIA
sources, authors, public ABI documents, source locks and prior source-only
records unchanged. Actual executed results belong in a separately retained
validation receipt; this document describes the boundary and reproduction
procedure and does not itself assert a completed native run.

## Compilation and reference boundary

The native build uses the original locked `hepta.hia.program.disjoint.v1`
compiler. It compiles both complete correct modules and their six declared
single-point incorrect variants. Each of the eight objects is produced twice
with identical bytes, admitted by the original native prelink gate and linked
without external subject imports. The existing complete-ELF decoder reconstructs
every exported stack graph under the unchanged 65,536-byte policy. No enlarged
stack budget, source truncation, replaced instruction, or default runtime change
is part of this harness.

`tests/linux_ucs2_v1_native_reference.py` takes six exact function regions from
Linux commit `7595a62d45ee1a2297eafa5f2ef5d0a45142d84d`, retained locally in
`tests/linux_reference/ucs2_v1_locked/lib/ucs2_string.c`. It checks the complete
source/header identities and the duplicate comparison source, then builds those
unchanged definitions with an explicit checked little-endian LP64 type bridge.
Two independent compiler invocations must produce identical shared libraries
with exactly the six expected exports, no undefined symbols and no `DT_NEEDED`
entries. Original regions, generated translation unit, compiler/toolchain
identities, dependency files, environment, commands and output bytes are retained.
The omitted `ucs2_strscpy` and its warning state are never compiled or substituted.

The original `ucs2_strncmp` returns C `int`; the native reference transports it
as `ctypes.c_int` and then maps the signed result into u64. Its negative result
therefore becomes `18446744073709551615` without an intermediate unsigned32
conversion. The other five original functions return unsigned long.

## Complete owned memory and read-only sharing

Every call records physical backing allocations, complete before/after bytes,
canaries, each logical view's independent offset/length/address, actual ABI words,
attempt/return events and the actual result. Metadata-admitted views must be
fully resident. Catalog probes with rejected huge or odd lengths are explicitly
metadata-refusal cases and are never passed to original C. Conversion sources
and mutable destinations are physically disjoint.

Comparison aliases use one actual HIA allocation for identical, shifted,
overlapping and same-base/different-length views. A shorter logical view does
not borrow the enclosing allocation's additional bytes. Complete backing storage
must remain unchanged. Persistent sequences retain the same native allocations
across their calls; only the catalog's explicit caller updates are applied.

The original C reference receives aligned unsigned16 pointers. When two shared
view offsets have equal parity, a single separately allocated C root preserves
the same physical sharing and relative offsets. When their parities differ,
no common root can align both pointers. Such cases use two independently aligned
C projections with the same logical input bytes. Their observations explicitly
record `aligned_disjoint_projection`: they compare original functional values
but do not claim that original C executed the unaligned alias topology. The HIA
side still executes the actual shared byte allocation.

Both HIA and original-C libraries are checked before loading, copied into fully
sealed memfds and loaded through their sealed descriptors. Every subject call
compares the complete original file, sealed file, seal set and loaded text before
and after invocation. All eight subject library identities remain separate.

## Catalog and protected probes

The runner covers both unchanged source catalogs, the unchanged alias literals,
both existing persistent sequences, and a separately authored native corpus.
The additional corpus includes all 65,535 nonzero unsigned16 code units in real
resident workloads and alias cases covering offset parity and each high count
bit. The model is independent of the HIA author/interpreter and original-C
builder; the runner also requires agreement with the earlier independent models.

Original C is called only when the bounded input has a defined original result.
Adapter metadata or required-read refusals are checked against the independent
models, with no fabricated original C refusal result. Incorrect HIA variants
must reproduce their exact declared counterexample while disagreeing with the
correct model/reference.

A separate child process places complete backing roots at an inaccessible page
boundary and makes source mappings read-only. Its focused probes include empty
and zero-budget operations, exact bounded exhaustion, missing terminators,
whole-unit conversion capacity, pre-scan shortage before destination writes,
conditional NUL, full-u64 comparison counts, independent alias boundaries and
metadata rejection. All accessible mapping bytes are retained and checked.
The process must return normally with the expected observations; a fault or
timeout fails qualification.

These guarded probes supply bounded native memory evidence. They do not expose
every native load's order or count, and the receipt explicitly declines such a
claim. The existing source-interpreter observations and proofs retain their
separate identity. A resident conversion witness spanning the original unsigned32
index wrap is not executed; the prior symbolic witness remains symbolic.

## Saved replay and scope

Saved replay rechecks complete source and tool bindings, every correct/incorrect
build and stack proof, original-C build provenance, exact catalogs, full backing
memory, alias topology, persistent identities, actual ABI arguments and paired
native attempt/return events. It requires the exact call totals and rejects
missing or trailing observations. Seven modified-observation controls test
return values, complete input preservation, destination guards, alias pointers,
full-u64 counts, original-C negative-result transport and loaded-text binding.
Replay makes no new subject or original-C calls, compilations, library loads or
guest executions.

The separate replay execution audit enforces that boundary. It admits only the
original stack decoder's exact GNU objdump command over a complete text region
bound to one of the eight qualified libraries. The full replay requires exactly
24 such static decoder attempts and zero rejected attempts. Library loading and
native entry wrappers also check the active replay guard. Other process or
library execution requests are refused and retained in the audit journal;
focused audit tests exercise those refusals before qualification.

The workflow `.github/workflows/native-linux-ucs2-v1.yml` restores the pinned
ordinary tools, checks the frozen authors and independent corpus, builds all
eight objects, runs both native processes and replays the retained observations.
Local entry points are:

```text
tests/test_linux_ucs2_v1_native.py --build --core-compiler CORE --disjoint-compiler-dir DISJOINT --output BUILD
tests/test_linux_ucs2_v1_native.py --run BUILD/report.json --output NATIVE
tests/test_linux_ucs2_v1_native.py --replay NATIVE/report.json --output REPLAY
```

Use fresh output directories outside the repository and an ordinary Linux
x86-64 LP64 Python runtime with memfd sealing support. Retained reports use exact
absolute artifact/tool paths. A relocated restoration requires a separately
tested procedure; the raw observation archive alone does not establish portable
reproducibility. This qualification does not run firmware consumers, change any
default kernel route, qualify guests, or close full Linux acceptance, which
remains **HOLD**.
