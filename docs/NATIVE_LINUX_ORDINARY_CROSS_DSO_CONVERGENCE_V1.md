# Ordinary external DSO convergence (#434 / #442)

The fixed #434 ordinary v5 proof admits 32 objects and 124 exports.
The fixed #442 ordinary math v15 external DSO contains 92 objects and
221 exports. Both historical packs remain intact. Direct static comparison
of their pinned source, actual object bytes and complete typed ABI found
exactly six wholly shared modules (33 symbols) with no partial module
overlap and no differing same-name source/object/ABI. All six source files
were also read from both independently pinned source workspaces and
verified byte-identical, including the external FLS source alias.

The remaining 26 ordinary-only objects (91 symbols) are linked as a new
standalone user-space extension DSO, with a single DT_NEEDED of the exact
existing math v15 DSO. Its actual native dynamic symbols contain eight
undefined canonical imports corresponding to 22 original typed call sites.
There are no duplicate definitions between the two DSOs: their union
contains 312 exports. This is not new original typed gate admission: the
original complete 32-object graph and receipt remain required, and the
missing-provider 26-object bundle was actually fed to the unchanged gate32
and rejected with code 10 and intact output canary.

A direct C consumer imports the same old 124 ordinary names and runs all
4,991 original model corpus rows under an actual protected 16KiB host stack
with 4KiB reserve and two guard faults. Each of two extension link orders
passes identically and the loader observes one math provider, one extension,
and zero old full-pack libraries. The C executable is identical across
orders and independently repeated output roots. Neither math v15's other
188 exports nor a new kernel callchain are covered by this test.

The actual loader refuses when the sole math dependency is missing. In an
isolated negative directory, all 92 math objects were linked with a single
previously compiled same-typed-ABI wrong FLS object; the substituted DSO
retains all 221 dynamic export names, but the real C consumer detects three
wrong values. It is never used in a positive route. The original complete
gate32 pack, original math DSO and both source locks remain byte-preserved.

Run `tests/linux_ordinary_cross_dso_convergence_v1_run.py --help` with the
fixed clean ordinary proof, math pack, exact closure receipt, actual math
sources including its separately pinned FLS source, qualified core compiler
and new output directory. This is ordinary external user-space loader and
provider convergence only. There is no new typed gate acceptance, static
inter-DSO kernel stack proof, default kernel, production or whole-Linux
acceptance claim.
