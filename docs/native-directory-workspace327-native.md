# Native ordinary-buffer qualification of the 327-page workspace

This is a separate ordinary seven-object graph. The four HIA modules and ABI
contracts were published by the source derivation. This campaign links claim,
memory and initial dual-root mapping. It does not load privileged activation
or select a default runtime.

Source checks, compiler processes, original native gate calls, ordinary subject
returns, saved observations and guest executions have separate counts. Saved
verification performs zero new HIA compilation, native gate calls or subject
invocations.

## Geometry

| Item | Exact value |
| --- | --- |
| Logical directory owner | 1,336,192 bytes, 0x146380 |
| Rounded payload | 327 pages, 1,339,392 bytes, 0x147000 |
| Payload interval | [0x620000, 0x767000) |
| Logical owner end | 0x766380 |
| Space beyond the logical owner | 3,200 bytes |
| Guards | [0x61f000, 0x620000), [0x767000, 0x768000) |
| Entire RAM reservation | 329 pages |
| Workspace indices in each complete 3,072-word table | [1568, 1895) |
| Low page-table indices | [32, 359) |
| RAM admission record | 24,576 bytes |
| Mapping input / record / scratch | 221,696 / 271,104 / 24,576 bytes |
| Claim boot / control / payload | 16,384 / 24,640 / 1,339,392 bytes |

Physical-looking values in host calls are serialized integers. Payload pointers
are ordinary private host allocations. Successful host zeroing does not
establish physical RAM ownership or a runtime lease.

## Closed graph and original qualifications

The graph has seven complete objects, 18 typed ABI records, seven rel32 call
sites, 12 complete exports and 5,984 metadata bytes:

1. New directory workspace claim.
2. New directory workspace mapping.
3. New directory workspace RAM admission and checking.
4. Original initial domain paging.
5. Original domain owner.
6. Original E820 provider.
7. Original reservation provider.

Released Core, Views and Disjoint locks remain mandatory. Claim uses its declared
Disjoint profile. Each object compiles twice with an empty PATH and identical
complete output. E820, reservation, paging and owner are separately reproduced,
admitted and compared as complete objects. A 256-page workspace receipt is
never relabelled as a 327-page result.

Thirteen complete generic functions from the pinned original workspace builder
are preserved byte-for-byte in an independent namespace. Typed metadata,
whole-text relocation binding, original cap24 gates and complete-export stack
analysis remain intact. No original module globals are patched.

A fresh closed build uses 24 subject-object compiler processes and five
original gate compiler processes/calls, with zero subject entries. The host
campaign adds one original gate compilation and three actual native gate
refusals: missing memory, missing reservation and duplicate E820.

The standalone stack policy remains 65,536 bytes, factor three, 4,096 additional
reserve bytes and one external call return. The observed complete graph requires
65,200 bytes. A larger kernel caller requires new complete-caller and full-image
stack proofs.

## Independent expectations and live observations

Two byte models derive from complete pinned original workspace models. Only the
listed geometry, magic, symbol and schema substitutions are permitted; their
complete inverses recover the original bytes. Five unchanged fixture constructors
retain the independent pool/domain basis. HIA is not interpreted for expected
results.

The deterministic matrix contains 10,887 ordinary calls:

| Export family | Cases |
| --- | ---: |
| RAM admit | 685 |
| RAM check | 3,093 |
| Claim | 132 |
| Mapping prepare | 87 |
| Mapping check | 6,890 |

It covers one-byte E820 holes and reservation conflicts in all 329 pages;
all 3,072 record words; both complete 3,072-word proposed tables; every
address/permission bit at selected first, old-boundary and final payload leaves;
all mapping header words; input snapshot page boundaries; shape and full-u64
refusals; retained-root reuse; and nonempty allocation tails. Successful claim
checks all 1,339,392 payload bytes, including the 3,200 bytes after the owner.

Every observation retains complete before/after roots, complete 4 KiB guards
on both sides of each allocation, exact decimal u64 lengths and returns,
allocation identities and retained pointers. A bounded content-addressed zlib
store holds the complete bytes. The invocation journal separates ENTER and
RETURN. Late failures retain and compare the real provider-written scratch.

The library is copied into a fully read-back Linux memfd, sealed against write,
growth, shrink and further seal changes. Actual write/grow/shrink attempts must
return EPERM. The descriptor remains open through the campaign. Every export
address and the complete loaded text are compared before, throughout and after
subject calls.

Three synthetic observation controls change a RAM protocol word back to 258,
introduce a nonzero byte after the logical owner, or remove the final leaf in
the second mapping table. The independent observer must reject each. These are
zero-native-call observation controls, not compiled HIA mutants.

## Saved verification

Saved verification rejects compiler arguments. It rereads all source, tool,
build and artifact receipts; complete linked and loaded text; original gate
artifacts; all guards and roots; retained pointer/allocation continuity; the
invocation journal; and every independent expected result. It also rechecks the
three observation refusal controls. Source checks include a real JSON
round-trip regression so metadata types survive report serialization.

Saved output goes to a new directory. The original run, status and source
snapshots are never rewritten. Failures preserve actual partial observations;
pending gate counts are unknown rather than reported as zero.

## Commands

~~~sh
python3 -I -S -B tests/test_directory_workspace327_source.py -v

python3 -I -S -B tests/test_directory_workspace327.py \
  --core-compiler /qualified/core/native-compiler-rebuilt-2 \
  --views-compiler-dir /qualified/views \
  --disjoint-compiler-dir /qualified/disjoint \
  --output /new/workspace327-campaign

python3 -I -S -B tests/test_directory_workspace327.py \
  --verify-only /new/workspace327-campaign/report.json \
  --output /new/workspace327-saved
~~~

A separately built and fully verified new 327-page graph can be consumed with
the --build-report argument instead of compiler arguments. Its upstream counts
remain separate from the consumer's new counts. The optional Make fragment is
tools/directory_workspace327_native.mk.

## Adoption still required

The initial mapping proposal retains loader aliases at complete table indices
1552 through 1556. Privileged activation requires those aliases absent. This
difference is not bypassed. Separate 327-page retirement, both-domain/root
binding, guard activation and lease ownership must be implemented and qualified.
Current default/PIT/TLS sources and the complete caller graph must be reread
for integration. Original 256-page paths remain unchanged.

A proposed outer directory transaction can use 608 of the 3,200 bytes beyond
the logical owner: raw160 [1336192,1336352), field-plan320 [1336352,1336672),
and control128 [1336672,1336800). This does not change the owner or page count.
Initial fresh claim zeros the complete rounded payload once; subsequent
nonfresh claim returns EBUSY without changing it. RAM check has no payload
argument, and mapping check uses its separate packet/record/scratch roots.
A future lease must cover the complete rounded payload and preserve these
phase records during checks. Their actual runtime adoption is outside this
frozen ordinary campaign.

This campaign has zero guest boots, privileged activation calls, real CR3
writes, physical publications, default syscall completions or Linux-acceptance
promotions.

