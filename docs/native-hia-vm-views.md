# Exact anonymous-VM privileged calls with disjoint borrowed views

The isolated `hepta.hia.program.vmviews.v1` profile admits two named
anonymous-VM terminals through ordinary borrowed-view arguments. It retains
the existing constant-disjoint sibling proofs and transitive effect checks.
Its metadata is separate from the ordinary view-link format. This is a
compiler and ABI qualification; it does not establish default anonymous
syscalls, physical ownership, hardware publication, or full Linux acceptance.

The implementation and release contract are:

- `tools/hia_vm_views_overlay.py`: source-only compiler authoring.
- `tools/bootstrap_hia_vm_views.py`: isolated native rebuilds and release
  validation.
- `tools/vm_views_contract.py`: strict host observation of the new metadata,
  exact imports, and final linked caller text.
- `tests/test_hia_vm_views.py`: compiler admission, transport, capacity,
  backward-compatibility, and static terminal-binding qualification.
- `compatibility/hia-vm-views-toolchain-lock.json`: exact qualified sources,
  compiler bytes, import signatures, and stable evidence identities.

All prior profile implementations and toolchain locks remain unchanged.
The ordinary native prelink gate continues to reject the new metadata.
There is no qualified unified gate for an arbitrary mixed ordinary and
privileged graph.

## Exact imports and effects

Only these privileged imports are admitted:

| Public name | Borrowed parameters | Result | Effects | Native scalar words |
| --- | --- | --- | --- | ---: |
| `native_disk_init_anon_publish` | `readbuf, mutbuf, readbuf` | `u64` | `privilege, read, write, trap` | 6 |
| `native_disk_init_anon_zero` | `readbuf, readbuf, readbuf` | `u64` | `privilege, read, write, trap` | 6 |

Each view supplies its pointer and length in the existing register ABI. The
effect mask is exactly 30. Exact name, parameter order, arity, result width,
and effect mask are checked together. Declaring one of these names without
privilege is refused. Other imports cannot declare privilege. Allocation,
atomic effects, raw hardware operations, and arbitrary privileged names are
not added to this profile.

Ordinary nonprivileged view imports remain available under their existing
rules. Internal calls must admit every effect of their callee, including
privilege; indirect propagation through an ordinary helper does not hide
those effects. The new profile adds no pointer conversion operation.

The frozen terminal ABI is separately specified in
`compatibility/disk-init-anon-privileged-abi.json`. Its publisher consumes a
128-byte request and two 4096-byte page-table views. Its zeroer consumes a
64-byte request and two full 4096-byte metadata-capacity views. The request
retains a separate logical used length in the range 105–4096. The
[zero-reader release update](native-hia-vm-views-zero-readers.md) records this
semantic capacity change and its qualification. Callers of the earlier
used-length terminal contract must update both metadata views; unchanged
compiler bytes do not establish compatibility with that earlier contract.
Length, topology,
ownership, CPU-state, and physical-memory checks belong to those native
owners and their callers. An accepted compiler import does not prove them.

The release binds the corrected publisher request admission: an 8-byte
aligned 128-byte request is distinct from the three page-aligned table
roots. No source produced before that alignment correction is used as the
release's terminal implementation.

## Borrowing and metadata

The accepted caller pattern takes fixed literal sibling slices from a
caller-owned context, passes them to a local helper with fresh formal
roots, and derives any dynamic exact metadata prefix within that helper.
Derived loans end in the same block. The disjoint proof rules, overflow
checks, parent-loan exclusions, and runtime view-range checks are retained.
No dynamic sibling-disjointness proof rule is introduced.

New objects use `.hia.vabi`, magic `HIAVMW01`, header version 1, and
320-byte records with contract number 3. Ordinary `.hia.abi` records are
not substituted for these records. The strict observer requires authored
expected signatures and checks every record, unused type slot, name
padding, symbol, external call count, and relocation. External calls must
be the expected `R_X86_64_PLT32` sites with addend -4 and the native `call`
encoding. Final caller text may differ only at those declared relocation
sites, and the original privilege metadata must remain present.

Nonprivileged imports can be compared with unchanged contract-1 provider
records. That comparison is a host structural check. It is not a new
native prelink gate and does not admit arbitrary privilege into the
ordinary gate. The qualification executes the unchanged native gate on an
ordinary provider, a new-format provider with no imports, and the
privileged probe. The ordinary provider succeeds; both new-format objects
are refused, including the one whose machine text matches the ordinary
provider exactly.

## Measured compiler capacity and bootstrap provenance

The old disjoint compiler has 113 instructions of remaining space below
its compiler-source cap. The exact new implementation needs 272 additional
instructions. The new compiler-source profile therefore has a measured,
bounded capacity of 10,240 instructions. Payload capacity stays at 8,192.

| Authored compiler | Functions | Blocks | Instructions | Source bytes |
| --- | ---: | ---: | ---: | ---: |
| Locked disjoint compiler | 139 | 1,839 | 9,887 | 579,022 |
| Compiler-only bridge | 139 | 1,844 | 9,927 | 581,348 |
| Exact VM-view compiler | 139 | 1,894 | 10,159 | 598,354 |

Source-byte counts in this table measure the rendered authoring document
before replacing its compiler input header. The release records the exact
successor source separately by SHA-256.

The new compiler-source header is `hepta.hia.vmview-compiler.v1`. Every
existing compiler-source profile retains its 10,000-instruction cap;
existing and new payload profiles retain their 8,192-instruction cap.
Function, block, relocation, and private workspace layouts are unchanged.
The instruction counter is a source admission bound; no new instruction
array or wider private workspace is allocated by this capacity change.

The pinned upstream authoring commit remains
`f33d8da316de8fdf27b504371f1a5310997ff548`. Python only authors HIA text.
All executable machine bytes come from unmodified native HIA producers:

1. The locked kernel compiler compiles the 9,927-instruction bridge under
   its existing capacity. The bridge adds only the new compiler-source
   header and its capacity. It has no VM payload mode or privilege token.
2. The bridge rebuilds its own source under the new compiler-source
   header. Its two executable outputs are byte-identical.
3. The bridge compiles the complete VM-view compiler. Three native
   successor rebuilds then reproduce the complete executable exactly.

Every native compilation uses an empty `PATH`. The bootstrap rereads the
original source manifest, upstream provenance, producer qualifications,
and tool identities before success. There is no new external seed, binary
patch, machine-code generator, or modification of a shared compiler
directory.

## Original local release qualification

The original candidate run and an independent release run both passed on
2026-12-12. The release run reproduced the candidate lock exactly and
passed `validate_compiler()` after rereading all 553 retained artifacts and
48 canonical source inputs. Those are two reproductions of the same
qualification, not two additions to distinct coverage.

The immutable historical receipt is
[`validation/native-vm-views-toolchain-20261212.json`](../validation/native-vm-views-toolchain-20261212.json).
It binds the release and candidate reports, full refusal and capacity
cases, old-profile identities, corrected terminal sources, and API handoff.
Its original zeroer source binding precedes the separate reader repair.
Current consumption uses the refreshed lock described in the
[zero-reader release update](native-hia-vm-views-zero-readers.md).

| Release observation | Result |
| --- | ---: |
| Exact import, effect, profile, and borrowing source refusals | 94 |
| Capacity-boundary compilation cases | 17 |
| Refused capacity-boundary cases | 9 |
| Accepted effect-order permutations, identical object bytes | 3 |
| Rejected host copies of altered metadata or relocation fields | 43 |
| Old-profile objects reproduced byte for byte | 8 |
| Old disjoint compiler self-rebuild | Byte-identical |
| Native transport probe calls | 14 |
| Arithmetic-only terminal test-double calls | 28 |
| Complete request, source, and destination bytes compared | 117,095 |
| Guard bytes checked around caller-owned roots | 2,688 |
| Actual privileged terminal calls | 0 |
| Guest executions | 0 |

The transport fixture tests all six register words with an independently
computed weighted arithmetic result. It exercises both fixed disjoint
siblings and dynamic exact prefixes. Its terminal doubles contain no
hardware operation and perform no VM publication or physical zeroing.
The actual publisher and zeroer are compiled twice under the unchanged
kernel compiler, renamed only at their public entry symbols, and linked
with the probe for complete text binding. That separate linked image is
never loaded or called on the host.

The old-profile reproductions include the original anonymous map model,
VFS preflight and commit, PMM initializer, six-page initial claim owner,
ordinary copy and scalar providers, and a legal old-profile identifier
named `privilege`. The last case checks that the new effect keyword does
not change existing identifier behavior.

Original release identities:

- Compiler: 885,855 bytes,
  `e8f98924d8bef0afab70db03a9dc8db6f729724b64da0606b76dc55f2742290b`.
- Compiler HIA successor source:
  `48093fe92b15049bf90931b4ad7736c014e83f1ae578b2ad3c88d8350b2cfa74`.
- Compiler-only bridge: 856,841 bytes,
  `c1ff9b6bdcc5f2a6e461a9e2390117f2935905585660a7d9d14f03aa3d30eff4`.
- Profile lock:
  `b1524db73de23feffe25fdd4d101eac6d04a838dc7a46553616cbbbd65e70314`.
- Stable qualification fingerprint:
  `b66ea810ba47188f1c0ec7743e2db784383797892a9d5c51c24fbf52f9bb6a60`.
- Release report:
  `17fc7deac1bee6379d045b45e732f938d66486e4f98cfbc25a002be0bb270e81`.

The original local release evidence was recorded at
`/dev/shm/heptakernel-f6856c2d6dc6/vm-views-compiler-r2/report.json`.
The compiler was `compiler-rebuilt-2` beside that report. That transient
directory was lost during environment recovery; the tracked historical
receipt remains unchanged. The new update records independently rebuilt
evidence. Local paths are evidence locations, not portable installation
requirements.

## Reproduce and consume the release

From the repository root, use the existing qualified producer directories
and a fresh output directory. The pinned upstream checkout must match the
commit and source manifest in the old disjoint lock.

```sh
python3 -B tools/bootstrap_hia_vm_views.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --subviews-compiler-dir .toolchain/link-subviews-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output /tmp/heptakernel-vm-views-reproduction
```

Normal bootstrap compares its complete stable result with the existing
new-profile lock. `--candidate` instead writes a proposed lock only into
the fresh output directory and marks that run unreleased. It never edits
a repository lock. A candidate directory is refused by the release
validator.

The reusable release API is:

```python
import sys
sys.path.insert(0, "tools")
from bootstrap_hia_vm_views import validate_compiler

qualification = validate_compiler("/tmp/heptakernel-vm-views-reproduction")
```

The directory provides the qualified `compiler-rebuilt-2`, four identical
full executables, two identical bridge executables, authored sources,
source snapshots, complete qualification observations, and an artifact
manifest. Assertions are required; source authoring, bootstrap, contract
inspection, and qualification explicitly refuse Python optimization.

An integrating builder supplies independently authored import and export
signatures to `vm_views_contract.inspect_object(raw, imports=...,
exports=...)`. Each signature is a four-tuple of parameter type numbers,
result type number, effect mask, and declared external call-site count.
`u64`, `readbuf`, and `mutbuf` have type numbers 1, 6, and 7 respectively.
Exports have a call-site count of zero. Expectations must come from the
declared source contract, not from the observed object under test.

`bind_ordinary_providers()` compares the caller's ordinary imports with
unchanged provider records. `linked_binding()` then checks the complete
caller text and preserved metadata in the final linked image. It is
intended for the one VM caller object being bound; the integration must
also bind every actual terminal and ordinary provider to its own source,
compiler, admitted graph, and final machine bytes. These host checks do
not replace the existing native gate for ordinary components.

The standalone qualification can be replayed with
`tests/test_hia_vm_views.py`, using `--compiler-dir` for the release above,
the same four producer-directory options and `--core-compiler`, and a
fresh `--output`. Bootstrap already runs that qualification once for its
own output. A replay is reproduction evidence and must not inflate the
distinct native-call totals.

## Remaining integration obligations

A coordinator still has to bind its caller-owned context, full metadata
capacity and separately admitted logical used length, initial six retained
frames, current and candidate tables,
transaction order, CPU admission, physical zeroing, and final publication.
The caller and native terminals must exclude concurrent table users under
their documented execution contract. This compiler release supplies no
new proof of physical membership, ownership lifetime, SMP synchronization,
TLB completion, or refusal rollback after a privileged side effect.

The ordinary native gate's refusal is retained deliberately, and no new
mixed-profile native gate is claimed. Default syscall and guest evidence
must be reported by their own subsequent integration receipt. Full Linux
replacement remains **HOLD**.
