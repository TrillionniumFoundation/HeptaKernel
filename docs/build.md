# Build and verify native HIA components

HeptaKernel builds native HIA components for memory, privileged x86 operations,
bounded user/file execution and networking. The original foundation target
compiles `src/kernel.hepta` and executes that object in an x86-64 boot fixture;
later targets exercise the integrated components described below. Temporary
GNU assembly bootstrap/transport/observation code remains in `arch/x86_64/`
and test fixtures. Full Linux acceptance remains a separate HOLD gate.

## Offline Linux library objects

The ordinary library target lists ten source-pinned components with an
already available standalone link-views compiler: CRC16, CRC32/CRC32C, LCM,
rational approximation, word-rounded bitmap AND/ANDNOT, bit reversal, GCD,
integer square root, software population count and Ethernet CRC. Selecting a
component also selects its declared providers. The target produces separate
ELF64 objects and a build report. It does not link those objects into the
default kernel image or invoke their exported functions.

List the fixed inventory:

```sh
make hia-library-list
```

Supply the existing compiler explicitly. Its complete file must be 810457 bytes
with SHA-256
`58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4`.

```sh
make hia-libraries \
  HIA_LIBRARY_COMPILER=/absolute/path/to/qualified-link-views-compiler \
  HIA_LIBRARY_COMPILER_SHA256=58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4 \
  HIA_LIBRARY_OUTPUT=build/hia-libraries-01
```

Use `HIA_LIBRARY_COMPONENTS=crc16,lcm` for a subset. The default is `all`.
Requested roots are resolved into their complete dependency closure. Shared
providers are compiled once, before their consumers. Root order and declared
provider order determine a stable topological order. Explicitly repeating a
root is an error; sharing one provider through several roots is allowed.

The final closure contains at most ten distinct components. Every resolved
source is compiled twice, for at most twenty compiler calls. Selecting only
`ether-crc` resolves to `crc32,bitrev,ether-crc` and requires six compiler
calls. The report records requested and resolved identifiers separately.
Missing providers, duplicate exported names, incompatible typed signatures,
cycles and an excessive closure fail before any compiler launch.

The build stops at the first failure without retrying that call or starting
remaining components. The output directory must be fresh; an existing run is
never replaced. Reusing its name fails before a compiler launch.

| Component identifier | Output under the fresh directory |
| --- | --- |
| `bitmap-and` | `objects/bitmap-and.o` |
| `crc16` | `objects/crc16.o` |
| `crc32` | `objects/crc32.o` |
| `lcm` | `objects/lcm.o` |
| `rational` | `objects/rational.o` |
| `bitrev` | `objects/bitrev.o` |
| `gcd` | `objects/gcd.o` |
| `int-sqrt` | `objects/int-sqrt.o` |
| `sw-hweight` | `objects/sw-hweight.o` |
| `ether-crc` | `objects/ether-crc.o`, with `objects/crc32.o` and `objects/bitrev.o` |

A separate [primary ten-component `all` result](../validation/hia-library-all-ten-8180/actual/report.json)
is now observed. Its [original execution receipt](../validation/hia-library-all-ten-8180/actual/original-execution.json)
records one Make invocation, exit 0, with twenty successful compiler calls
and empty stderr. The ten complete objects match their frozen expectations:
53,048 object bytes, 37,622 text bytes and 7,360 metadata bytes, containing
twenty exports, two imports and three CALL relocations. This build performed
no GCC, linker, native or guest execution. The earlier nine-entry `all`
and nine-entry fixture remain unobserved historical campaigns; this separate
ten-entry result does not retroactively execute them.

The `HIA_LIBRARY_MANIFEST` option selects a complete inventory for both
`hia-libraries` and `hia-library-list`. Its default remains
`compatibility/hia-library-components.json`, preserving the ten entries
above. The separate `compatibility/hia-scalar-library-components.json`
contains `generic-qualified`, `bit-scan`, `reciprocal`, `swab`, `int-pow`
and `ready-bit-scan`. The ready selector declares its `bit-scan` provider;
this inventory remains a separate selection from the primary inventory.

```sh
make hia-library-list \
  HIA_LIBRARY_MANIFEST=compatibility/hia-scalar-library-components.json
```

To select entries from this profile, use the same explicit compiler and a
fresh output directory with
`HIA_LIBRARY_MANIFEST=compatibility/hia-scalar-library-components.json`.
The selected `HIA_LIBRARY_COMPONENTS=bit-scan,reciprocal` request has now
completed four compiler calls for exactly those two entries. A later selected
`HIA_LIBRARY_COMPONENTS=swab,int-pow` build completed four compiler calls
for those two additions. The current profile's `all` selection resolves to
six entries. Its [first complete six-component build](../validation/hia-scalar-library-six-8180/actual-01/README.md)
completed twelve compiler calls, producing 19,072 object bytes, 10,611 text
bytes and 3,712 metadata bytes, with ten exports, one import and one external
CALL relocation. All 53 original files are retained. The earlier three-entry
and five-entry `all` campaigns remain separately unexecuted historical records.

The original one-entry profile's selected `generic-qualified` ordinary build
completed two compiler calls, both with exit 0 and empty stderr. Both complete
outputs equal the original 4,264-byte object, containing 3,137 text bytes and
352 metadata bytes. Its manifest row remains unchanged in the expanded
profile. The per-invocation ten-component/twenty-call bound is unchanged;
a profile's complete `all` closure must fit it.

The [generic arithmetic ABI](../compatibility/linux-generic-mul-add-div-abi.json)
has a separate observed 47,950-return native result. Its contract implements
the pinned Linux generic C saturating result for nonzero divisors; it does not
claim the x86-64 asm override's overflowing-quotient behavior or a result for
division by zero. The supplemental ordinary-build entry now has an
[observed selected result](../validation/hia-scalar-library-build-8180/actual/README.md):
the 20-case fixture passed with 11 acceptances, nine rejections and zero
`Popen` attempts, followed by the two successful compiler calls above.
The complete 38-file task archive preserves all four compiler streams,
retained stdin, both original reports and all 28 admission inputs; the five
tool identities match their preflight values after execution. This campaign
selected only `generic-qualified`; it did not run either inventory's `all`
command, GCC, a linker, native code or a guest.

| Supplemental component | Complete object bytes | Typed exports | Existing native returns |
| --- | ---: | ---: | ---: |
| `generic-qualified` | 4,264 | 1 | 47,950 |
| `bit-scan` | 3,424 | 3 | 699,840 |
| `reciprocal` | 3,320 | 2 | 284,263 |
| `swab` | 2,896 | 2 | 3,556 |
| `int-pow` | 2,072 | 1 | 2,531 |

The [bit-scan ABI](../compatibility/linux-bit-scan-abi.json) binds u32
`ffs`/`fls` and u64 `fls64`, including zero. The
[reciprocal ABI](../compatibility/linux-reciprocal-abi.json) binds the basic
positive-divisor helper and a canonical packed constructor descriptor.
It does not claim Linux C struct layout, arbitrary descriptors, a zero
divisor or advanced reciprocal helpers. Both entries reuse complete
previously qualified source, object, text and metadata identities.

The [two-entry ordinary build](../validation/hia-scalar-library-three-8180/actual/README.md)
and its 12-case data fixture have now passed. The fixture recorded eight
acceptances, four rejections and zero `Popen` attempts. All four compiler
calls exited 0 with empty stderr, and both complete objects match their
previously qualified bytes. They total 6,744 object bytes, 3,429 text bytes
and 1,664 metadata bytes, with five exports and no imports or relocations.
The complete 40-file archive preserves all 24 original inputs, 16 added
files, both retained source-input copies and all eight compiler streams;
all five tool identities match the preflight values. This selected campaign
recompiled neither `generic-qualified` nor any primary component and added
no GCC, linker, native, guest or bootstrap execution. Its ordinary build
evidence remains separate from the prior component native qualifications.

The later [SWAB and integer-power selected build](../validation/hia-scalar-library-five-8180/README.md)
also passed its twelve-case fixture: eight acceptances, four rejections and
zero `Popen` attempts. Its four compiler calls all exited 0 with empty
stderr. The two complete objects reproduce their historical qualified bytes:
4,968 object bytes, 2,448 text bytes and 1,024 metadata bytes, containing
three exports and no imports or relocations. This campaign selected only
`swab,int-pow`; the three earlier scalar entries and the primary inventory
were not recompiled. No new native execution was performed.

The [SWAB ABI](../compatibility/linux-swab-abi.json) covers unsigned 32-bit
and 64-bit byte reversal. The [integer-power ABI](../compatibility/linux-int-pow-abi.json)
covers an unsigned 64-bit base and unsigned 32-bit exponent modulo 2^64,
including `0^0 = 1`. Their separately retained finite native qualifications
contain 3,556 and 2,531 returned results. These entries preserve the original
three scalar rows and the common ten-component/twenty-call bound.

The independent `compatibility/hia-bitmap-time-library-components.json`
profile contains ten bitmap/time components, including the `find-bit`
provider and the PIT consumer of `ns-time-pair`. It uses the same pinned
compiler and v2 manifest format as the other inventories, with its own
explicit selection.

| Bitmap/time entry | Complete object bytes | Typed exports | Imports |
| --- | ---: | ---: | ---: |
| `bitmap-initialize` | 3,200 | 2 | 0 |
| `bitmap-empty-full` | 2,712 | 2 | 2 |
| `bitmap-range-packed` | 5,160 | 2 | 0 |
| `bitmap-copy-complement-packed` | 8,248 | 3 | 0 |
| `bitmap-shift-inplace-packed` | 11,056 | 2 | 0 |
| `bitmap-logic-inplace-words` | 5,096 | 2 | 0 |
| `time-predicates` | 7,936 | 11 | 0 |
| `find-bit` | 6,608 | 4 | 0 |
| `ns-time-pair` | 3,968 | 2 | 0 |
| `pit-epoch-elapsed-lower-timespec64` | 3,056 | 1 | 1 |

The earlier [eight-component bitmap/time build](../validation/hia-bitmap-time-library-build-8180/actual/README.md)
selected its seven targets explicitly. Resolution inserted `find-bit` once,
before `bitmap-empty-full`; all sixteen compiler calls exited 0 with empty
stderr and reproduced the eight complete previously qualified objects.
The actual totals are 50,016 object bytes, 32,945 text bytes, 9,856 metadata
bytes, 28 exports, two imports and two PLT32 records. Both consumer imports
have one call site; their provider exports retain zero call sites. The
fixed CALL displacement offsets are 109 and 282, with type 4 and addend -4.

The builder's type admission now also recognizes result code 5 (bool) and
effect mask 0 (no declared effects), as used by the complete original
empty/full and time-predicate metadata. Parameter codes remain 1, 3, 6 and
7. Exact integer checks, all other code/mask restrictions, full metadata
comparison, typed provider matching, dependency bounds, process ownership
and resource limits are unchanged. This changes two admission lines and
does not change the binary metadata format.

This selected request and its 51-case focused fixture have passed. The
fixture recorded seventeen acceptances, thirty-four rejections and zero
attempted subprocesses. It checked all eight complete saved objects,
provider resolution, actual CLI listing and an intercepted selected
dispatch, boolean-value rejection, unknown type/effect rejection and exact
pure/read/write metadata matching. The complete 88-file archive retains
all 36 original inputs and 52 added files, including all 32 compiler streams
and eight exact stdin copies. All five tool identities remain unchanged.
This campaign selected seven targets explicitly; the profile's `all`
selector was not executed. The old scalar-three manifest remains a named
historical fixture input and does not lock the later scalar product inventory.

The existing component qualification reports retain their finite scopes.
Packed bitmap adapters keep their explicit length, ownership, error and
tail-bit contracts; the find helpers use borrowed pointer/length views.
Time predicates preserve LP64 modulo-u64 expressions, with chronological
interpretation limited by their half-range contract. The old empty/full
GCC fixture failure and later successful object reuse remain preserved.
This ordinary build executed no linker, GCC, native, guest or bootstrap work.

The first [complete ten-component bitmap/time build](../validation/hia-bitmap-time-library-ten-8180/actual-01/README.md)
now records twenty successful compiler calls. The full paired outputs match
all ten catalog objects: 57,040 object bytes, 36,961 text bytes and 11,200 ABI
metadata bytes, with 31 exports, three imports and three CALL relocations.
All 81 original files are retained. The earlier eight-entry build and
nine-entry catalog checks retain their own evidence and scope.

A fourth inventory, `compatibility/hia-hash-library-components.json`,
contains four qualified hash sources:

| Hash entry | Complete object bytes | Typed exports | Imports |
| --- | ---: | ---: | ---: |
| `jhash2-checked` | 8,184 | 1 | 0 |
| `jhash-words` | 4,400 | 3 | 0 |
| `integer-checked` | 3,176 | 3 | 0 |
| `jhash-checked` | 8,824 | 1 | 0 |

Use `HIA_LIBRARY_MANIFEST=compatibility/hia-hash-library-components.json`
with the same explicitly pinned compiler and a fresh output directory.
The [first four-component build](../validation/hia-hash-library-four-8180/actual-01/README.md)
passed eight compiler calls. Its four complete objects total 24,584 bytes,
with 18,659 text bytes, 2,688 ABI metadata bytes and eight exports. The
complete 40-file original scene is retained. Integer and byte hash finite
native results are recorded in their [separate original CI packet](../validation/hia-hash-libexec-ci-8180/actual-01/README.md);
this catalog build adds no native invocation.

`compatibility/hia-library-components.json` locks complete source and compiler
bytes, expected complete objects, typed export/import order, parameter and
result codes, effect masks, full text and metadata. Documentary ABI progress
fields are not build inputs. Version 1 retains its zero-import contract.
Version 2 keeps the previous nine component rows unchanged. A component with
dependencies supplies both `imports` and `expected_relocations`; omitting
both means no imports or relocations. The common metadata profile specifies
section, magic and contract. Each component's external-call count is the sum
of its consumer import counts.

| Consumer import | Provider | Parameter codes | Result | Effects | Contract | Consumer calls |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| `native_linux_crc32_le` | `crc32` | `[3,6]` | 3 | 10 | 1 | 2 |
| `native_linux_bitrev32` | `bitrev` | `[3]` | 3 | 8 | 1 | 1 |

Provider matching compares name, parameter codes, result, effects and contract.
The consumer call count describes that consumer's relocations and is separate
from the provider export's zero call count.

The builder checks the canonical ELF header, all section descriptors, complete
symbol/string tables, padding, typed records and export spans. Relocations
must exactly match the manifest's ordered PLT32 CALL records. Ethernet CRC
has displacement offsets 100, 126 and 262, all type 4 with addend -4. Symbol
indices follow the full export/import order. Each patch has an E8 opcode,
four original zero displacement bytes and a disjoint in-bounds interval.
Every import's relocation total must equal its declared consumer call count.
The earlier nine components still require empty relocation tables. Both full
compiler outputs must match each other and the expected complete object.
This entry checks unresolved object records and performs no link.

Each component directory retains the exact compiler stdin and both stdout and
stderr streams. The common compiler copy, manifest copy, per-call argv, elapsed
time, exit status, hashes and complete canonical results are retained with
`report.json`. The report distinguishes launch attempts, obtained compiler
processes and completed direct children. A launch error has no invented exit
code. Compiler errors, nonempty stderr, timeouts, byte mismatches, changed
inputs or failed validation produce a nonzero command exit. Interrupted or
incomplete reports do not qualify a build. Use an object set only when the
command exits 0 and the top-level report says `PASS`.

The implementation passes exact source bytes on stdin, uses an empty PATH and
LC_ALL=C, and gives each compiler a 120-second communicate timeout. The
preserved child limits are CPU 120 seconds, address space 2 GiB, individual
regular file size 1 MiB, and zero core files. Stdout and stderr are regular files.
The parent kills and waits for its direct compiler child on a caught error or
timeout. This is not an independent outer supervisor, a descendant sandbox,
a realtime filesystem quota or a hermetic host SDK. The bounded parser reads
at most 64 KiB per source and 1 MiB per compiler/manifest/output stream.

The entry requires Linux x86-64, Python 3 and GNU make. A C compiler, linker,
native fixture or guest is not invoked. It performs no compiler bootstrap,
download or lookup through PATH. The existing kernel/compiler targets keep
their own locks and dependencies.

A successful build establishes deterministic object reproduction for this
manifest. The separate component native receipts retain their own scopes.
The build report always records zero native and guest entries, and full Linux
acceptance remains HOLD.

The eight-component extension now has one complete ordinary-entry run,
retained in [the eight-component actual record](../validation/hia-library-build-eight-8180/actual/README.md).
The exact Make module invocation compiled all eight sources twice: all sixteen
compiler calls exited 0 with empty stderr. Every complete object matches its
previously qualified component object. The eight objects total 45,632 bytes,
including 34,657 text bytes and 4,736 independently checked metadata bytes, with
14 exports and zero external relocations. All 32 stdout/stderr files and all
eight exact source-input copies are retained.

The fourteen in-process fixture cases also passed: seven prelaunch rejections,
four simulated-failure cases and three selector-only boundaries. Those
boundaries accepted eight components and rejected nine via both selection
forms. The four simulated failures retain their first-error reports and ten
streams, including the timeout's partial output; their five test-double Popen
objects are separate from the sixteen actual compiler processes. The fixture
started zero real subprocesses.

The separately completed component native campaigns remain distinct from this
build: bit reversal retains 790,752 entries, [GCD](linux-gcd-native.md) has
244,588 returned checks, and [integer square root](linux-int-sqrt-native.md)
has 524,477 returned checks. GCD and integer square root each passed one GCC
build and one native invocation using their existing objects. This ordinary
build added no GCC, native or guest entries and grants no additional native
qualification. The original source checkpoint's pending fields remain
historical in its frozen evidence; the component documents carry the actual
native results.

The earlier nine-component inventory also included
[software population count](hia-library-hweight.md). Its later ordinary build
selected only `sw-hweight` and completed two compiler calls for one fixed
4,720-byte object. That selected run and the earlier eight-component all-build
are separate observations. No nine-component all-build or new hweight native
campaign was run.

The dependency-aware ten-component inventory now has an
[actual selected dependency build](../validation/hia-library-dependencies-8180/actual/README.md).
Its complete in-memory fixture passed all 53 cases: 12 acceptances and 41
rejections, with zero attempted subprocesses. Selecting only `ether-crc`
resolved to `crc32,bitrev,ether-crc`; all six compiler invocations exited 0
with empty stderr. The three complete objects match their previous qualified
bytes and total 13,712 object bytes, 7,780 text bytes and 3,296 metadata bytes,
with eight exports, two imports and three PLT32 records. The original 23
inputs, all retained stdin and output streams, five tool identities and the
complete 45-file archive are preserved in that record. This selected build
ran no linker, GCC, native or guest and did not execute the ten-component
`all` selector. The later independent ten-component `all` result is linked
above. Ethernet CRC's existing 396,574-call native result retains its separate
scope.

The first complete ordinary entry run is retained in
[the actual build record](../validation/hia-library-build-8180/actual/README.md).
The exact Make module invocation compiled all five sources twice: ten compiler
exits were 0 with empty stderr, and the five complete outputs equal the previous
qualified component objects byte for byte. The saved objects total 34,440 bytes,
including 27,463 bytes of HIA text and 3,040 bytes of ABI metadata. Seven input
rejection cases and four simulated process-failure cases also passed; the latter
use in-process test doubles and contribute zero actual compiler calls.
The top-level Makefile include is separately checked by the complete source
relation; the executed build command used `-f tools/hia_libraries.mk`.

## Pinned inputs

The machine-readable lock is `compatibility/hia-toolchain-lock.json`.

| Input | Identity |
| --- | --- |
| HIA repository | `TrillionniumFoundation/Hepta` |
| HIA commit | `f33d8da316de8fdf27b504371f1a5310997ff548` |
| Compiler source | `examples/hia_bootstrap/selfhost.hepta` |
| Compiler source SHA-256 | `388b182e42675f11435867dd99520e9452a4ff48e23c0766a3952b662acc7627` |
| B1, B2 and B3 machine-image SHA-256 | `bfd603dd2b40974d2083b567b4295fb3975938da8435dd636514fc197c485de0` |
| Standalone compiler SHA-256 | `87c247e4d1c3c9a449d2947fd4227fdc186d519bffd203a04cafce7861a4ed54` |
| Standalone compiler size | 673,903 bytes |
| Ordinary Core source profile | `hia-asm.v1 hepta.hia.program.v8 selfhost_elf` |
| Kernel object target | ELF64, x86-64, SysV ABI |

The Makefile verifies the compiler digest before compiling the allocator or a
negative-control kernel. The HIA object must have no undefined symbols. The
allocator uses borrowed byte buffers and integer instructions, so its native
execution does not import libc, invoke Linux syscalls, or require a language
interpreter.

## Host requirements

The tested build host is Linux x86-64 with Python 3.12, GNU make, a C compiler
driver with GNU assembler, GNU binutils, Git, and QEMU's x86 system emulator.
On Ubuntu 24.04 the build dependencies can be installed with:

```sh
sudo apt-get update
sudo apt-get install --yes --no-install-recommends \
  build-essential binutils git python3 qemu-system-x86
```

The C compiler driver is used to assemble the explicit `.S` architecture
bridge. It does not translate the HIA allocator into C. Python is used for the
external B0 toolchain bootstrap, packing test data, and independent test
orchestration. No Python process executes inside the booted guest.

## Reproduce the native compiler from source

Fetch a clean checkout of the locked commit. The cone sparse checkout includes
root files such as `pyproject.toml`, which upstream uses as a source-root marker.

```sh
git init .toolchain/hepta
git -C .toolchain/hepta remote add origin \
  https://github.com/TrillionniumFoundation/Hepta.git
git -C .toolchain/hepta sparse-checkout init --cone
git -C .toolchain/hepta sparse-checkout set \
  hepta tools examples/hia_bootstrap docs
git -C .toolchain/hepta fetch --depth=1 origin \
  f33d8da316de8fdf27b504371f1a5310997ff548
git -C .toolchain/hepta checkout --detach FETCH_HEAD
python3 -I -S -B tools/bootstrap_hia.py \
  --root .toolchain/hepta --output .toolchain/compiler
```

The bootstrap checks the exact checkout, its clean status, and the compiler
source hash. It performs the following sequence:

1. Upstream `build_seed` assembles, verifies and directly encodes the HIA
   compiler to B0 using Python and GNU ld. This is the initial external trust
   boundary.
2. B0 executes the HIA compiler source to produce B1. B1 produces B2, and B2
   produces B3. Every generation must match the locked machine-image digest.
   The upstream Python child transports the fixed ABI buffers and records
   results; the preceding HIA machine code performs each compilation.
3. B3 compiles that source with the upstream `selfhost_exec` output header to
   obtain a standalone compiler. Its complete executable bytes must match the
   locked compiler digest.
4. The standalone compiler rebuilds itself, and that rebuilt executable
   rebuilds itself again. Both run with an environment consisting only of
   `PATH=''`. Both outputs must be byte-identical to the locked compiler.
5. Source identity and the final compiler are read back before the bootstrap
   report is marked PASS.

The output directory must be new; retries use another directory so a failed
attempt's evidence remains available. Reports and each native generation are
written there. The final build tool is
`.toolchain/compiler/native-compiler`. The initial bootstrap and finite
self-reproduction checks do not constitute a proof of compiler correctness or
the upstream project's complete cold-qualification campaign.

An already available compiler with the exact locked digest can be supplied
without repeating the bootstrap:

```sh
make foundation HEPTA_COMPILER=/absolute/path/to/native-compiler
make test HEPTA_COMPILER=/absolute/path/to/native-compiler
```

## Reproduce the separate privileged compiler

Typed privileged instructions use the separate lock in
`compatibility/hia-kernel-toolchain-lock.json`. The ordinary Core compiler
above remains unchanged.

| Input | Identity |
| --- | --- |
| Hepta commit | `565ee9bb13c06e6aaf748611747617379b76c4c2` |
| Profile | `hia-asm.v1 hepta.hia.program.kernel-tlb.v1 selfhost_elf` |
| Standalone compiler SHA-256 | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| Final compiler | `.toolchain/kernel-compiler/compiler-rebuilt-2` |

```sh
git init .toolchain/hepta-kernel
git -C .toolchain/hepta-kernel remote add origin \
  https://github.com/TrillionniumFoundation/Hepta.git
git -C .toolchain/hepta-kernel fetch --depth=1 origin \
  565ee9bb13c06e6aaf748611747617379b76c4c2
git -C .toolchain/hepta-kernel checkout --detach FETCH_HEAD
python3 -B tools/bootstrap_hia_kernel.py \
  --root .toolchain/hepta-kernel --output .toolchain/kernel-compiler
```

The source checkout must be clean and the output directory new. Bootstrap
records three matching native generations and two empty-PATH self-rebuilds.
Device/privileged campaigns validate those artifacts and their qualification
receipt against the lock. A typed instruction does not by itself establish
ownership of an address space, device or resource.


### Reconstructed compiler for the current ready-claim module

The current ready-claim source has a separate completed compiler-build
observation, retained in
[the full build-chain packet](../validation/new-kernel-compiler-pairs-8180/README.md).

| Input or output | Complete identity |
| --- | --- |
| Fixed Hepta source commit | `25c165ba7c80e3e1124acd4efb083c637fbb275a` |
| Ordinary compiler | 810,457 B; SHA-256 `58c29b2e61579f436b1231e89a1eb81b5cfa1fcf6036938f7fdb74e37781a3c4` |
| Reconstructed kernel-compiler source | 570,742 B; SHA-256 `42f8cccca8b084f42b40a30c3db19df1ffca069295d04666c5290f752e4a9715` |
| New compiler, two identical builds | 844,026 B; SHA-256 `970a16f48687678c0df1b307a987ef9651d81481c70563af1cf4c92c536a70f4` |
| Current ready-claim source | Git blob `e84c5d490e0d556a386af425a5f10414087d9bba` |
| Complete module, two identical builds | 6,888 B; SHA-256 `2f41d884c90b644b3eb519d2d1690595e4df32a786e407a4c7f650d0ac9580c7` |

`tools/reconstruct_ready_kernel_compiler_source.py` reads 22 pinned source
files as AST/literal data. It reconstructs the complete historical source and
a first-line-only `hepta.hia.link-compiler.v1 selfhost_exec` derivative for
the ordinary compiler's larger explicit compiler profile. The 133 functions,
1,847 blocks and 9,560 operations remain unchanged. The actual module keeps
its kernel-tlb profile.

The packet contains both fixed compilation specifications, the bounded
observer, original terminals and streams, and the full original-file archive.
Both compilation pairs returned exit 0 with empty stderr. The module retains
the public `f0/f1` exports, with no undefined symbols or external relocations;
independent data review confirms the internal `f0 -> f2 -> f3` path.

The existing project-wide lock files above retain their recorded identities.
These separate source reconstruction and module builds add no target object
execution, native unit, guest boot or scheduler-concurrency acceptance.

## Build the standalone disk-init runtime

The default `make` target selects `disk-init-runtime`, a single-process image that reads its
initial ELF program from an ext2 disk. The build command does not generate a
user program, create a disk, start QEMU or qualify runtime behavior. Its
source-bound report has status `BUILT` and `runtime_qualified: false`.

The default selects the fixed `disk-init-arena-v1` resource profile before
source derivation and compilation. Writable roots start at `0x400000` and
the final kernel must end below `0x5df000`; DMA and the device context use
separate guarded reservations at `0x5e0000` and `0x5f0000`. Shared builders
keep the legacy profile unless explicitly passed the disk-init profile.
Profile identity, exact source derivations, compiler qualification and final
linked intervals are bound into build and cache verification. Run
`make test-disk-init-resource-layout` and `make test-disk-init-arena-entry`
for the layout controls and separate entry fixtures. The
[arena contract](disk-init-arena.md) explains the reservations and unchanged
qualification gates; its [runtime checkpoint](../validation/disk-init-arena/README.md)
records 54 production-image PC/Q35 executions and 1,844 syscall returns,
plus four separate fixture boots with 196 native calls.

The [synchronous boot-stack proof](native-disk-init-boot-stack.md) is mandatory
for every build and cache reuse. The configured 64 KiB boot stack is admitted
only when the exact loaded machine code fits the `3 × bound + 4096` margin;
fault, syscall and IRQ stacks keep their existing separate extents. The build
stores the complete proof and rereads it by recomputation. Run
`make test-disk-init-boot-stack` for independent analyzer controls and
`make test-disk-init-runtime-cache` for stable-cache and proof-readback checks.

The current composition binds 79 native objects over a 64-object base
built under the same selected resource profile:
the unchanged-capacity
32-object ordinary graph, an eight-object boot graph, a separate four-object
PMM graph, two anonymous-policy objects, one ownership guard, sixteen
separately bound privileged objects and one composed VM/frame owner. It adds
eleven unique ordinary providers, a physical-copy terminal and an owned-buffer
frame caller. A further init-file acquisition caller shares the existing
parser through a separate two-object disjoint-view graph. The ELF preparation
coordinator adds one more object and shares the original loader/layout providers
through a separate three-object graph. The twenty-object
ordinary usercopy closure includes the unchanged
fstat, pathname-metadata, open, positional, RWF and FIONREAD providers and shares nine providers
with the retained graphs only after complete object-byte equality. All
ordinary graphs retain their existing gate32/gate24 admission.
The staged 58/64-object preservation checks compare immediate compositions
under that same profile. The arena checkpoint's comparison with its preceding
positional-vector layout separately preserved 61 full objects and changed
sixteen same-length objects. The preceding v2 checkpoint preserves 76 complete
objects from the arena image and changes only the frame caller. The preceding
acquisition checkpoint preserves all 77 complete objects from that v2 image
and adds one object; these are separate predecessor comparisons.

The [HIA acquisition contract](native-disk-init-exec-fetch.md) moves stat/read
request construction, file-size checks and full-width result checks into the
native caller. Run `make test-native-disk-init-exec-fetch` for the 319-call host
campaign and `make test-disk-init-exec-fetch-runtime` for the ten additional
PC/Q35 refusal cases. Default runtime and owned-v2 guest targets provide the
remaining twenty boots. The [runtime checkpoint](../validation/exec-fetch-runtime/README.md)
records thirty boots and 554 returns on its exact acquisition image, with the
22 real-parser host cases distinguished from 297 controlled-parser cases.
The acquisition build declared 355 inputs, including the previously omitted
original binding, IRQ qualification and read-stage files. ELF preparation adds
four source declarations, bringing the current total to 359. Retained usercopy frame and
provider reports are nested below `current/native/usercopy-runtime/`; the Make
targets and workflow pass those current paths to existing host campaigns.

The complete original acquisition capsule has been recovered and verified
locally; public raw-snapshot disclosure remains pending separate approval.
Seven retained entry points with exact 78-object assertions have now been
rerun on the acquisition image: 28 fresh boots and 936 completed returns. Their
[separate summary](../validation/exec-fetch-retained-summary/README.md) preserves
source and image bindings without adding them to the historical 30-boot report.

The [owned FIONREAD contract](native-disk-init-owned-fionread.md) adds
complete four-byte output admission to the frame caller, retaining the other
77 objects. Run `make test-disk-init-owned-fionread-caller` and
`make test-disk-init-owned-fionread-runtime`. Its
[qualification summary](../validation/owned-fionread-runtime-summary/README.md)
records 3,317 native calls and 56 actual boots with 1,692 completed returns,
including retained regressions on the changed image. These finite campaigns
leave the global Linux gate at HOLD.

The current [ELF preparation contract](native-disk-init-exec-prepare.md) moves
loader/layout ordering and entry publication into an ordinary HIA coordinator.
Run `make test-native-disk-init-exec-prepare` and `make test-disk-init-runtime`.
The [79-object checkpoint](../validation/native-disk-init-exec-prepare-20261213/README.md)
records 208 native calls and 20 actual boots with 520 completed returns,
including the retained FIONREAD runtime. All 78 predecessor object bytes remain
identical. The nested predecessor verifier still requires exactly 78 objects;
the outer composition and current entry points require exactly 79. The stack
analyzer keeps its existing 64,192-byte reservation requirement.

Bounded owned-page `pread64`/`pwrite64` are described in the
[positional I/O contract](native-disk-init-owned-pio.md). The source-bound build
continues to report `BUILT`, not guest qualification. Owned `stat`, `lstat` and
`newfstatat` output is described in the [metadata contract](native-disk-init-owned-stat.md).
Owned pathname input for those metadata calls follows the
[pathname contract](native-disk-init-owned-path.md). Owned `open` and `openat`
reuse the original native owners under the [open contract](native-disk-init-owned-open.md).
Run `make test-disk-init-owned-open-caller` for the native caller/owner campaign
and `make test-disk-init-owned-open-runtime` for the actual PC/Q35 guests.
The [owned-open receipt](../validation/owned-open-runtime/README.md) records
eight boots and 234 syscall returns on its image, including the
pathname-metadata regression. Prior receipts retain their own image identities.
The subsequent [owned-vector contract](native-disk-init-owned-iovec.md) adds
`readv` and `writev` inside the same caller object, keeping the other 76 objects
unchanged. The outer context is 106,496 bytes and delegates the original
81,920-byte prefix to the retained VM owner. The build binds the vector
syscall list, private regions and both extents explicitly. Run
`make test-disk-init-owned-iovec-caller` and
`make test-disk-init-owned-iovec-runtime` for the new campaigns. Its
[complete checkpoint](../validation/owned-iovec-runtime/README.md) records
32 boots and 1,010 syscall returns on one image, including six retained guest
regression groups. The [separate Linux reference](../validation/owned-iovec-linux-reference/README.md)
documents exact-image execution of 114 selected probes on the fixed Linux
7.3.4 kernel; those probes are not HIA execution.
The [owned positional-vector contract](native-disk-init-owned-piov.md) extends
that caller to `preadv` and `pwritev`, retaining the same context and native
object set. The build separately binds sequential and positional vector
syscalls, the complete explicit offset and unchanged shared cursor policy.
Run `make test-disk-init-owned-piov-caller` and
`make test-disk-init-owned-piov-runtime` for the focused campaigns. Its
[complete checkpoint](../validation/owned-piov-runtime/README.md) records
40 boots and 1,234 syscall returns on one image, including all seven retained
guest groups, plus 1,666 native host calls across five campaigns. The
[separate positional Linux reference](../validation/owned-positional-iovec-linux-reference/README.md)
retains 278 probes on the fixed PC/Q35 kernel and 139 host observations;
its explicit capacity counterexample is not HIA runtime qualification.
The current [positional-vector-v2 contract](native-disk-init-owned-piov2.md)
adds `preadv2` and `pwritev2` through the retained RWF owners without adding
unique native objects. The outer context is 122,880 bytes and keeps the
original 81,920-byte VM prefix; the ABI and build report bind both extents,
all seventeen imports and thirty-one external calls. Run
`make test-disk-init-owned-piov2-caller` and
`make test-disk-init-owned-piov2-runtime` for the focused campaigns. The
[canonical v2 checkpoint](../validation/owned-piov2-runtime/README.md)
records 3,038 native host invocations and 48 actual PC/Q35 boots with 1,480
complete syscall returns on one image, including all retained guest groups.
Its [independent Linux reference](../validation/owned-iovec-v2-linux-reference/README.md)
records 212 host controls and 424 pinned-kernel probes separately. The fixed
resident-file capacity and general filesystem, scheduling and SMP limits
remain in force. Source-bound build reports still do not claim guest execution.
The historical 77-object image at `d6badbd4` now has a separate
[remote CI receipt](../validation/owned-memory-ci-d6badbd4/README.md) for actual
owned-buffer, positional-I/O and metadata guest execution, alongside retained
process and permission tests. That receipt binds the original 256 KiB boot
stack and exact ELF32 digest; it does not qualify subsequent source or layout
changes. Keep the immutable build report's `runtime_qualified: false` value:
building and executing the separate guest campaigns are distinct operations.
All declared external native call sites in the owned-buffer composition are
checked in both executable images. The boot graph includes the
[user-context constructor](native-disk-init-user-context.md); the separate
[IDTR/TR activation owners](native-disk-init-activation.md) reuse their
existing kernel-profile sources and compiler. Three separate native objects
provide the direct CPL3 IRQ terminal and continuous PIT setup/service; their
integration is described in [the timer contract](native-disk-init-timer.md).
The [PMM coordinator](native-disk-init-pmm.md) uses the existing disjoint-view
compiler and two preserved allocator-provider bodies. The
[native user-memory claim](native-disk-init-user-memory-claim.md) supplies
six independent physical pages for the initial stack, code and four data pages.
It replaces the earlier single-stack consumer in that closed graph. Paging v3
consumes the original adjacent 256-byte receipt and publishes five supervisor
RW+NX loader aliases. The unchanged native stack and ELF owners initialize
all six frames. The [native loader-alias retirement owner](native-disk-init-loader-alias-retire.md)
clears the five temporary low/high aliases after successful ELF fills and
reloads the same CR3 before stack initialization. The six frame owners and
supervisor identity aliases remain. The separate anonymous-memory owner then
attaches an empty shadow page table before stack initialization. Its native
frame route handles bounded `mmap`, non-executable `mprotect` and `munmap`, including
allocation, clearing before publication and release after TLB retirement.
Protection changes preserve owners and contents; positive-prefix `ENOMEM`
may follow publication. See [the protection contract](native-disk-init-mprotect.md).
The later metadata attachments replace only the ordinary frame object within
that composition. The earlier newfstatat build bound 229 inputs and retained
the final ordinary graph's 32 objects, 70 records and 47 calls. The VM caller
uses the separately locked exact privileged-import profile; the build binds its
complete native text, metadata and imports without claiming a unified
mixed-profile gate. See [the anonymous-runtime contract](native-disk-init-anon-runtime.md).

This target needs ten locked compiler profiles. After the Core and
kernel bootstraps above, reproduce the remaining profiles with the same two
pinned source checkouts:

```sh
python3 -B tools/bootstrap_hia_link_views.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/link-views-compiler
python3 -B tools/bootstrap_hia_link_subviews.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/link-subviews-compiler
python3 -B tools/bootstrap_hia_link_disjoint.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/link-disjoint-compiler
python3 -B tools/bootstrap_hia_syscall_capture.py \
  --root .toolchain/hepta-kernel \
  --base-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/syscall-capture-compiler
python3 -B tools/bootstrap_hia_user_frame.py \
  --root .toolchain/hepta-kernel \
  --base-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/user-frame-compiler
python3 -B tools/bootstrap_hia_irq_user.py \
  --root .toolchain/hepta-kernel \
  --base-compiler-dir .toolchain/kernel-compiler \
  --output .toolchain/irq-user-compiler
python3 -B tools/bootstrap_hia_vm_views.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --subviews-compiler-dir .toolchain/link-subviews-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output .toolchain/vm-views-compiler
python3 -B tools/bootstrap_hia_user_views.py \
  --root .toolchain/hepta \
  --kernel-compiler-dir .toolchain/kernel-compiler \
  --views-compiler-dir .toolchain/link-views-compiler \
  --subviews-compiler-dir .toolchain/link-subviews-compiler \
  --disjoint-compiler-dir .toolchain/link-disjoint-compiler \
  --core-compiler .toolchain/compiler/native-compiler \
  --output .toolchain/user-views-compiler
```

Each compiler bootstrap requires a fresh output directory. Existing validated
compiler directories can be supplied directly; reproducing them on every
kernel build is unnecessary.

```sh
make disk-init-runtime \
  HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler" \
  HEPTA_KERNEL_COMPILER_DIR="$PWD/.toolchain/kernel-compiler" \
  HEPTA_LINK_VIEWS_COMPILER_DIR="$PWD/.toolchain/link-views-compiler" \
  HEPTA_LINK_SUBVIEWS_COMPILER_DIR="$PWD/.toolchain/link-subviews-compiler" \
  HEPTA_LINK_DISJOINT_COMPILER_DIR="$PWD/.toolchain/link-disjoint-compiler" \
  HEPTA_SYSCALL_CAPTURE_COMPILER_DIR="$PWD/.toolchain/syscall-capture-compiler" \
  HEPTA_USER_FRAME_COMPILER_DIR="$PWD/.toolchain/user-frame-compiler" \
  HEPTA_IRQ_USER_COMPILER_DIR="$PWD/.toolchain/irq-user-compiler" \
  HEPTA_VM_VIEWS_COMPILER_DIR="$PWD/.toolchain/vm-views-compiler" \
  HEPTA_USER_VIEWS_COMPILER_DIR="$PWD/.toolchain/user-views-compiler"
```

| Stable output path | Purpose |
| --- | --- |
| `build/disk-init-runtime/kernel-multiboot.elf` | Multiboot ELF32 container with linked x86-64 native code |
| `build/disk-init-runtime/kernel.elf` | Corresponding ELF64 image with symbols |
| `build/disk-init-runtime/report.json` | Source, compiler, graph, image and physical-layout bindings |

The wrapper serializes concurrent builds and retains immutable revisions.
Every repeated invocation revalidates source inputs, tools, native graphs,
complete text, load segments and artifacts. A stale revision causes a new
build; a failed build does not replace the selected revision. Changing
compiler arguments selects a new revision. The report and both images share
one atomically updated `current` selector. `DISK_INIT_RUNTIME_OUTPUT` selects
another cache root, which must be empty or already managed by this wrapper.

The direct builder, `tools/build_disk_init_runtime.py`, takes the same ten
compiler selections, including `--irq-compiler-dir` and
`--vm-views-compiler-dir`, `--user-views-compiler-dir`, and `--output` for a
fresh single-build directory. Its
`--verify-only REPORT` operation reads back an existing build without QEMU and
accepts the stable report link above.

`make test-native-disk-boot-memory test-disk-init-runtime-cache test-disk-init-runtime` adds the native
memory-admission host campaign and separate external QMP runtime campaign.
The latter builds or revalidates the image, then constructs disks and
observes the running guest. Set `QEMU` and `QEMU_BINARY` to the qualified
launcher and actual executable when they differ. The runtime campaign's
output, selected by `DISK_INIT_RUNTIME_TEST_OUTPUT`, must be new so every
original boot and refusal observation remains available. The cache campaign
separately checks repeat builds, stable image/report links and exact artifact
reuse without QEMU; its output must also be new.

`make test-native-disk-init-user-paging` exercises the paging owner from the
actual boot graph. It compares complete guarded roots across
bootstrap admission, the complete six-page claim contract, seventeen-entry
publication and refusals, with separate
page walks and observer mutation controls. `DISK_INIT_USER_PAGING_TEST_OUTPUT`
selects a fresh evidence directory. The runtime and process guest campaigns
separately inspect all table entries, request and receipt bytes, CR3 and the
user program after the caller invokes native HIA to reload CR3.
`make test-native-cr3-reload` independently tests cached-translation refresh
and native refusals on PC/Q35; `NATIVE_CR3_RELOAD_TEST_OUTPUT` selects its output.

`make test-native-stop-report` independently checks the HIA stop reporter's
complete debug-port lines, hexadecimal conversion and call contract on PC/Q35.
It uses `HEPTA_KERNEL_COMPILER_DIR`, `QEMU` and `QEMU_BINARY` without building the
disk-init runtime. `NATIVE_STOP_REPORT_TEST_OUTPUT` selects a fresh evidence
directory, defaulting to `build/native-stop-report`.

`make test-disk-init-stop-paths` builds or revalidates the selected runtime and
exercises actual CPU exceptions from disk-loaded programs on PC/Q35. It uses
the same runtime and emulator arguments as the other disk-init campaigns;
`DISK_INIT_STOP_PATHS_TEST_OUTPUT` selects a fresh output directory, defaulting
to `build/disk-init-stop-paths`. The CI workflow runs both separate targets
and retains both evidence directories. The [50-object checkpoint](../validation/native-disk-init-stop-report-20261212/README.md)
retains 38 actual runtime boots plus eighteen independent reporter boots.
Its exact-image result remains separate from any later source revision.

`make test-native-disk-init-descriptors test-native-disk-init-elf-pages`
executes the descriptor constructor and ELF page coordinator from the actual
runtime graphs. Their output directories are selected by
`DISK_INIT_DESCRIPTOR_TEST_OUTPUT` and `DISK_INIT_ELF_PAGES_TEST_OUTPUT`.
Both must be fresh. These host campaigns compare complete guarded roots,
refusal behavior and independently reconstructed architectural/file bytes.
The runtime, read-only-media and process campaigns separately observe the
actual default image after descriptor activation and disk-program execution.

`make test-native-disk-init-user-context` validates the selected runtime
report and executes its actual boot-graph owner. It compares the complete
readonly 80-byte version-2 request, readonly 88-byte startup record and
192-byte context, including the 32-byte shared SYSCALL/IRQ descriptor.
The cases cover metadata disagreement, each dirty output byte, refusal
precedence, protected roots and separately compiled incorrect-publication controls.
`DISK_INIT_USER_CONTEXT_TEST_OUTPUT` selects a fresh evidence directory. The
runtime and process guest campaigns separately inspect the published context,
original startup records, GS setup and actual user entry. The existing
`native-ext2-vfs-syscall` CI workflow runs this target with the other default
runtime tests and retains its complete evidence directory.

`make test-native-disk-init-elf-layout` exercises the exact layout object linked
into the selected runtime. It checks fixed code/data placement, admitted ELF
metadata, the complete initial-stack request and unchanged inputs/output on
refusal. `DISK_INIT_ELF_LAYOUT_TEST_OUTPUT` selects a fresh evidence directory.

`make test-native-disk-init-start-stack` checks the exact default stack provider
linked into that graph. It initializes the complete 4,096-byte stack page and
publishes the fixed `/bin/init` argument, its pointer, `argc` and the auxiliary
vector after complete admission; refusals preserve the complete output page.
`DISK_INIT_START_STACK_TEST_OUTPUT` selects a fresh evidence directory. The
runtime and process guest suites also read `argc`, the argument pointer and
all ten argument-string bytes from the actual initial user stack. This default
profile does not supply arbitrary arguments or environment strings.

`make test-disk-init-process` runs independently generated disk programs against
one frozen runtime image on PC and Q35. It checks fixed process identities,
interleaved VFS calls, native descriptor cleanup, low-eight-bit exit status and
non-returning `exit`/`exit_group` without a guest completion interrupt.
`DISK_INIT_PROCESS_TEST_OUTPUT` selects its fresh evidence directory; the QEMU
arguments and compiler profiles are the same as above. This finite one-process
terminal contract does not qualify general Linux process lifecycle or reclaim
the retained memory and device resources.

`make test-disk-init-timer` builds or revalidates the same default image and
observes actual PIC/PIT IRQ0 service during disk-loaded user workloads and
SYSCALLs. It stops, resumes and stops each guest externally to verify timer
progress after the user's workload has finished, without a kernel call or IRQ
quota. `DISK_INIT_TIMER_TEST_OUTPUT` selects a fresh evidence directory,
defaulting to `build/disk-init-timer`. It uses the ten compiler selections
and QEMU arguments above. For an already verified runtime:

```sh
python3 -B tests/test_disk_init_timer.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/disk-init-timer
```

The [timer qualification](native-disk-init-timer.md#executed-evidence) records
four boots, 308 syscall/return pairs and 1,447 actual CPL3 IRQs. This campaign
is separate from `make test-native-irq-user`, which qualifies the reusable IRQ
terminal with its own small fixture. Continuous one-process service does not
qualify scheduling, SMP, NMI, extended CPU state or timer accuracy.

`make test-native-disk-init-pmm test-disk-init-pmm-runtime` builds or revalidates
the selected runtime and runs two separate campaigns. The host campaign calls
the actual linked PMM graph over independently authored boot records and
checks its publication/refusals and normal allocator lifetime on host-owned
metadata. The guest campaign boots PC/Q35 with normal RAM/module variations,
derives expected allocator state from the actual Multiboot records and checks
all work, metadata and receipt bytes. Its positive programs also exercise
the existing SYSCALL and continuous timer paths. The current runtime performs
six native page allocations after initialization and retains every page for
the entire boot. The guest observer independently predicts all six physical
addresses and compares separate frame dumps after native initialization.

`DISK_INIT_PMM_TEST_OUTPUT` and `DISK_INIT_PMM_RUNTIME_TEST_OUTPUT` select fresh
directories, defaulting to `build/disk-init-pmm-host` and
`build/disk-init-pmm-runtime`. Both targets use the same ten compiler
selections above; the guest target also uses `QEMU` and `QEMU_BINARY`. With an
already verified image:

```sh
python3 -B tests/test_disk_init_pmm.py \
  --runtime-report build/disk-init-runtime/report.json \
  --output build/disk-init-pmm-host
python3 -B tests/test_disk_init_pmm_runtime.py \
  --runtime-report build/disk-init-runtime/report.json \
  --qemu /path/to/qualified/qemu-launcher \
  --qemu-binary /path/to/qualified/qemu-system-x86_64 \
  --output build/disk-init-pmm-runtime
```

The historical [56-object PMM qualification](native-disk-init-pmm.md#executed-evidence) records ten
actual boots, eight initializations, two early memory refusals, 616
syscall/return pairs and 2,912 actual CPL3 IRQs, with no guest allocations at
that checkpoint. The [historical single-stack contract](native-disk-init-stack-claim.md)
retains its separate one-page qualification. The historical
[six-page contract](native-disk-init-user-memory-claim.md) provides host and guest
reproduction commands for its 57-object image. Its executed evidence
includes 281 native claim calls, 3,586 native paging calls and 36 guest
executions; 32 boots retain 192 allocated pages with zero frees.

The historical [58-object retirement qualification](native-disk-init-loader-alias-retire.md#executed-evidence)
records 40 boots, 1,074 syscalls, 1,068 returns, 216 retained allocations and
zero frees. Its 28 retirement calls comprise 24 successes and four documented
caller refusals. The default Make upgrade preserves 2,059 prior-revision
files, binds 183 runtime inputs and produces both ELF encodings byte-identical
to the direct build. Repeat verification selects the same revision without
a new build or QEMU boot. At that historical checkpoint the allocator had
one boot-lifetime six-page consumer.

`make test-disk-init-loader-alias-retire-reference` runs the independent pure
model; `make test-disk-init-loader-alias-retire-refusal` runs four PC/Q35 static
caller variants against unchanged native objects. Set
`DISK_INIT_LOADER_ALIAS_RETIRE_REFERENCE_OUTPUT` and
`DISK_INIT_LOADER_ALIAS_RETIRE_REFUSAL_OUTPUT` to fresh directories. The guest
target also uses `QEMU` and `QEMU_BINARY`. The reference's 3,273 modeled calls
are not native executions. See the [retirement contract](native-disk-init-loader-alias-retire.md)
for direct commands, scalar caller preconditions and local-only evidence.

### Qualify the current anonymous-memory lifecycle

With the ten compiler selections above, the current Make targets separate
ordinary-array reader qualification, host transactions and actual guest
execution:

```sh
make test-native-disk-init-anon-zero-readers
make test-native-disk-init-anon-coordinator
make test-disk-init-anon-runtime
make test-disk-init-mprotect-runtime
make test-disk-init-mprotect-faults
```

Supply the compiler variables from the build command when they are outside
the default `.toolchain` paths. The guest target also needs the qualified
`QEMU` launcher and `QEMU_BINARY`. Output directories must be fresh:

| Variable | Default directory |
| --- | --- |
| `DISK_INIT_ANON_ZERO_READERS_TEST_OUTPUT` | `build/disk-init-anon-zero-readers` |
| `DISK_INIT_ANON_COORDINATOR_TEST_OUTPUT` | `build/disk-init-anon-coordinator-host` |
| `DISK_INIT_ANON_RUNTIME_TEST_OUTPUT` | `build/disk-init-anon-runtime-guest` |
| `DISK_INIT_MPROTECT_RUNTIME_TEST_OUTPUT` | `build/disk-init-mprotect-runtime-guest` |
| `DISK_INIT_MPROTECT_FAULT_TEST_OUTPUT` | `build/disk-init-mprotect-faults` |

The reader target executes only exact byte/word helper bodies on ordinary
host-owned arrays. The coordinator host target uses the real ordinary HIA
providers and explicit arithmetic-only privileged-terminal doubles. The guest
target uses normal ext2 `/bin/init` inputs and observes their actual syscall
returns, complete page checks and final public ownership state.

The [current 64-object receipt](../validation/native-disk-init-mprotect-20261212.json)
records four protection boots, four anonymous-lifecycle boots and 52 additional
regression boots, 1,654 syscall captures and 1,648 returns. Eight of those regression boots use
statically compiled caller variants with the same 64 native objects. The
Make/cache test revalidates the selected revision without a rebuild and keeps
both executable images and the report byte-identical. See
[the current protection contract](native-disk-init-mprotect.md) for the fixed
64-page NONE/RO/RW NX scope, positive-prefix errors, source binding, execution
results and limits. The earlier [anonymous-runtime checkpoint](native-disk-init-anon-runtime.md)
retains its distinct image and historical evidence.
Whole-Linux acceptance remains **HOLD**.

The subsequent [permission-fault target](native-disk-init-mprotect-faults.md)
uses the same production image and four normal disk programs. PC/Q35 each
execute a rejected RO write and NONE read, then the existing terminal stop
path. Its read-only callback checks nine real owners and complete retained
page contents. The [separate receipt](../validation/native-disk-init-mprotect-faults-20261212.json)
records four fault boots plus 16 default-callback regression boots: 20 boots
and 456 syscall/return pairs, without recounting the earlier 60. The CI
workflow includes this target, but adding the job does not establish a remote
CI pass. Recovery and general user copying are outside this target.

See [the memory-admission contract](native-disk-boot-memory.md) and
[the disk-init runtime contract](disk-init-runtime.md) for supported handoff,
device, ELF layout and syscall behavior. Build the original Core-only
foundation image explicitly with `make foundation`.

## Current component campaigns

### Ordinary user-copy interval planning

`make test-native-disk-init-usercopy-plan` builds and exercises the separate
ordinary two-object planner with the locked Core, views and disjoint compilers.
Use `HEPTA_COMPILER`, `HEPTA_LINK_VIEWS_COMPILER_DIR` and
`HEPTA_LINK_DISJOINT_COMPILER_DIR` for nondefault compiler locations.
`DISK_INIT_USERCOPY_PLAN_TEST_OUTPUT` selects a fresh output directory, defaulting
to `build/disk-init-usercopy-plan-host`. This target has no guest dependency.

The [component receipt](../validation/native-disk-init-usercopy-plan-20261212.json)
records 834 actual native calls over ordinary byte arrays, including 205
output-preserving refusals and 250 two-segment plans. The independent interval
oracle compares all three complete roots. The
[planner contract](native-disk-init-usercopy-plan.md) describes the exact
64/65,600/192-byte views, bounded prefix policy, source binding and reproduction
commands. This component does not copy user data or replace the default
runtime's existing copy path. Whole-Linux acceptance remains **HOLD**.

### Bounded pathname metadata

`make test-native-vfs-path-stat` builds a separate ordinary pathname-stat
component and runs its complete-root host comparison. Supply
`HEPTA_COMPILER` and `HEPTA_LINK_VIEWS_COMPILER_DIR` for nondefault compiler
locations. `VFS_PATH_STAT_TEST_OUTPUT` selects a fresh output directory,
defaulting to `build/vfs-path-stat-host`. The target has no guest dependency.

The [component receipt](../validation/native-vfs-path-stat-20261212.json)
records 18,671 native entries and 249,118,914 compared root bytes, including
both resident inodes at every size 0..4096. It separately records the pure
reference preflight and the same-oracle saved-trace replay; neither adds
native calls. The [contract](native-vfs-path-stat.md) defines the exact
224/4096/9024-byte roots and bounded pathname/metadata policy. The current
kernel route was unchanged by this standalone component.

`make test-disk-init-path-stat-runtime` now builds or revalidates the default
runtime and executes the separate four-boot pathname metadata campaign.
Set `DISK_INIT_PATH_STAT_RUNTIME_TEST_OUTPUT` for a fresh output directory;
the default is `build/disk-init-path-stat-runtime-guest`. Use the same nine
compiler locations as `disk-init-runtime`, plus `QEMU` and `QEMU_BINARY`.
The pathname attachment added 372 frame-admission and metadata cases to the
497 earlier `test-native-vfs-frame-bridge` cases. The later newfstatat
attachment extends that same target again, as described below.

The [historical runtime receipt](../validation/native-disk-init-path-stat-20261212.json)
records 869 actual host entries and 26 fresh PC/Q35 boots on the regenerated
64-object image. The focused four boots are counted separately from the
12 ordinary, six process and four mprotect regressions. Together they execute
716 captures and 708 returns; the eight terminal exit calls do not return.
The [runtime contract](native-disk-init-path-stat.md) states the fixed
160/4096/13712 frame roots, complete stat records and final-state observation
limits. No whole-Linux gate is promoted.

### Standalone newfstatat metadata

`make test-native-vfs-newfstatat` builds the separate ordinary syscall-262
component and executes its complete-root host campaign. Supply
`HEPTA_COMPILER` and `HEPTA_LINK_VIEWS_COMPILER_DIR` for nondefault compiler
locations. `VFS_NEWFSTATAT_TEST_OUTPUT` selects a fresh output directory,
defaulting to `build/vfs-newfstatat-host`. The target has no default-runtime
or guest dependency and changes no compiler profile or lock.

The [FINAL receipt](../validation/native-vfs-newfstatat-20261212.json) binds
52 build inputs and 88 host inputs. Two empty-PATH compiles produce the same
one-object, one-record, zero-relocation ordinary component. The actual host
campaign passes 10,640 calls, including 5,722 publications and 4,918 refusals,
with 141,953,250 complete-root bytes and 2,042,880 canary bytes compared. The
823,968 stat-output bytes are a subset of the root comparison. Complete
observed roots and all call records remain reconstructible from the compact
evidence; pure preflight and same-oracle replay add zero native calls.

The [contract](native-vfs-newfstatat.md) documents the exact saved-register
positions, 224/4096/9024-byte views, 32 normal flags combinations, empty-FD
flags bypass and error ordering derived from the pinned Linux source. The
first authoring attempt failed the unchanged compiler before ELF emission;
renaming new function-local SSA values produced the qualified r2 build.
That standalone checkpoint did not qualify syscall-262 guest execution or
default-runtime attachment. It left the preceding 223 runtime inputs and
64-object image unchanged. Its component counts remain separate from the
subsequent runtime campaign. Adding a target to CI does not claim a completed
remote CI run.

### Newfstatat in the default disk runtime

`make test-disk-init-newfstatat-runtime` builds or revalidates the default
runtime and runs four focused boots: two normal disk-loaded metadata
lifetimes on both PC and Q35. Set
`DISK_INIT_NEWFSTATAT_RUNTIME_TEST_OUTPUT` to a fresh result directory; the
default is `build/disk-init-newfstatat-runtime-guest`. Supply the same nine
compiler locations as `disk-init-runtime`, plus `QEMU` and `QEMU_BINARY`.
The build itself still reports `runtime_qualified: false`; only a completed
execution campaign supplies runtime evidence.

`make test-native-vfs-frame-bridge` now executes 2,182 actual native entries:
869 retained cases plus 1,313 new frame-admission and newfstatat cases. It
compares 39,206,176 complete-root bytes and binds 127 host inputs. The new
group includes 1,249 metadata requests, with 598 publications and 651 errno
results, plus 64 outer refusals. This host target executes no guest code.

The [runtime receipt](../validation/native-disk-init-newfstatat-20261212.json)
binds 229 runtime inputs and the 64-object image. Relative to the preceding
pathname image, only unlinked object 26 changes; unlinked VM object 63, the boot
object and all nine compiler identities remain equal. Linked native spans 26
and 63 change in both ELFs. The ordinary graph remains 32 objects, 70 ABI
records and 47 calls, without changing its gate capacity or compiler profile.

The final current-input matrix passes 30 boots and 890 captures/880 returns:
12 ordinary, six process, four mprotect, four pathname and four newfstatat
boots. The focused newfstatat group has 174 captures/172 returns, including
92 newfstatat queries and 74 complete stat-family records. The ten total
nonreturning calls are terminal exits. The
[runtime contract](native-disk-init-newfstatat.md) gives exact register
positions, retained frame/context roots, bounded error ordering, image hashes
and observation limits.

The record separately retains a prior four-boot newfstatat PASS and one
failed pathname boot: an old unsupported-number test used newly implemented
262. Changing only that probe to 9999 and its label preserved every assertion
and the production image. Both affected four-boot campaigns were then rerun
and passed. All actual attempts in this increment total 35 boots, 1,094 captures
and 1,082 returns; the failed attempt is separate from the final 30-boot matrix.

The optional stat observer selects RDX/plan offset 24 for 262, retaining
RSI/offset 16 for 4/5/6 and the previous fstat-only default. An inverse-edit
preservation check compares 30 old generated artifacts byte-for-byte and
executes no program. Pure models, saved-record replay and byte-identity
checks add no execution counts. The workflow includes the focused target
and output upload; no completed remote CI run is claimed. General directory
or symlink traversal, arbitrary usercopy and full Linux behavior remain
outside this bounded integration. Whole-Linux acceptance stays **HOLD**.

### Other component campaigns

After both bootstraps above, default Make paths locate their compilers. Set
`HEPTA_COMPILER`, `HEPTA_KERNEL_COMPILER_DIR` and `QEMU` explicitly when using
other locations.

| Make target | Executed scope |
| --- | --- |
| `test-pmm-multi-arena` / `test-pmm-multi-arena-boot` | Persistent multi-arena allocator and real physical-page observations |
| `test-pmm-multi-init` | Two-pass firmware map/reservation admission and allocator construction |
| `test-multiboot-mmap` / `test-multiboot-mmap-boot` | Native raw loader record parsing and its actual firmware-to-allocator composition |
| `test-guest-native-pic-pit` | Native PIC/PIT programming in PIT and CPL3 fixtures |
| `test-guest-native-idt-pic-pit` | Native IDT activation with actual SIDT/interrupt observations |
| `test-guest-native-tss-idt-pic-pit` | Native TSS activation and busy-descriptor observations |
| `test-guest-native-cr3-switch` | Native live CR3 switching in the two-task user fixture |
| `test-guest-io-native` / `test-guest-io` | Native and actual CPL3 variable-length read/write |
| `test-guest-pio-native` / `test-guest-pio` | Native and actual CPL3 pread64/pwrite64 |
| `test-net-e1000` | Privileged queue/ordinary echo validation and independent external packet peer |

Each dedicated campaign retains its explicit scope, negative controls and
exact native object/image identities. e1000 runs use real emulated DMA on PC
and Q35, but leave physical wire timing, general IRQ-driven networking and
guest sockets unqualified. The recorded legacy RF-frame discrepancy also
remains a separate limitation; the accepted RFLAGS contract has not changed.

## Build outputs

This section describes the original foundation image. Dedicated campaigns
produce their own images and source-bound reports, so passing this image alone
does not execute every integrated component.

After the source bootstrap:

```sh
make foundation HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler"
make test HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler"
```

The native compiler consumes `src/kernel.hepta` on stdin and writes
`build/kernel.o` on stdout. HIA itself emits its machine instructions and ELF
object; no source generator is needed to edit or compile the allocator.

GNU ld links the HIA object with the assembly bridge and the explicit linker
script to produce `build/kernel.elf`. A final `objcopy -O elf32-i386` gives the
QEMU Multiboot loader an ELF32 container, `build/kernel-multiboot.elf`; it does
not recompile the x86-64 HIA instruction bytes. The bridge begins in 32-bit
protected mode and switches to long mode before calling the HIA entry.

| File | Purpose |
| --- | --- |
| `build/kernel.o` | Directly generated HIA ELF64 object; entry symbol `f0` |
| `build/kernel-host.so` | Host test container for the same HIA `.text` bytes |
| `build/kernel.elf` | HIA object plus the temporary architecture bridge |
| `build/kernel-multiboot.elf` | QEMU-loadable Multiboot boot image |
| `build/native-report.json` | Native differential-test results and source/object hashes |
| `build/boot-report.json` | VM commands, image hashes, serial output and exit observations |
| `.toolchain/compiler/bootstrap-report.json` | Compiler source, generation and self-reproduction evidence |

`make clean` removes generated files under `build/`. The external source and
compiler remain under `.toolchain/` and are not part of the repository source.

## Native functional acceptance

```sh
make test-native HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler"
```

The hosted test first checks that the loaded shared object's complete `.text`
section exactly matches the emitted HIA object's `.text`. It then calls the
real HIA entry with independently guarded buffers. A separate set-based model
predicts allocation, release and free counts after every operation.

Coverage includes exact metadata capacities, non-byte-aligned bitmap tails,
reserved prefixes, exhaustion and reuse, actual physical alignment, integer and
address boundaries, malformed requests, short buffers, header corruption, and
32 reproducible randomized traces of 250 operations each. The maximum 65,536
page arena uses exactly 8,256 bytes of metadata. The retained native report
states the actual total call count.

The external ABI remains a trusted-call boundary: the caller supplies valid,
disjoint live request, reply and state regions. The allocator is single-owner;
it does not implement locking, atomic operations or concurrent allocation.
Metadata is trusted kernel memory. Header invariants and encountered
contradictions are checked, but arbitrary metadata tampering is not covered by
a complete bitmap/popcount validation on each call.

## Separately validated HIA E820 RAM-region admission

```sh
make test-memory-map HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler"
```

The freestanding HIA object `build/e820-region.o` checks complete
enabled type-1 RAM coverage, including unordered gapless unions, and refuses
any enabled non-RAM overlap. The native test makes 3,683 checks against
an independently implemented sorted-interval oracle, binds the host
`.text` to the HIA object, checks that buffers are not corrupted, and
rejects an intentionally unsafe always-allow HIA negative control.
In addition, a symbol-only rename produces `build/e820-boot.o` for
linking this same native HIA machine code into the QEMU guest. The explicit
GNU assembly bridge converts actual Multiboot-v1 memory-map entries, and the
HIA check must authorize the fixed fixture arena before page probes. The pinned Core
verifier checks both HIA sources independently. The scope and limitations are
in [e820-region.md](e820-region.md).

## Bare-metal execution acceptance

```sh
make test-boot HEPTA_COMPILER="$PWD/.toolchain/compiler/native-compiler"
```

The guest bridge validates the Multiboot handoff, imports every bounded
20/24-byte loader memory-map row, establishes its stack and supervisor page
tables, enters long mode, installs exception handlers, and calls the
independently compiled native HIA E820 checker **before** the actual HIA
allocator. The map must authorize the 4–8 MiB fixture arena; no unsupported
or over-capacity map may be truncated to manufacture a success.
Both positive and negative QEMU runs require the post-check E820 marker. It checks the allocator's replies,
metadata and guarded memory, and touches the allocated physical frames in the
guest. `tests/boot-cases.json` is an explicit external table of expected results;
it is not consumed by the HIA allocator as an oracle.

Two positive runs use QEMU TCG: the `pc` machine with 32 MiB and the `q35`
machine with 64 MiB. Each must produce exactly one
`HEPTAKERNEL HIA PMM PASS` marker and the success debug-exit status.

Two negative runs replace the HIA implementation with intentionally broken
kernels. An always-success stub must fail the independent observer. An actual
out-of-bounds HIA operation must reach the guest's diagnostic fault path. The
negative tests require `HEPTAKERNEL BOOT FAIL` and the explicit failure
exit status; a timeout, emulator crash, or silent triple fault is not a pass.

These are single-CPU execution fixtures with asynchronous interrupts disabled.
There is no userspace, process scheduler, syscall implementation, production
virtual-memory policy, filesystem, network stack, or general device ecosystem
in this image. QEMU observations do not establish hardware qualification or
Linux compatibility.

## CI and the full acceptance target

`.github/workflows/verify.yml` performs the pinned source checkout and bootstrap,
builds the real object and boot image, runs native tests and the two positive
and two negative VM cases, then retains reports and images as an Actions
artifact. The workflow's name, **HIA kernel foundation**, describes its scope.
A green run means these component checks passed.

The full Linux rewrite remains a separate acceptance target:

```sh
make full-acceptance
```

That target must remain failing while its tracked obligations are open. It
cannot be inferred from the foundation workflow, native test count, HIA source
extension, or a successful boot marker. The initial mode-entry and remaining
architecture transport still contain GNU assembly. The original Core-only
compiler remains unprivileged; separate locked HIA profiles now implement
qualified privileged CPU, port-I/O, interrupt, MMIO and atomic operations.
Those profiles do not close the remaining boot, nested-entry, context
ownership, scheduling or whole-Linux compatibility obligations.

## Main-branch integration coverage

The December 4 integration audit found 108 component workflows whose explicit
push branch lists excluded `main`. The native privileged-I/O workflow now
includes `main` with its IDT adoption. A separate change updates the other
107 workflows, retaining every existing branch pattern and applying the
already-declared pull-request paths to pushes, including the workflow itself.
Job commands, runners, permissions and time budgets remain unchanged.

`validation/main-workflow-trigger-audit-20261204.json` records the 107
before/after file hashes and parsed-YAML comparison. It proves trigger
configuration and job preservation; it is not a receipt of remote CI success.
Remote workflow outcomes must be checked against the exact published commit.
Component PASS results do not alter the whole-Linux `full-acceptance` result.
