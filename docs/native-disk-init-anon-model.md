# Native anonymous-VM policy components for the default layout

This checkpoint qualifies two ordinary native HIA providers for the address
ranges used by a prospective default-runtime anonymous-memory coordinator.
They transform caller-owned ownership books and shadow page tables. They do
not allocate physical pages, authenticate PMM ownership, zero physical memory,
publish a hardware mapping or implement the default `mmap`, `mprotect` and
`munmap` syscall path. The current default disk-init runtime is unchanged.
Full Linux acceptance remains **HOLD**.

The retained [qualification receipt](../validation/native-disk-init-anon-model-20261212.json)
records **962 native provider calls**, with **3,331,983 bytes** of complete
request, reply and state buffers compared against independent models. A second
Make-driven run reproduces the same cases and the same two object hashes; it
is reproduction evidence, not additional distinct coverage.

## Source adaptation and graph

The providers are [disk_init_anon_map.hepta](../src/disk_init_anon_map.hepta)
and [disk_init_anon_shadow.hepta](../src/disk_init_anon_shadow.hepta). Their
originals, [guest_anon_map.hepta](../src/guest_anon_map.hepta) and
[guest_anon_shadow.hepta](../src/guest_anon_shadow.hepta), remain unchanged.
The [ABI record](../compatibility/disk-init-anon-model-abi.json) names every
adapted constant and both source hashes. An independent test-owned inverse
transformation checks that the original function bodies are recovered exactly.

| Policy | Original fixture range | Adapted component range |
|---|---|---|
| Virtual addresses | `[0x40000000, 0x40040000)` | `[0x40200000, 0x40240000)` |
| Physical frame numbers | `[0x400000, 0xc00000)` | `[0xc01000, 0x4000000)` |
| Page size | 4,096 bytes | 4,096 bytes |
| Virtual ownership slots | 64 | 64 |

Eleven named constants change in the map provider and two in the shadow
provider. The other changes are the profile header, export declaration and
public function definition name. No remaining function-body bytes change.
Both components use `hepta.hia.program.link-views.v1`. They form a separate
closed graph with two objects, two ABI records, no imported providers and no
cross-object relocations. Native gate24 admits that graph without changing
its capacity or the default runtime's graphs.

| Provider | Export | Object SHA256 |
|---|---|---|
| Map/ownership book | `native_disk_init_anon_map` | `c7829e836aaf7419f9fcf3a240babbf89c14f4453bd30f9ecff3704ebdedaad9` |
| Shadow table | `native_disk_init_anon_shadow` | `615325d79697a32b44c27c26f312c4ee3dbdc7edb2a77b9e0a42134d1ca492ac` |

The native text sizes are 38,847 and 28,512 bytes respectively. The build
compiles each provider twice, checks exact output identity, admits the sealed
objects and binds their complete text into the shared library used by the
host campaign. These are ordinary functions; no privileged terminal is invoked
by this qualification.

## Buffer ABI

Each export accepts `(request: readbuf, reply: mutbuf, state: mutbuf)` and
returns a `u32` provider status. A view is passed as an address/length pair,
so each native call receives six scalar words. All multibyte records are
little-endian `u64` words. The caller supplies stable resident buffers and
physically disjoint mutable roots.

| Export | Request | Reply | Mutable state |
|---|---:|---:|---:|
| Map admission | 64 bytes | 32 bytes | 544-byte ownership book |
| Map transition | 32-byte header, plus one word per proposed frame for mapping phases | 32 bytes | 544-byte ownership book |
| Shadow construction | 5,216 bytes | 16 bytes | 4,096-byte output shadow |

### Ownership book

The 544-byte book consists of four header words followed by 64 frame words.

| Byte offset | Field | Required meaning |
|---:|---|---|
| 0 | Magic | ASCII `HKVM0001`, encoded as a little-endian word |
| 8 | Version | `1` |
| 16 | Generation | Nonzero; a transition requires the expected current generation |
| 24 | Count | `64`, the number of available slots; this is not the occupied count |
| 32–543 | Frames | Zero for an unowned slot, otherwise an aligned frame in the adapted physical range |

Every nonzero frame must be unique within the book. Validating a numerical
frame against this range does not establish that E820 admitted it, that the
PMM allocated it, or that another owner has not retained it. In particular,
the six initial user frames are not automatically excluded by these providers.
A future coordinator must establish and retain those ownership facts.

### Admission and ledger transitions

The 64-byte admission request contains:

`(phase=0, syscall_number, address, length, protection, flags, fd, offset)`.

The 32-byte reply contains `(provider_status, value, first_slot, page_count)`.
A provider status of zero means the admission request was processed; `value`
may still contain a negative Linux-style error encoded in a full-width word.
The campaign observes 96 such admission error values separately from native
provider refusals. These buffer operations are not executions of the syscall
numbers contained in their requests.

The bounded policy supports anonymous private mapping with a zero requested
address, flags `0x22`, zero offset and a supported protection value. It rounds
nonzero lengths to pages and chooses the first sufficiently long empty run
inside the 64-slot window. It returns an exhaustion result if no run fits.
File-backed mapping and arbitrary placement are outside this policy.

Protection admission returns the contiguous owned prefix of the requested
interval. If a hole or the window end interrupts that interval, it can return
`ENOMEM` together with a nonzero prefix. The qualified behavior preserves
that prefix for a subsequent protection transition. An unmap admission may
include holes. If its range owns no frames, it returns zero pages and the
all-ones `first_slot` sentinel, so the caller skips a transition.

The transition header is `(operation, first_slot, page_count, generation)`.
Mapping phases append exactly one proposed physical frame per page. The
following operation numbers are retained from the original providers:

| Requested protection | Mapping phase | Protection phase | Resulting modeled leaf access |
|---|---:|---:|---|
| None (`0`) | 7 | 5 | User-owned, nonpresent, NX |
| Read (`1`) | 6 | 3 | Readable, NX |
| Write or read/write (`2`, `3`) | 1 | 4 | Read/write, NX |
| Read/execute (`5`) | 8 | 10 | Read/execute |
| Write/execute or read/write/execute (`6`, `7`) | 9 | 11 | Read/write/execute |
| Unmap | 2 | — | Zero leaf and zero book slot |

The execute-only protection value `4` is unsupported by this policy. The book
records ownership, while modeled access permissions live in the shadow table.
A successful transition increments the generation by exactly one. Mapping
requires empty selected slots and unique proposed frames disjoint from every
existing owner. Protection requires an owner in every selected slot. Unmapping
clears selected book slots but does not invoke a physical allocator or free
physical memory.

A direct empty unmap transition can increment the book's generation even
though no frame changes. The shadow provider rejects a transition with no
changed entry. The normal caller must therefore honor the admission result
and skip the zero-page operation; the host campaign checks this distinction.

### Shadow construction

The 5,216-byte request contains the complete old and new books and the actual
current table represented as ordinary input bytes.

| Byte offset | Size | Region |
|---:|---:|---|
| 0 | 32 | `(operation, first_slot, page_count, old_generation)` |
| 32 | 544 | Old book |
| 576 | 544 | New book |
| 1,120 | 4,096 | Current 512-entry table |

The shadow provider checks both books, the generation step and the complete
ownership transition. Changes outside the selected interval are rejected.
All 448 table entries outside the owned 64-slot window must be exactly zero.
Every current owned entry must refer to the frame in the old book and have an
allowed user-leaf encoding. A/D bits are admitted only within the declared
leaf bit policy; arbitrary unrelated bits do not pass this comparison.

On success, the provider writes the complete 4,096-byte output table and a
16-byte reply `(0, changed_entries)`. Mapping creates the requested new leaf
encoding, unmapping writes zero, and protection changes preserve the frame
and existing A/D bits. All other table words remain equal to the supplied
current table. The A/D combinations in this host campaign are independently
authored inputs, not hardware measurements.

## Refusal behavior

| Status | Map provider | Shadow provider |
|---:|---|---|
| 0 | Processed admission or published book transition | Published complete shadow |
| 1 | Reply extent mismatch; reply retained | Reply extent mismatch; reply retained |
| 2 | Request extent mismatch | Request extent mismatch |
| 3 | Unknown phase | Output extent mismatch |
| 4 | Invalid book | Invalid old or new book |
| 5 | — | Invalid transition or no changed entries |
| 6 | Invalid transition interval | Current table does not match the old book/policy |
| 7 | Invalid proposal or unavailable ownership | — |
| 9 | Stale generation | — |
| 10 | Exhausted generation; reply value `-75` | — |

For every exercised nonzero provider status, the mutable book/output state is
unchanged. When the reply extent is valid, the complete error reply is checked;
when it is invalid, its original bytes are retained. Requests remain unchanged
on every call. The harness also checks all boundary canaries. No guard-page
crash probing or live guest mutation is used.

## Qualification and reproduction

The independent models and host harness are in
[test_disk_init_anon_model.py](../tests/test_disk_init_anon_model.py). Their
expected bytes come from set/ledger calculations over the authored input,
not from native outputs or production helper functions.

| Measurement | Qualified result |
|---|---:|
| Native map calls | 649 |
| Native shadow calls | 313 |
| Total native provider calls | 962 |
| Complete request/reply/state bytes compared | 3,331,983 |
| Boundary canary bytes checked | 184,704 |
| Published ownership-book transitions | 265 |
| Published complete shadow tables | 293 |
| Ordinary lifetime seeds | 6 |
| Admission steps per lifetime | 48 |
| Published transitions across those lifetimes | 218 |

The directed cases cover all supported permission phases, the first and last
virtual slots, the complete 64-slot window, both physical range boundaries,
fragmented first-fit placement, duplicate ownership, stale and exhausted
generations, partial protection prefixes, table consistency and retained A/D
bits. Every lifetime ends with all book owners removed and every shadow entry
zero. Its caller-authored frame choices exclude the six initial frame numbers;
this verifies the harness policy and does not authenticate a real PMM pool.

The compressed trace stores complete before/after roots for every actual
provider call. The byte metric counts each declared request, reply and state
length once, including the exact shortened/extended extents in refusal cases.
Canary comparisons are separate and are not added to the full-root byte total.

After qualifying the Core and link-views compilers, run:

```sh
make test-native-disk-init-anon-model \
  HEPTA_COMPILER=/path/to/native-compiler \
  HEPTA_LINK_VIEWS_COMPILER_DIR=/path/to/link-views-compiler \
  DISK_INIT_ANON_MODEL_TEST_OUTPUT=build/disk-init-anon-model-host
```

The target depends on those two compiler inputs, not on a default-runtime
image. The Python entry point also supports a new component build:

```sh
python3 -B tests/test_disk_init_anon_model.py \
  --core-compiler /path/to/native-compiler \
  --views-compiler-dir /path/to/link-views-compiler \
  --output /tmp/heptakernel-anon-model-host
```

To reuse a previously verified component graph, replace both compiler options
with `--build-report /path/to/native/report.json`. Each output directory must
be new. Reports bind the original/adapted sources, qualified compiler
identities, gate records, exact native objects, loaded shared library, test
source and trace, then reread those inputs after the campaign.

## Remaining integration boundary

The next coordinator must reconcile these book entries with actual PMM
metadata and all retained initial-frame owners, allocate and clear new pages,
and arrange hardware publication under an appropriate privileged contract.
It must preserve ownership on failed publication and retire translations
before returning physical pages to the allocator. The default SYSCALL path,
user access to the new window, failure ordering, reclamation and concurrent
ownership have not been qualified by this component checkpoint.
