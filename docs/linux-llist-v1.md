# Linux `llist` native pointer primitives

The HIA component implements eight operations from the pinned Linux lockless
single-linked-list implementation. Its head and node layouts are the original
LP64 pointer layouts. The selected build uses the admitted x86-64 kernel
compiler and ordinary writable RAM; the public interface is recorded in
`compatibility/linux-llist-v1-abi.json`.

The first local original-C differential and concurrent native campaign passed.
Current qualification and retained evidence are recorded below.

## Reference and interface

The reference is Linux commit
`7595a62d45ee1a2297eafa5f2ef5d0a45142d84d` in `gregkh/linux`.
The complete original files, including their license notices, are retained
under `tests/linux_reference/llist_v1_locked/`.

| Original file | Bytes | SHA-256 |
| --- | ---: | --- |
| `include/linux/llist.h` | 11,132 | `404f7c2131d420af2a88e00a47c0359b0582288d085c2598b27f403cb590d751` |
| `lib/llist.c` | 2,764 | `cc3f97772eedd15011596149757ba517655791bebf51c8143151d6d7a7317f20` |

Every machine argument and result is one 64-bit word. Pointer arguments are
addresses of the caller's live allocations. Boolean results are exactly 0 or 1.

| HIA export | Linux operation | Arguments | Result |
| --- | --- | --- | --- |
| `f0` | `llist_add_batch` | first, last, head | 1 if the head was empty when the batch was published |
| `f1` | `llist_add` | node, head | 1 if the head was empty when the node was published |
| `f2` | `llist_del_all` | head | First node of the detached chain, or 0 |
| `f3` | `llist_del_first` | head | Removed first node, or 0 |
| `f4` | `llist_del_first_this` | head, nonnull node | 1 if that node was removed |
| `f5` | `llist_reverse_order` | first of detached chain | First node of the reversed chain, or 0 |
| `f6` | `init_llist_node` | node | 0, adapting the Linux void result |
| `f7` | `llist_del_first_init` | head | Removed node with its next pointer reset to itself, or 0 |

The public operations use one private pointer-store helper, `f8`.
All pointer slots must be 8-byte aligned, writable coherent RAM.
The head contains its first pointer at offset zero; a node contains its next
pointer at offset zero. The head slot is distinct from every node slot, and
live nodes have distinct next slots. Additional node payload bytes are outside
the component's write set.

## Ownership and concurrent consumers

Before publication, each new node or batch belongs exclusively to its
producer. A batch follows a nonempty path of distinct nodes from its first
node through its last node, stopping at that last node. The old tail next
value is ignored and overwritten during publication; it need not be null.
A node carrying the self marker set by `init_llist_node` may be added as a
single node. Head initialization happens before concurrent operations start.
Published nodes remain alive until their consumer has finished with them.

The original Linux consumer rules are part of this interface:

* Multiple producers may add concurrently with multiple `del_all` consumers.
* A `del_first` or `del_first_init` consumer requires exclusion from other
  removal operations. Multiple producers remain permitted.
* Concurrent `del_first_this` callers offer distinct, nonnull nodes and retain
  those node lifetimes. This rule does not permit arbitrary combinations with
  other removal forms.
* Traversal and reversal operate on detached chains. Node reuse and
  reclamation follow a separate caller-owned lifetime protocol.
* Initializing a node requires exclusive ownership of that detached node.

Every `del_first_this` call requires a live, nonnull offered node, including a
call against an empty head. An empty head paired with a null offered node is
outside the interface domain. A legal empty-head comparison uses a live node
and returns false. These functions have no invalid-input error code: zero
retains the original Linux empty, mismatch or nonempty-add meaning, or adapts
a void result.

The interface performs native pointer operations. Allocation membership,
pointer provenance, the acyclic-chain invariant, consumer exclusion and safe
reclamation are caller preconditions. Invalid pointers or an unsupported
consumer combination are outside the admitted domain.

## Atomic transition invariants

The head transition is a locked 64-bit compare-and-exchange. A failed CAS
returns the current head word, which becomes the expected value for the next
attempt. The implementation performs pointer reads through non-changing CAS
operations on the writable slots. These accesses supply stronger x86 ordering
than the reference's relaxed reads and acquire loads.

For batch addition, the producer first writes the observed head into the
private tail's next slot. A successful head CAS publishes the new first node
and the complete new-to-old chain as one head transition. If another producer
or consumer changes the head, the failed CAS provides a new head value and
the private tail link is updated before retrying. The returned empty flag is
computed from the word accepted by the successful CAS.

For `del_all`, the successful head-to-zero CAS is the detach point.
The returned pointer is the head word that was actually replaced. This
operation does not inspect a published node's next pointer. A producer that
loses its race retries against the new empty or repopulated head.

For `del_first`, the consumer reads the candidate's next pointer and attempts
to replace that exact candidate at the head. The Linux consumer-exclusion and
lifetime rules keep the candidate's next pointer valid for this operation.
A concurrent producer may move the head, in which case the CAS fails and the
consumer repeats with the observed head. `del_first_this` additionally
requires the observed head to equal the caller's offered node before
reading its next pointer.

Reversal reads and rewrites only the detached chain. At each iteration the
unprocessed suffix retains its original links and the processed prefix
points in reverse order. The next pointer is saved before rewriting the
current node. Initializing a detached node writes its own address into its
next slot; the remove-and-initialize wrapper performs that step only after a
successful removal.

These are component algorithm invariants. General HIA memory-model proof,
all-architecture Linux memory-model equivalence, NMI/IRQ use, reclamation
algorithms and integration with a live kernel work queue have separate
qualification obligations.

## Reproducible build

The author writes the exact HIA source and offers a read-only consistency
check. The builder calls the unchanged original
`bootstrap_hia_kernel.validate_compiler`, retains its lock and qualification
report, and retains all seven original qualification artifacts:
the candidate source, compiler, two rebuilt compilers and three bootstrap
images. It runs the qualified compiler twice with an empty PATH, compares the
complete objects, checks undefined symbols and locked CAS sites, and links a
shared library with no undefined symbols and a non-executable stack.

From the repository root, use the standalone Make entry:

```sh
make -f tools/linux_llist_v1.mk check-linux-llist-v1-source
make -f tools/linux_llist_v1.mk build-linux-llist-v1 \
  HIA_LLIST_COMPILER_DIR=/absolute/path/to/qualified/kernel \
  HIA_LLIST_QUALIFICATION_ROOT=/absolute/path/to/qualification-checkout \
  HIA_LLIST_BUILD_OUTPUT=/absolute/path/outside-checkout/build
make -f tools/linux_llist_v1.mk native-linux-llist-v1 \
  HIA_LLIST_BUILD_REPORT=/absolute/path/outside-checkout/build/report.json \
  HIA_LLIST_LIBRARY=/absolute/path/outside-checkout/build/linux-llist.so \
  HIA_LLIST_NATIVE_OUTPUT=/absolute/path/outside-checkout/native
```

The native target consumes an existing build report and library. It does not
implicitly compile the HIA subject. The standalone Make file does not change
the repository's production default.

### First remote build (compilation only)

The first correct build completed with two HIA compiler invocations, identical
ELF objects, eight public exports and thirteen locked CAS sites.

| Artifact | Bytes | SHA-256 |
| --- | ---: | --- |
| HIA source | 4,987 | `c83e22a83c4d69a0496a9d40cc4c021862d2240e79333c729ce2facdd7a422cc` |
| Qualified compiler | 870,835 | `b19fe9a9388a8f1fee38dda4549a7728ec88265d6cc51a571737afeb7e190a78` |
| Object | 5,048 | `ffe64aa87a008d8048fbe8221326860343233fc96255711072289d3b47d13850` |
| Shared library | 17,376 | `b92c441a6c57e4789fde63ea4b40c45009439cf0f7ebad85058513a1644b3fa0` |
| Complete library text | 4,207 | `6e7757b16678546fbe54e59684f1db4d46000190db13070ef3e8c0d26787bb42` |
| Build report | 14,368 | `7a4287cb3675ccd05a455c4f9f53467f6c80b8fc89ecf1542aef29d05f508a7e` |

Two intentionally incorrect sources were also compiled twice each:
one loses the old chain when updating the private batch tail, and the other
inverts the returned empty flag. Their behavioral detection is recorded in the first local native campaign below. The six compiler invocations across all three sources
carry no native or guest execution credit by themselves.

## First local native qualification

The first native campaign completed successfully on 2026-12-31. Current results are recorded in [linux-llist-v1-native-qualification.json](../compatibility/linux-llist-v1-native-qualification.json). The 4,856-byte ABI is frozen input to the native consumer; its COMPILED_NATIVE_PENDING field records the original compilation checkpoint. The separate qualification record advances the component without changing that frozen caller contract.

Each of the correct source and two deliberately incorrect sources was compiled twice locally using the restored qualified kernel compiler, for six new HIA compiler invocations. These are separate from the six earlier remote compilation invocations above. The native stage compiled the original C reference and C transport for each variant, for six C compiler invocations and three native driver invocations.

| Source | HIA returns | Original C returns | Actual result |
| --- | ---: | ---: | --- |
| Correct | 6,008 | 6,000 | PASS; component native qualified |
| Dropped tail link | 8 | 8 | Rejected at `add-into-nonempty`: complete memory mismatch |
| Inverted empty flag | 7 | 7 | Rejected at `add-into-empty`: scalar mismatch |
| All three | 6,023 | 6,015 | One execution per variant |

The correct variant completed 51 sequential calls per side and two private-data controls. Four concurrent phases ran original C and HIA independently: 4 producers with 1 `del_first` consumer, and 4 producers with 4 `del_all` consumers. Each side and mode used 4,096 nodes. Nodes were never reused, and allocations remained live until every thread joined. The reader checked complete before/after mappings, payloads and canaries, exact node conservation, uniqueness and batch order against saved call and node records. Different empty-list poll counts explain the different actual return totals.

The transport seals the HIA and C shared-library bytes in memfd objects and checks the loaded text mappings before and after execution. Pthread workers call the real native addresses directly. The independent reader derives counts and outcomes from saved records without invoking either subject again. Both deliberately incorrect variants remain `native_qualified: false`.

Six pre-execution checks covered the author, builder and native entry under Python `-O` and `-OO`. Each refused before creating an output directory or invoking a compiler or library.

### Complete retained evidence

[publication-manifest.json](../validation/linux-llist-native-v1-20261231-a10c/publication-manifest.json) indexes the source, commands, stdout/stderr, exit and resource records, qualification inputs, original build/native reports, raw maps and traces, wrong-source controls and guards. Original reports were uploaded as exact bytes, including their full-width integers.

The archive retains 519 original files totaling 77,970,552 bytes. Its single compressed part is 4,259,252 bytes, SHA-256 `28bd785782dfc7a78dcce1dc7d49867a899066322207db9366e570851f500a43`, Git blob `561e19a2597a35c34bdd8628c1f598ce3aac9fa9`. Every original member's bytes, SHA-256, Git SHA-1 and mode passed readback. The published reassembly script also passed using the exact source-split uploaded bytes; that check was not a Git download and did not execute archived programs.

From the published evidence directory:

```sh
python3 -I -S -B reassemble.py --output /absolute/fresh/path/llist-evidence.tar.xz
```

This qualification covers the bounded x86-64 owned-memory component. Production runtime integration, guest execution, reclamation/reuse algorithms and general HIA/LKMM equivalence retain separate gates. Full Linux acceptance remains `HOLD`.

## Independent CI qualification and complete recovery

GitHub Actions [run 52976971449](https://github.com/TrillionniumFoundation/HeptaKernel/actions/runs/52976971449), at source commit `700136703d8f484c28f867c338a041514bb59210`, completed successfully. Its own saved records yield **6,014 HIA returns and 6,043 original-C returns**. The matrix again covers 51 sequential calls per side, two private-data controls and four concurrent phases in the two llist modes, with 8,192 nodes per side. This run performed two HIA and two C compilations and one native driver invocation. The earlier local source-error and optimization controls keep their own evidence; this CI did not repeat those controls.

The [complete CI capsule](../validation/linux-llist-ci-52976971449-v1/README.md) retains the original 38,151,657-byte artifact ZIP in 37 consecutive parts. Its SHA-256 is `18ed4fac8b506ae3f560460ee5744ac2e29fd67526bc0285e9178baa9dfbd1ac`. Every one of the 10,812 archive members was checked against the original index; the regular-file payload is 269,448,626 bytes, and 9,258 frozen source files match their Git identities. The original commands, reports, streams, loaded text, complete maps and node/return records remain unchanged.

A separate saved-record reader invokes the pinned original data decoder and reproduces the original 6,014/6,043 result. The capsule restoration entry also passed after checking all 88 listed payload files, including the 37 ZIP parts. These preservation and recovery checks ran zero compilers, native subjects or guests. The lost first local archive-audit output is recorded as lost; the newly executed pure readback has its own original report.

From the CI evidence directory, `python3 -I -S -B restore_capsule.py --capsule-dir . --output /absolute/fresh/path` restores and verifies the original evidence without rerunning the kernel component. [publication-manifest.json](../validation/linux-llist-ci-52976971449-v1/publication-manifest.json) binds the full capsule and the actual restoration proof. Runtime adoption, reclamation and whole-kernel memory-ordering qualification remain separate open obligations.
